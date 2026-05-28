#!/usr/bin/env python3






import argparse
import json
import os
import sys
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "Prompts" / "fraud_detection_project"))

from src.scam_intent.hierarchical_fraud import (
    DecisionResult,
    HierarchicalFraudDetector,
)
from src.scam_intent.test import APKExtractor
APKExtractor.SKIP_APKTOOL = True  


class _NoOpVisionClient:
    

    def chat_with_image(self, prompt, image_path, **kw):
        return "【图标分析】: 无法获取（视觉分析已禁用以节省开支，复用缓存结果）\n【首页分析】: 无法获取"
    def chat_with_multiple_images(self, prompt, image_paths, **kw):
        return "【图标分析】: 无法获取（视觉分析已禁用以节省开支，复用缓存结果）\n【首页分析】: 无法获取"

import importlib
llm_call = importlib.import_module("fraud_detection.detector.llm_client").llm_call



_WRITE_LOCK = threading.Lock()

def now_ts():
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def append_jsonl(path: str, payload: dict):
    with _WRITE_LOCK:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

def load_done_set(jsonl_path: str, model_key: str) -> set:
    done = set()
    p = Path(jsonl_path)
    if not p.exists():
        return done
    with p.open("r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            s = line.strip()
            if not s:
                continue
            try:
                row = json.loads(s)
            except Exception:
                continue
            if row.get("model_key") == model_key and row.get("ok"):
                done.add(row.get("apk_name", ""))
    return done

def decision_to_verdict(text: str) -> int:
    t = (text or "").strip()
    if "良性" in t:
        return 0
    return 1



DEFAULT_GLM_KEY = os.getenv("GLM_API_KEY") or "."
DEFAULT_DEEPSEEK_KEY = os.getenv("DEEPSEEK_API_KEY") or os.getenv("DASHSCOPE_API_KEY") or ""

def get_model_configs():
    ds_key = DEFAULT_DEEPSEEK_KEY
    if not ds_key.startswith("sk-"):
        ds_key = f"sk-{ds_key}"
    return {
        "deepseek_v3_2": {
            "name": "deepseek-v3.2",
            "api_key": ds_key,
            "provider": "openai_compatible",
            "base_url": os.getenv("DEEPSEEK_BASE_URL", "https://dashscope.aliyuncs.com/compatible-mode/v1"),
        },
        "gemini_3_flash": {
            "name": "gemini-3-flash-preview",
            "api_key": "__POOL__",  
            "provider": "openai_compatible",
            "base_url": os.getenv("GEMINI_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/"),
        },
        "glm5_text": {
            "name": "glm-5",
            "api_key": DEFAULT_GLM_KEY,
            "provider": "openai_compatible",
            "base_url": os.getenv("GLM_BASE_URL", "https://open.bigmodel.cn/api/paas/v4"),
            "extra_body": {"thinking": {"type": "disabled"}},
        },
    }



class GeminiKeyPool:
    def __init__(self, keys: list, rpm_per_key=5, rpd_per_key=20):
        self.keys = keys
        self.lock = threading.Lock()
        self.min_interval = 60.0 / max(1, rpm_per_key)
        self.rpd = max(1, rpd_per_key)
        self.state = {}
        for i in range(len(keys)):
            self.state[i] = {
                "used_today": 0,
                "last_ts": 0.0,
                "cooldown_until": 0.0,
            }

    def get_key(self, timeout=300) -> Optional[str]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                now = time.time()
                for i in range(len(self.keys)):
                    s = self.state[i]
                    if s["used_today"] >= self.rpd:
                        continue
                    ready = max(s["cooldown_until"], s["last_ts"] + self.min_interval)
                    if now >= ready:
                        s["last_ts"] = now
                        return self.keys[i]
            time.sleep(2.0)
        return None

    def mark_success(self, key: str):
        idx = self.keys.index(key) if key in self.keys else -1
        if idx < 0:
            return
        with self.lock:
            self.state[idx]["used_today"] += 1

    def mark_429(self, key: str):
        idx = self.keys.index(key) if key in self.keys else -1
        if idx < 0:
            return
        with self.lock:
            
            self.state[idx]["cooldown_until"] = time.time() + 15.0

    def mark_exhausted(self, key: str):
        
        idx = self.keys.index(key) if key in self.keys else -1
        if idx < 0:
            return
        with self.lock:
            self.state[idx]["used_today"] = self.rpd  

    def mark_503(self, key: str):
        idx = self.keys.index(key) if key in self.keys else -1
        if idx < 0:
            return
        with self.lock:
            self.state[idx]["cooldown_until"] = time.time() + 20.0

    def mark_invalid(self, key: str):
        
        idx = self.keys.index(key) if key in self.keys else -1
        if idx < 0:
            return
        with self.lock:
            self.state[idx]["used_today"] = self.rpd  

    def all_exhausted(self) -> bool:
        with self.lock:
            return all(s["used_today"] >= self.rpd for s in self.state.values())




class APITextClient:
    def __init__(self, model_cfg: dict, gemini_pool: Optional[GeminiKeyPool] = None):
        self.cfg = dict(model_cfg)
        self.gemini_pool = gemini_pool

    def _call(self, prompt: str) -> str:
        if self.gemini_pool:
            return self._call_gemini(prompt)
        resp = llm_call(prompt, self.cfg)
        return resp.get("content", "") or ""

    def _call_gemini(self, prompt: str) -> str:
        for _ in range(300):
            key = self.gemini_pool.get_key(timeout=300)
            if key is None:
                raise RuntimeError("gemini_keys_exhausted")
            cfg = dict(self.cfg)
            cfg["api_key"] = key
            try:
                resp = llm_call(prompt, cfg)
                self.gemini_pool.mark_success(key)
                return resp.get("content", "") or ""
            except Exception as e:
                msg = str(e)
                if "429" in msg:
                    
                    
                    
                    if "PerDay" in msg or "per_day" in msg.lower() or "daily" in msg.lower():
                        self.gemini_pool.mark_exhausted(key)  
                    else:
                        self.gemini_pool.mark_429(key)  
                elif "503" in msg:
                    self.gemini_pool.mark_503(key)
                elif "400" in msg and ("API_KEY_INVALID" in msg or "API Key not found" in msg):
                    self.gemini_pool.mark_invalid(key)  
                else:
                    raise
                
                if self.gemini_pool.all_exhausted():
                    raise RuntimeError("gemini_all_keys_daily_exhausted")
        raise RuntimeError("gemini_max_retries_exceeded")

    def chat(self, prompt, **kw):
        return self._call(prompt)
    def chat_with_search(self, prompt, **kw):
        return self._call(prompt)
    def chat_with_image(self, prompt, image_path, **kw):
        return self._call(prompt)
    def chat_with_multiple_images(self, prompt, image_paths, **kw):
        return self._call(prompt)



_BATCH_FEATURES_CACHE = {}  

def _load_batch_features_cache():
    
    global _BATCH_FEATURES_CACHE
    cache_path = "/Users/gyc/Desktop/A100req/batch_results_v3.jsonl"
    if not os.path.exists(cache_path):
        print(f"[WARN] batch_results_v3.jsonl 不存在: {cache_path}")
        return
    count = 0
    with open(cache_path, "r", encoding="utf-8") as f:
        for line in f:
            try:
                d = json.loads(line)
                fname = d["apk_file_path"].replace("\\", "/").split("/")[-1]
                ef = d.get("extracted_fields", {})
                _BATCH_FEATURES_CACHE[fname] = {
                    "app_name": ef.get("app_name", ""),
                    "package_name": ef.get("package_name", ""),
                    "version": ef.get("version", ""),
                    "apk_size": ef.get("apk_size", ""),
                    "icon_analysis": ef.get("icon_analysis", ""),
                    "homepage_analysis": ef.get("homepage_analysis", ""),
                }
                count += 1
            except Exception:
                continue
    print(f"[BatchCache] 加载 {count} 条预提取特征")




def analyze_one(apk_path: str, model_key: str, model_cfg: dict,
                gemini_pool: Optional[GeminiKeyPool], output_jsonl: str,
                extract_root: str) -> dict:
    apk_name = os.path.basename(apk_path)
    t0 = time.time()
    try:
        client = APITextClient(model_cfg, gemini_pool=gemini_pool)
        vision_client = _NoOpVisionClient()  

        
        bf = _BATCH_FEATURES_CACHE.get(apk_name)
        if bf and bf.get("app_name"):
            best_icon = ""
            best_launch = ""
            cached_vision = ""
            if bf.get("icon_analysis") or bf.get("homepage_analysis"):
                cached_vision = (
                    f"【图标分析】: {bf.get('icon_analysis', '未提取到图标分析')}\n"
                    f"【首页分析】: {bf.get('homepage_analysis', '无首页截图')}"
                )
            
            cached_apk_size = 0.0
            try:
                size_str = bf.get("apk_size", "")
                if isinstance(size_str, str) and "MB" in size_str:
                    cached_apk_size = float(size_str.replace("MB", "").strip())
                elif isinstance(size_str, (int, float)):
                    cached_apk_size = float(size_str)
            except (ValueError, TypeError):
                pass
        else:
            
            extractor = APKExtractor(apk_path, extract_root)
            extracted = extractor.run()
            best_icon = extracted.get("best_icon", "")
            best_launch = extracted.get("best_launch_image", "")
            cached_vision = ""
            cached_apk_size = 0.0

        detector = HierarchicalFraudDetector(
            local_llm_client=client,      
            dashscope_client=client,      
            zhipu_client=vision_client,
            enable_multimodal_cache=True,
            multimodal_cache_dir=str(PROJECT_ROOT / "data" / "outputs" / "multimodal_cache"),
        )

        if bf and bf.get("app_name"):
            
            cached_info = {
                "app_name": bf["app_name"],
                "package_name": bf["package_name"],
                "version_name": bf.get("version", ""),
                "version_code": "",
                "target_sdk": "",
            }
            detector._extract_basic_info = lambda _p: cached_info
            detector._extract_icon = lambda _p, **kw: ""
            detector._extract_homepage_images = lambda _p, **kw: []
            if cached_vision:
                detector._cached_vision_response = cached_vision
            if cached_apk_size:
                detector._cached_apk_size = cached_apk_size
        else:
            detector._extract_icon = lambda _p, **kw: best_icon if best_icon and os.path.exists(best_icon) else ""
            detector._extract_homepage_images = lambda _p, **kw: [best_launch] if best_launch and os.path.exists(best_launch) else []

        result = detector.analyze(apk_path)
        latency = round(time.time() - t0, 2)

        final_text = result.final_decision.value if result.final_decision else "待定"
        verdict = decision_to_verdict(final_text)
        row = {
            "model_key": model_key,
            "model_name": model_cfg.get("name", ""),
            "apk_name": apk_name,
            "apk_path": apk_path,
            "ok": True,
            "verdict": verdict,
            "final_decision": final_text,
            "stages_executed": result.stages_executed,
            "app_name": result.app_name,
            "package_name": result.package_name,
            "latency_s": latency,
            "timestamp": datetime.now().isoformat(),
            "llm_interactions": result.llm_interactions,
        }
    except Exception as e:
        row = {
            "model_key": model_key,
            "model_name": model_cfg.get("name", ""),
            "apk_name": apk_name,
            "apk_path": apk_path,
            "ok": False,
            "error": str(e)[:500],
            "latency_s": round(time.time() - t0, 2),
            "timestamp": datetime.now().isoformat(),
        }

    append_jsonl(output_jsonl, row)
    status = "OK" if row.get("ok") else f"ERR: {row.get('error','')[:80]}"
    print(f"  [{model_key}] {apk_name}: {status} ({row.get('latency_s',0)}s)")
    return row




def _run_model(mk, cfg, pool, samples, output_dir, output_jsonl, extract_root,
               threads_per_api, progress_counters, progress_lock):
    
    done_set = set()
    for f in Path(output_dir).glob("api_parallel_*.jsonl"):
        done_set |= load_done_set(str(f), mk)

    pending = [s for s in samples if s["apk_name"] not in done_set]
    total = len(samples)
    print(f"  [{mk}] Total={total}, Done={len(done_set)}, Pending={len(pending)}")

    if not pending:
        print(f"  [{mk}] All done")
        with progress_lock:
            progress_counters[mk] = {"ok": len(done_set), "err": 0, "total": total, "done": True}
        return

    with progress_lock:
        progress_counters[mk] = {"ok": len(done_set), "err": 0, "total": total, "done": False}

    with ThreadPoolExecutor(max_workers=threads_per_api) as executor:
        futures = {}
        for s in pending:
            fut = executor.submit(
                analyze_one,
                apk_path=s["apk_path"],
                model_key=mk,
                model_cfg=cfg,
                gemini_pool=pool,
                output_jsonl=output_jsonl,
                extract_root=extract_root,
            )
            futures[fut] = s["apk_name"]

        for future in as_completed(futures):
            try:
                row = future.result()
                with progress_lock:
                    if row.get("ok"):
                        progress_counters[mk]["ok"] += 1
                    else:
                        progress_counters[mk]["err"] += 1
            except Exception as exc:
                with progress_lock:
                    progress_counters[mk]["err"] += 1
                print(f"  [{mk}] {futures[future]}: EXCEPTION {exc}")

            if pool and pool.all_exhausted():
                print(f"  [{mk}] Gemini daily quota exhausted, stopping")
                executor.shutdown(wait=False, cancel_futures=True)
                break

    with progress_lock:
        progress_counters[mk]["done"] = True
        c = progress_counters[mk]
        print(f"  [{mk}] FINISHED: ok={c['ok']}, err={c['err']}")


def _api_progress_monitor(progress_counters, progress_lock, model_keys, interval=60):
    
    while True:
        time.sleep(interval)
        with progress_lock:
            all_done = all(progress_counters.get(k, {}).get("done", False) for k in model_keys)
            lines = []
            for k in model_keys:
                c = progress_counters.get(k, {})
                ok = c.get("ok", 0)
                err = c.get("err", 0)
                total = c.get("total", "?")
                done_flag = "" if c.get("done") else "…"
                lines.append(f"    {k:<20} {ok+err:>4}/{total} (ok={ok}, err={err}) {done_flag}")
            print(f"\n[API PROGRESS {now_ts()}]")
            for l in lines:
                print(l)
            print()
        if all_done:
            break


def main():
    parser = argparse.ArgumentParser(description="Parallel API comparison (5 threads × 3 APIs)")
    parser.add_argument("--samples-json", default="exp/API/api_test_samples_v2.json")
    parser.add_argument("--output-dir", default="exp/API/results_v2")
    parser.add_argument("--threads-per-api", type=int, default=5)
    parser.add_argument("--limit", type=int, default=0, help="Max samples per API (0=all)")
    parser.add_argument("--models", type=str, default="deepseek_v3_2,gemini_3_flash,glm5_text",
                        help="Comma separated model keys to run")
    parser.add_argument("--gemini-apikey-file", default=str(PROJECT_ROOT / "apikeys"))
    parser.add_argument("--gemini-rpm", type=int, default=5)
    parser.add_argument("--gemini-rpd", type=int, default=100)
    args = parser.parse_args()

    samples_path = os.path.join(str(PROJECT_ROOT), args.samples_json)
    with open(samples_path, "r", encoding="utf-8") as f:
        samples = json.load(f)
    if args.limit > 0:
        samples = samples[:args.limit]
    print(f"Loaded {len(samples)} samples")

    
    _load_batch_features_cache()

    output_dir = os.path.join(str(PROJECT_ROOT), args.output_dir)
    os.makedirs(output_dir, exist_ok=True)
    ts = now_ts()
    output_jsonl = os.path.join(output_dir, f"api_parallel_{ts}.jsonl")
    extract_root = str(PROJECT_ROOT / "data" / "images" / "extracted_testpy")
    os.makedirs(extract_root, exist_ok=True)

    
    gemini_keys = []
    gk_path = args.gemini_apikey_file
    if os.path.exists(gk_path):
        gemini_keys = [k.strip() for k in Path(gk_path).read_text().splitlines() if k.strip()]
    gemini_pool = GeminiKeyPool(gemini_keys, rpm_per_key=args.gemini_rpm, rpd_per_key=args.gemini_rpd) if gemini_keys else None

    model_configs = get_model_configs()
    selected_models = [m.strip() for m in args.models.split(",") if m.strip()]
    selected_models = [m for m in selected_models if m in model_configs]

    
    total_threads = len(selected_models) * args.threads_per_api
    print(f"\nLaunching {len(selected_models)} APIs × {args.threads_per_api} threads = {total_threads} total threads\n")

    progress_counters = {}
    progress_lock = threading.Lock()

    monitor = threading.Thread(
        target=_api_progress_monitor,
        args=(progress_counters, progress_lock, selected_models, 60),
        daemon=True,
    )
    monitor.start()

    model_threads = []
    for mk in selected_models:
        cfg = model_configs[mk]
        pool = gemini_pool if "gemini" in mk else None
        t = threading.Thread(
            target=_run_model,
            args=(mk, cfg, pool, samples, output_dir, output_jsonl, extract_root,
                  args.threads_per_api, progress_counters, progress_lock),
        )
        t.start()
        model_threads.append(t)
        time.sleep(0.3)

    for t in model_threads:
        t.join()

    print("\n All APIs finished!")

    
    summary = {}
    for f in Path(output_dir).glob("api_parallel_*.jsonl"):
        with f.open("r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    row = json.loads(s)
                except Exception:
                    continue
                mk = row.get("model_key", "")
                if mk not in summary:
                    summary[mk] = {"ok": 0, "err": 0, "verdict_1": 0, "verdict_0": 0}
                if row.get("ok"):
                    summary[mk]["ok"] += 1
                    if row.get("verdict") == 1:
                        summary[mk]["verdict_1"] += 1
                    else:
                        summary[mk]["verdict_0"] += 1
                else:
                    summary[mk]["err"] += 1

    print("\nFinal Summary:")
    for mk, s in sorted(summary.items()):
        print(f"  {mk}: ok={s['ok']} err={s['err']} scam={s['verdict_1']} benign={s['verdict_0']}")


if __name__ == "__main__":
    main()
