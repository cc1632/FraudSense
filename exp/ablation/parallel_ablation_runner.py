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
from src.utils.local_llm_client import LocalLLMClient
from src.scam_intent.test import APKExtractor as _APKExtractor
_APKExtractor.SKIP_APKTOOL = True  






def _get_text_client():
    return LocalLLMClient(
        base_url="http://127.0.0.1:18000/v1",
        model="Qwen/Qwen3.5-27B",
        temperature=0.2,
        max_tokens=2048,
        timeout=300,
    )

class _NoOpVisionClient:
    

    def chat_with_image(self, prompt, image_path, **kw):
        return "【图标分析】: 无法获取（视觉分析已禁用以节省开支，复用缓存结果）\n【首页分析】: 无法获取"
    def chat_with_multiple_images(self, prompt, image_paths, **kw):
        return "【图标分析】: 无法获取（视觉分析已禁用以节省开支，复用缓存结果）\n【首页分析】: 无法获取"

_WRITE_LOCK = threading.Lock()

def now_ts():
    return datetime.now().strftime("%Y%m%d_%H%M%S")

def append_jsonl(path: str, payload: dict):
    with _WRITE_LOCK:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=False) + "\n")

def load_done_set(jsonl_path: str, variant_key: str) -> set:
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
            if row.get("variant") == variant_key and row.get("ok"):
                done.add(row.get("apk_name", ""))
    return done




def get_ablation_variants():
    
    base_features = {
        "text": False,
        "brand_verification": False,
        "multimodal": False,
        "framework_functionality": False,
        "encryption_obfuscation": False,
    }
    base_modules = {
        "stage1": True, "stage2": True, "stage3": True, "evidence_review": True,
    }

    variants = [
        
        ("full_model", "Full Model", "—",
         dict(base_modules), dict(base_features)),

        
        ("wo_text", "w/o Text & Structure", "Stage 1",
         dict(base_modules), {**base_features, "text": True}),
        ("wo_brand", "w/o Brand Verification", "Stage 1",
         dict(base_modules), {**base_features, "brand_verification": True}),
        ("wo_multimodal", "w/o Multimodal", "Stage 1",
         dict(base_modules), {**base_features, "multimodal": True}),

        
        ("wo_framework", "w/o Framework Detection", "Stage 2",
         dict(base_modules), {**base_features, "framework_functionality": True}),
        ("wo_encryption", "w/o Encryption Detection", "Stage 2/3",
         dict(base_modules), {**base_features, "encryption_obfuscation": True}),

        
        ("wo_stage1", "w/o Stage 1", "Stage",
         {**base_modules, "stage1": False}, dict(base_features)),
        ("wo_stage2", "w/o Stage 2", "Stage",
         {**base_modules, "stage2": False}, dict(base_features)),
    ]
    return variants




def analyze_one(apk_path: str, variant_key: str, module_ablation: dict,
                feature_ablation: dict, output_jsonl: str, cache_dir: str) -> dict:
    apk_name = os.path.basename(apk_path)
    t0 = time.time()
    try:
        
        
        text_client = _get_text_client()
        from src.utils.dashscope_client import DashScopeClient
        ds_client = DashScopeClient(model="qwen-max")
        detector = HierarchicalFraudDetector(
            local_llm_client=text_client,
            dashscope_client=ds_client,
            zhipu_client=_NoOpVisionClient(),  
            ablation_config=module_ablation,
            feature_ablation=feature_ablation,
            enable_multimodal_cache=True,
            multimodal_cache_dir=cache_dir,
        )
        result = detector.analyze(apk_path)
        latency = round(time.time() - t0, 2)

        final_text = result.final_decision.value if result.final_decision else "待定"
        pred = 1 if result.final_decision == DecisionResult.SCAM else 0
        
        is_ok = final_text not in ("请求失败", "待定", "ERROR", "")

        row = {
            "variant": variant_key,
            "apk_name": apk_name,
            "apk_path": apk_path,
            "ok": is_ok,
            "prediction": pred,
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
            "variant": variant_key,
            "apk_name": apk_name,
            "apk_path": apk_path,
            "ok": False,
            "error": str(e)[:500],
            "latency_s": round(time.time() - t0, 2),
            "timestamp": datetime.now().isoformat(),
        }

    append_jsonl(output_jsonl, row)
    status = "OK" if row.get("ok") else f"ERR: {row.get('error','')[:80]}"
    print(f"  [{variant_key}] {apk_name}: {status} ({row.get('latency_s',0)}s)")
    return row


def compute_metrics(results: List[dict], labels: Dict[str, int]) -> dict:
    tp = tn = fp = fn = 0
    for r in results:
        if not r.get("ok"):
            continue
        name = r["apk_name"]
        label = labels.get(name, -1)
        if label < 0:
            continue
        pred = r.get("prediction", 0)
        if label == 1 and pred == 1: tp += 1
        elif label == 0 and pred == 0: tn += 1
        elif label == 0 and pred == 1: fp += 1
        elif label == 1 and pred == 0: fn += 1

    total = tp + tn + fp + fn
    acc = (tp + tn) / max(total, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec) / max(prec + rec, 1e-12)
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "total": total,
        "acc": round(acc * 100, 1),
        "prec": round(prec * 100, 1),
        "rec": round(rec * 100, 1),
        "f1": round(f1 * 100, 1),
    }


def dedupe_by_apk_latest(rows: List[dict]) -> List[dict]:
    
    latest = {}
    for row in rows:
        apk_name = row.get("apk_name")
        if not apk_name:
            continue
        prev = latest.get(apk_name)
        if prev is None:
            latest[apk_name] = row
            continue
        if str(row.get("timestamp", "")) >= str(prev.get("timestamp", "")):
            latest[apk_name] = row
    return list(latest.values())




def _run_variant(vkey, vname, vstage, mod_abl, feat_abl,
                  samples, output_dir, output_jsonl, cache_dir, workers,
                  progress_counters, progress_lock):
    
    
    done_set = set()
    for f in Path(output_dir).glob("ablation_parallel_*.jsonl"):
        done_set |= load_done_set(str(f), vkey)

    pending = [s for s in samples if s["apk_name"] not in done_set]
    total = len(samples)
    print(f"  [{vkey}] {vname} — Total={total}, Done={len(done_set)}, Pending={len(pending)}")

    if not pending:
        print(f"  [{vkey}] All done")
        with progress_lock:
            progress_counters[vkey] = {"ok": len(done_set), "err": 0, "total": total, "done": True}
        return

    with progress_lock:
        progress_counters[vkey] = {"ok": len(done_set), "err": 0, "total": total, "done": False}

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {}
        for s in pending:
            fut = executor.submit(
                analyze_one,
                apk_path=s["apk_path"],
                variant_key=vkey,
                module_ablation=mod_abl,
                feature_ablation=feat_abl,
                output_jsonl=output_jsonl,
                cache_dir=cache_dir,
            )
            futures[fut] = s["apk_name"]

        for future in as_completed(futures):
            try:
                row = future.result()
                with progress_lock:
                    if row.get("ok"):
                        progress_counters[vkey]["ok"] += 1
                    else:
                        progress_counters[vkey]["err"] += 1
            except Exception as exc:
                with progress_lock:
                    progress_counters[vkey]["err"] += 1
                print(f"  [{vkey}] {futures[future]}: EXCEPTION {exc}")

    with progress_lock:
        progress_counters[vkey]["done"] = True
        c = progress_counters[vkey]
        print(f"  [{vkey}] FINISHED: ok={c['ok']}, err={c['err']}")


def _progress_monitor(progress_counters, progress_lock, all_variants_keys, interval=60):
    
    while True:
        time.sleep(interval)
        with progress_lock:
            all_done = all(progress_counters.get(k, {}).get("done", False) for k in all_variants_keys)
            lines = []
            for k in all_variants_keys:
                c = progress_counters.get(k, {})
                ok = c.get("ok", 0)
                err = c.get("err", 0)
                total = c.get("total", "?")
                done_flag = "" if c.get("done") else "…"
                lines.append(f"    {k:<25} {ok+err:>4}/{total} (ok={ok}, err={err}) {done_flag}")
            print(f"\n[PROGRESS {now_ts()}]")
            for l in lines:
                print(l)
            print()
        if all_done:
            break


def main():
    parser = argparse.ArgumentParser(description="Parallel ablation experiment runner")
    parser.add_argument("--samples-json", default="exp/ablation/ablation_test_samples_v2.json")
    parser.add_argument("--output-dir", default="exp/ablation/results_v2")
    parser.add_argument("--workers", type=int, default=5, help="Workers per variant")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--cache-dir", default="data/outputs/multimodal_cache")
    parser.add_argument("--variants", type=str, default="",
                        help="Comma-separated variant keys to run (empty=all)")
    args = parser.parse_args()

    samples_path = os.path.join(str(PROJECT_ROOT), args.samples_json)
    with open(samples_path, "r", encoding="utf-8") as f:
        samples = json.load(f)
    if args.limit > 0:
        samples = samples[:args.limit]
    print(f"Loaded {len(samples)} samples")

    
    labels = {s["apk_name"]: s["label"] for s in samples}

    output_dir = os.path.join(str(PROJECT_ROOT), args.output_dir)
    os.makedirs(output_dir, exist_ok=True)
    ts = now_ts()
    output_jsonl = os.path.join(output_dir, f"ablation_parallel_{ts}.jsonl")
    cache_dir = os.path.join(str(PROJECT_ROOT), args.cache_dir)

    all_variants = get_ablation_variants()
    if args.variants:
        selected = set(v.strip() for v in args.variants.split(","))
        all_variants = [v for v in all_variants if v[0] in selected]

    
    total_threads = len(all_variants) * args.workers
    print(f"\nLaunching {len(all_variants)} variants × {args.workers} workers = {total_threads} total threads")
    print(f"Output: {output_jsonl}\n")

    progress_counters = {}
    progress_lock = threading.Lock()
    variant_keys = [v[0] for v in all_variants]

    
    monitor = threading.Thread(
        target=_progress_monitor,
        args=(progress_counters, progress_lock, variant_keys, 60),
        daemon=True,
    )
    monitor.start()

    
    variant_threads = []
    for vkey, vname, vstage, mod_abl, feat_abl in all_variants:
        t = threading.Thread(
            target=_run_variant,
            args=(vkey, vname, vstage, mod_abl, feat_abl,
                  samples, output_dir, output_jsonl, cache_dir, args.workers,
                  progress_counters, progress_lock),
        )
        t.start()
        variant_threads.append(t)
        time.sleep(0.5)  

    
    for t in variant_threads:
        t.join()

    print("\n All variants finished!")

    
    all_results = {vkey: [] for vkey, _, _, _, _ in get_ablation_variants()}
    for f in Path(output_dir).glob("ablation_parallel_*.jsonl"):
        with f.open("r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    row = json.loads(s)
                except Exception:
                    continue
                v = row.get("variant")
                if v in all_results and row.get("ok"):
                    all_results[v].append(row)

    for vkey in list(all_results.keys()):
        all_results[vkey] = dedupe_by_apk_latest(all_results[vkey])

    
    print("\n" + "=" * 80)
    print("ABLATION EXPERIMENT RESULTS")
    print("=" * 80)
    header = f"{'Variant':<35} {'Acc':>6} {'Prec':>6} {'Rec':>6} {'F1':>6} {'ΔF1':>6}  {'TP':>4} {'TN':>4} {'FP':>4} {'FN':>4}"
    print(header)
    print("-" * len(header))

    baseline_f1 = None
    for vkey, vname, vstage, _, _ in get_ablation_variants():
        if all_results.get(vkey):
            m = compute_metrics(all_results[vkey], labels)
            if vkey == "full_model":
                baseline_f1 = m["f1"]
            delta = ""
            if baseline_f1 is not None and vkey != "full_model":
                d = m["f1"] - baseline_f1
                delta = f"{d:+.1f}"
            print(f"{vname:<35} {m['acc']:>5.1f}% {m['prec']:>5.1f}% {m['rec']:>5.1f}% {m['f1']:>5.1f}% {delta:>6}  {m['tp']:>4} {m['tn']:>4} {m['fp']:>4} {m['fn']:>4}")

    
    summary = {
        "timestamp": datetime.now().isoformat(),
        "sample_count": len(samples),
        "output_jsonl": output_jsonl,
        "variants": {},
    }
    for vkey, vname, vstage, _, _ in get_ablation_variants():
        if all_results.get(vkey):
            m = compute_metrics(all_results[vkey], labels)
            summary["variants"][vkey] = {
                "name": vname, "stage": vstage, **m,
            }

    summary_path = os.path.join(output_dir, f"ablation_summary_{ts}.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print(f"\nSummary saved: {summary_path}")


if __name__ == "__main__":
    main()
