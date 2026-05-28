#!/usr/bin/env python3











import argparse
import glob
import importlib
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRAUD_PROJECT = PROJECT_ROOT / "Prompts" / "fraud_detection_project"
sys.path.insert(0, str(FRAUD_PROJECT))
sys.path.insert(0, str(PROJECT_ROOT))

from src.scam_intent.hierarchical_fraud import HierarchicalFraudDetector
from src.scam_intent.test import APKExtractor
from src.utils.zhipu_client import ZhipuVisionClient

try:
    llm_call = importlib.import_module("fraud_detection.detector.llm_client").llm_call
except Exception as e:
    raise ImportError(
        "Failed to load llm_call from fraud_detection project. "
        f"Ensure path exists: {FRAUD_PROJECT}"
    ) from e


DEFAULT_GEMINI_KEY = ""
DEFAULT_GEMINI_MODEL_NAME = os.getenv("GEMINI_MODEL", "gemini-3-flash-preview")
DEFAULT_GEMINI_BASE_URL = os.getenv(
    "GEMINI_BASE_URL",
    "https://generativelanguage.googleapis.com/v1beta/openai/",
)


def now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def append_jsonl(path: str, payload: Dict):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")


def load_lines(path: str) -> List[str]:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    out: List[str] = []
    for raw in text.splitlines():
        s = raw.strip().replace("\ufeff", "")
        if s:
            out.append(s)
    return out


def dedupe_keep_order(items: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for x in items:
        if x not in seen:
            out.append(x)
            seen.add(x)
    return out


def resolve_input_path(raw_path: str) -> str:
    if not raw_path:
        return ""
    raw_path = str(raw_path).strip()
    if os.path.exists(raw_path):
        return os.path.abspath(raw_path)
    candidate_project = os.path.join(str(PROJECT_ROOT), raw_path)
    if os.path.exists(candidate_project):
        return os.path.abspath(candidate_project)
    candidate_cwd = os.path.abspath(raw_path)
    if os.path.exists(candidate_cwd):
        return candidate_cwd
    return ""


def collect_apk_files(apk_input: str, limit: int = 0) -> List[str]:
    resolved = resolve_input_path(apk_input)
    if not resolved:
        raise ValueError(f"APK input path does not exist: {apk_input}")

    if os.path.isfile(resolved):
        if not resolved.lower().endswith(".apk"):
            raise ValueError(f"Input file is not an APK: {resolved}")
        apks = [resolved]
    else:
        apks = sorted(glob.glob(os.path.join(resolved, "**", "*.apk"), recursive=True))

    if limit > 0:
        apks = apks[:limit]
    if not apks:
        raise ValueError(f"No APK files found under: {resolved}")
    return apks


def collect_apk_files_from_list(apk_list_file: str, apk_root: str, limit: int = 0) -> List[str]:
    lf = resolve_input_path(apk_list_file)
    if not lf:
        raise ValueError(f"APK list file does not exist: {apk_list_file}")
    root = resolve_input_path(apk_root)
    if not root:
        raise ValueError(f"APK root does not exist: {apk_root}")

    names = load_lines(lf)
    out: List[str] = []
    for name in names:
        p = name
        if not os.path.isabs(name):
            p = os.path.join(root, name)
        p = os.path.abspath(p)
        if os.path.exists(p) and p.lower().endswith(".apk"):
            out.append(p)

    out = dedupe_keep_order(out)
    if limit > 0:
        out = out[:limit]
    if not out:
        raise ValueError(f"No valid APK paths resolved from list: {lf}")
    return out


def parse_http_code(exc_msg: str) -> int:
    m = re.search(r"HTTP\s+(\d{3})", exc_msg or "")
    return int(m.group(1)) if m else -1


def mask_key(key: str) -> str:
    if not key:
        return "<empty>"
    if len(key) <= 12:
        return key[:2] + "..." + key[-2:]
    return key[:6] + "..." + key[-4:]


def _append_trace(trace_fh, payload: Dict):
    if not trace_fh:
        return
    trace_fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
    trace_fh.flush()


def _decision_to_verdict(decision_text: str) -> int:
    text = (decision_text or "").strip()
    if "良性" in text:
        return 0
    if "诈骗" in text or "可疑" in text:
        return 1
    return 1


class GeminiKeyPool:
    def __init__(self, keys: List[str], rpm: int, rpd: int):
        self.keys = keys
        self.rpm = max(1, int(rpm))
        self.rpd = max(1, int(rpd))
        self.min_interval = 60.0 / float(self.rpm)
        self.day = today_str()
        self.stats: Dict[str, Dict] = {}
        for i, key in enumerate(self.keys):
            self.stats[str(i)] = {
                "key_mask": mask_key(key),
                "used_today": 0,
                "last_used_ts": 0.0,
                "cooldown_until_ts": 0.0,
                "total_success": 0,
                "total_errors": 0,
                "http429": 0,
                "http503": 0,
            }

    def load_state(self, obj: Dict):
        if not obj:
            return
        self.day = obj.get("day", self.day)
        src = obj.get("key_stats", {})
        for idx, cur in self.stats.items():
            if idx in src and isinstance(src[idx], dict):
                merged = dict(cur)
                merged.update(src[idx])
                merged["key_mask"] = cur["key_mask"]
                self.stats[idx] = merged

    def export_state(self) -> Dict:
        return {"day": self.day, "key_stats": self.stats}

    def _roll_day_if_needed(self):
        td = today_str()
        if td == self.day:
            return
        self.day = td
        for s in self.stats.values():
            s["used_today"] = 0
            s["last_used_ts"] = 0.0
            s["cooldown_until_ts"] = 0.0

    def select_key(self) -> Tuple[Optional[int], str, float]:
        self._roll_day_if_needed()
        now = time.time()
        waits: List[float] = []
        any_available = False

        for i in range(len(self.keys)):
            st = self.stats[str(i)]
            if int(st.get("used_today", 0)) >= self.rpd:
                continue
            any_available = True
            ready_ts = max(
                float(st.get("cooldown_until_ts", 0.0)),
                float(st.get("last_used_ts", 0.0)) + self.min_interval,
            )
            if now >= ready_ts:
                return i, "ready", 0.0
            waits.append(ready_ts - now)

        if not any_available:
            return None, "all_rpd_exhausted", 0.0
        return None, "all_keys_cooling", max(0.0, min(waits) if waits else 0.5)

    def mark_try(self, key_idx: int):
        self.stats[str(key_idx)]["last_used_ts"] = time.time()

    def mark_success(self, key_idx: int):
        st = self.stats[str(key_idx)]
        st["used_today"] = int(st.get("used_today", 0)) + 1
        st["total_success"] = int(st.get("total_success", 0)) + 1

    def mark_http(self, key_idx: int, code: int):
        st = self.stats[str(key_idx)]
        st["used_today"] = int(st.get("used_today", 0)) + 1
        st["total_errors"] = int(st.get("total_errors", 0)) + 1
        if code == 429:
            st["http429"] = int(st.get("http429", 0)) + 1
            st["cooldown_until_ts"] = max(
                float(st.get("cooldown_until_ts", 0.0)),
                time.time() + max(75.0, self.min_interval * 2.0),
            )
        elif code == 503:
            st["http503"] = int(st.get("http503", 0)) + 1
            st["cooldown_until_ts"] = max(
                float(st.get("cooldown_until_ts", 0.0)),
                time.time() + 20.0,
            )

    def mark_error(self, key_idx: int):
        st = self.stats[str(key_idx)]
        st["total_errors"] = int(st.get("total_errors", 0)) + 1


class GeminiTextClient:
    

    def __init__(
        self,
        model_cfg: Dict,
        gemini_pool: GeminiKeyPool,
        trace_hook=None,
        max_tries: int = 80,
        format_retry_limit: int = 2,
    ):
        self.model_cfg = dict(model_cfg)
        self.gemini_pool = gemini_pool
        self.trace_hook = trace_hook
        self.max_tries = max(1, int(max_tries))
        self.format_retry_limit = max(0, int(format_retry_limit))

    @staticmethod
    def _required_markers(function_name: str) -> List[str]:
        mapping = {
            "surface_analysis": [
                "【包名分析】",
                "【名称语义】",
                "【品牌检测】",
                "【综合判断】",
                "【判定理由】",
            ],
            "architecture_analysis": [
                "【框架风险】",
                "【邀请码机制】",
                "【线路检测】",
                "【前端加密】",
                "【资金功能】",
                "【综合判断】",
                "【判定理由】",
            ],
            "url_analysis": [
                "【URL风险分析】",
                "【最终判定】",
                "【判定依据】",
            ],
            "chain_review": [
                "【证据充分性】",
                "【矛盾解释】",
                "【遗漏检查】",
                "【最终裁决】",
                "【裁决依据】",
            ],
            "vision_preparse": [
                "【图标分析】",
                "【首页分析】",
            ],
        }
        return mapping.get(function_name or "", [])

    @staticmethod
    def _missing_markers(content: str, required: List[str]) -> List[str]:
        text = content or ""
        return [m for m in required if m not in text]

    @staticmethod
    def _build_repair_prompt(original_prompt: str, previous_response: str, missing_markers: List[str]) -> str:
        fields = "\n".join(missing_markers)
        return (
            "你上一轮输出不完整，缺少以下必填字段：\n"
            f"{fields}\n\n"
            "请严格按原始要求重新完整输出，必须一次性包含所有必填字段，"
            "不要省略，不要只输出部分内容。\n\n"
            "上一轮不完整输出（供参考）：\n"
            f"{(previous_response or '')[:1200]}\n\n"
            "原始任务如下：\n"
            f"{original_prompt}"
        )

    def _trace(self, payload: Dict):
        if self.trace_hook:
            self.trace_hook(payload)

    def _request(self, prompt: str, mode: str = "text", image_count: int = 0, request_context: Optional[Dict] = None) -> str:
        tries = 0
        format_retry_count = 0
        base_prompt = prompt
        function_name = (request_context or {}).get("request_function", "")
        required_markers = self._required_markers(function_name)

        while tries < self.max_tries:
            key_idx, reason, wait_s = self.gemini_pool.select_key()
            if key_idx is None:
                if reason == "all_keys_cooling":
                    time.sleep(min(wait_s + 0.25, 65.0))
                    continue
                raise RuntimeError(f"gemini_pool_stop:{reason}")

            cfg = dict(self.model_cfg)
            cfg["api_key"] = self.gemini_pool.keys[key_idx]
            tries += 1
            self.gemini_pool.mark_try(key_idx)
            t0 = time.time()

            try:
                resp = llm_call(prompt, cfg)
                content = resp.get("content", "") or ""
                finish_reason = (resp.get("finish_reason") or "").strip().lower()
                self.gemini_pool.mark_success(key_idx)

                missing_markers = self._missing_markers(content, required_markers)
                format_incomplete = bool(missing_markers)
                length_incomplete = finish_reason in ("length", "max_tokens")
                needs_retry = (format_incomplete or length_incomplete) and format_retry_count < self.format_retry_limit

                self._trace(
                    {
                        "timestamp": datetime.now().isoformat(),
                        "model_name": cfg.get("name", ""),
                        "mode": mode,
                        "image_count": image_count,
                        "prompt": prompt,
                        "response": content,
                        "tokens_in": resp.get("tokens_in", 0),
                        "tokens_out": resp.get("tokens_out", 0),
                        "finish_reason": finish_reason,
                        "latency_s": round(time.time() - t0, 3),
                        "ok": True,
                        "try": tries,
                        "format_incomplete": format_incomplete,
                        "missing_markers": missing_markers,
                        "key_mask": self.gemini_pool.stats[str(key_idx)]["key_mask"],
                    }
                )

                if needs_retry:
                    format_retry_count += 1
                    prompt = self._build_repair_prompt(base_prompt, content, missing_markers)
                    continue

                return content
            except Exception as e:
                msg = str(e)
                code = parse_http_code(msg)
                if code in (429, 503):
                    self.gemini_pool.mark_http(key_idx, code)
                else:
                    self.gemini_pool.mark_error(key_idx)
                self._trace(
                    {
                        "timestamp": datetime.now().isoformat(),
                        "model_name": cfg.get("name", ""),
                        "mode": mode,
                        "image_count": image_count,
                        "prompt": prompt,
                        "latency_s": round(time.time() - t0, 3),
                        "ok": False,
                        "try": tries,
                        "key_mask": self.gemini_pool.stats[str(key_idx)]["key_mask"],
                        "http_code": code,
                        "error": msg[:600],
                    }
                )
                if code in (429, 503):
                    continue
                raise

        raise RuntimeError("gemini_pool_stop:max_tries_exceeded")

    def chat(self, prompt: str, request_context=None, **kwargs) -> str:
        return self._request(prompt, mode="text", request_context=request_context)

    def chat_with_search(self, prompt: str, request_context=None, **kwargs) -> str:
        return self._request(prompt, mode="search", request_context=request_context)

    def chat_with_image(self, prompt: str, image_path: str, request_context=None, **kwargs) -> str:
        return self._request(prompt, mode="image", image_count=1, request_context=request_context)

    def chat_with_multiple_images(self, prompt: str, image_paths, request_context=None, **kwargs) -> str:
        return self._request(
            prompt,
            mode="multi_image",
            image_count=len(image_paths or []),
            request_context=request_context,
        )


def load_resume_state(path: str, apk_files: List[str]) -> Dict:
    p = Path(path)
    if p.exists():
        try:
            state = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            state = {}
    else:
        state = {}

    if not state:
        state = {
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "apk_files": apk_files,
            "done_apks": [],
            "gemini_key_pool": {},
            "stop_reason": "",
            "config": {},
        }

    state.setdefault("done_apks", [])
    state.setdefault("gemini_key_pool", {})
    state.setdefault("stop_reason", "")
    state.setdefault("config", {})
    return state


def save_resume_state(path: str, state: Dict):
    state["updated_at"] = now_iso()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")


def load_done_from_rows_jsonl(path: str) -> set:
    done = set()
    p = Path(path)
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
            apk_path = (row.get("apk_path") or "").strip()
            ok = bool(row.get("ok", False))
            retryable = bool(row.get("retryable", False))
            if apk_path and (ok or not retryable):
                done.add(apk_path)
    return done


def run_one_apk(
    apk_path: str,
    model_cfg: Dict,
    gemini_pool: GeminiKeyPool,
    trace_fh,
    gemini_max_tries: int,
) -> Dict:
    local_trace: List[Dict] = []

    def trace_hook(payload: Dict):
        rec = dict(payload)
        rec["apk_path"] = apk_path
        local_trace.append(rec)
        _append_trace(trace_fh, rec)

    text_client = GeminiTextClient(
        model_cfg=model_cfg,
        gemini_pool=gemini_pool,
        trace_hook=trace_hook,
        max_tries=gemini_max_tries,
    )

    vision_client = ZhipuVisionClient()

    test_extract_root = str(PROJECT_ROOT / "data" / "images" / "extracted_testpy")
    os.makedirs(test_extract_root, exist_ok=True)
    extractor = APKExtractor(apk_path, test_extract_root)
    extracted = extractor.run()
    best_icon = extracted.get("best_icon", "")
    best_launch = extracted.get("best_launch_image", "")

    detector = HierarchicalFraudDetector(
        dashscope_client=text_client,
        zhipu_client=vision_client,
        enable_multimodal_cache=False,
    )

    def _icon_override(_apk_path: str, output_base_dir: str = None):
        return best_icon if best_icon and os.path.exists(best_icon) else ""

    def _homepage_override(_apk_path: str, output_base_dir: str = None):
        if best_launch and os.path.exists(best_launch):
            return [best_launch]
        return []

    detector._extract_icon = _icon_override
    detector._extract_homepage_images = _homepage_override

    t0 = time.time()
    result = detector.analyze(apk_path)
    latency = round(time.time() - t0, 3)

    final_text = result.final_decision.value if result.final_decision else "待定"
    verdict = _decision_to_verdict(final_text)
    pkg = result.package_name or Path(apk_path).stem

    return {
        "timestamp": now_iso(),
        "app_id": pkg,
        "apk_path": apk_path,
        "package_name": pkg,
        "ok": True,
        "verdict": verdict,
        "final_decision": final_text,
        "fraud_category": result.fraud_category.value if result.fraud_category else "待定",
        "stages_executed": result.stages_executed,
        "exit_stage": int(result.stages_executed or 0),
        "latency_s": latency,
        "best_icon": best_icon,
        "best_launch_image": best_launch,
        "llm_interactions": result.llm_interactions,
        "api_trace": local_trace,
        "api_text_call_count": len(local_trace),
        "detector_llm_record_count": len(result.llm_interactions),
        "text_model": model_cfg.get("name", ""),
        "text_provider": model_cfg.get("provider", ""),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Gemini-only API test runner (Hierarchical pipeline)")
    parser.add_argument("--apk-input", type=str, default="", help="APK file path or directory containing APKs")
    parser.add_argument("--apk-list-file", type=str, default="", help="Text file with APK names/paths, one per line")
    parser.add_argument("--apk-root", type=str, default="/Volumes/GYC_BACKUP/must/", help="Base dir for relative APK names in --apk-list-file")
    parser.add_argument("--limit", type=int, default=0, help="Max APK files")

    parser.add_argument("--output", type=str, default="exp/API/results/gemini_only_round1")
    parser.add_argument("--resume-state", type=str, default="")
    parser.add_argument("--rows-jsonl", type=str, default="")
    parser.add_argument("--trace-jsonl", type=str, default="")

    parser.add_argument("--gemini-apikey-file", type=str, default=str(PROJECT_ROOT / "apikeys"))
    parser.add_argument("--gemini-model-name", type=str, default=DEFAULT_GEMINI_MODEL_NAME)
    parser.add_argument("--gemini-base-url", type=str, default=DEFAULT_GEMINI_BASE_URL)
    parser.add_argument("--gemini-rpm", type=int, default=5)
    parser.add_argument("--gemini-rpd", type=int, default=20)
    parser.add_argument("--gemini-max-tries", type=int, default=80)
    args = parser.parse_args()

    if not args.apk_input and not args.apk_list_file:
        raise ValueError("Provide either --apk-input or --apk-list-file")

    if "gemini" not in (args.gemini_model_name or "").lower():
        raise ValueError(f"gemini-model-name must contain 'gemini', got: {args.gemini_model_name}")

    if args.apk_list_file:
        apk_files = collect_apk_files_from_list(args.apk_list_file, args.apk_root, limit=args.limit)
    else:
        apk_files = collect_apk_files(args.apk_input, limit=args.limit)

    apk_files = dedupe_keep_order(apk_files)
    print(f"[GeminiOnly] extracted APK samples: {len(apk_files)}")

    output_dir = resolve_input_path(args.output) or os.path.abspath(args.output)
    os.makedirs(output_dir, exist_ok=True)

    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    trace_path = args.trace_jsonl or os.path.join(output_dir, f"gemini_only_trace_{ts}.jsonl")
    resume_state_path = args.resume_state or os.path.join(output_dir, "gemini_only_resume_state.json")
    rows_jsonl_path = args.rows_jsonl or os.path.join(output_dir, "gemini_only_rows.jsonl")

    keys: List[str] = []
    kf = resolve_input_path(args.gemini_apikey_file)
    if kf and os.path.exists(kf):
        keys = load_lines(kf)
    keys = dedupe_keep_order([k.strip() for k in keys if k.strip()])
    if not keys:
        env_key = os.getenv("GEMINI_API_KEY", DEFAULT_GEMINI_KEY).strip()
        if env_key:
            keys = [env_key]
    if not keys:
        raise ValueError("No Gemini API keys available")

    model_cfg = {
        "name": args.gemini_model_name,
        "api_key": keys[0],
        "provider": "openai_compatible",
        "base_url": args.gemini_base_url,
        "max_tokens": 8192,
        "max_retries": 4,
    }

    state = load_resume_state(resume_state_path, apk_files)
    state["config"] = {
        "apk_input": args.apk_input,
        "apk_list_file": args.apk_list_file,
        "apk_root": args.apk_root,
        "limit": args.limit,
        "gemini_model_name": args.gemini_model_name,
        "gemini_base_url": args.gemini_base_url,
        "gemini_rpm": args.gemini_rpm,
        "gemini_rpd": args.gemini_rpd,
        "gemini_max_tries": args.gemini_max_tries,
    }

    done_set = set(state.get("done_apks", []))
    done_set.update(load_done_from_rows_jsonl(rows_jsonl_path))

    pool = GeminiKeyPool(keys=keys, rpm=args.gemini_rpm, rpd=args.gemini_rpd)
    pool.load_state(state.get("gemini_key_pool", {}))

    all_rows: List[Dict] = []

    with open(trace_path, "w", encoding="utf-8") as trace_fh:
        _append_trace(
            trace_fh,
            {
                "timestamp": now_iso(),
                "event": "run_start",
                "sample_count": len(apk_files),
                "rows_jsonl": rows_jsonl_path,
                "resume_state": resume_state_path,
                "text_model": args.gemini_model_name,
                "gemini_only": True,
                "trace_policy": "api_text_only",
            },
        )

        for apk_path in apk_files:
            if apk_path in done_set:
                continue

            try:
                row = run_one_apk(
                    apk_path=apk_path,
                    model_cfg=model_cfg,
                    gemini_pool=pool,
                    trace_fh=trace_fh,
                    gemini_max_tries=args.gemini_max_tries,
                )
            except Exception as e:
                err = str(e)
                retryable = (
                    "gemini_pool_stop:all_rpd_exhausted" in err
                    or "gemini_pool_stop:all_keys_cooling" in err
                    or "HTTP 429" in err
                    or "HTTP 503" in err
                )
                row = {
                    "timestamp": now_iso(),
                    "app_id": Path(apk_path).stem,
                    "apk_path": apk_path,
                    "package_name": Path(apk_path).stem,
                    "ok": False,
                    "error": err,
                    "retryable": retryable,
                    "text_model": args.gemini_model_name,
                    "text_provider": "openai_compatible",
                }

            append_jsonl(rows_jsonl_path, row)
            all_rows.append(row)

            if bool(row.get("ok", False)) or not bool(row.get("retryable", False)):
                done_set.add(apk_path)

            state["done_apks"] = sorted(done_set)
            state["gemini_key_pool"] = pool.export_state()
            state["stop_reason"] = ""
            save_resume_state(resume_state_path, state)

            if "gemini_pool_stop:all_rpd_exhausted" in str(row.get("error", "")):
                state["stop_reason"] = "all_rpd_exhausted"
                save_resume_state(resume_state_path, state)
                break

        _append_trace(
            trace_fh,
            {
                "timestamp": now_iso(),
                "event": "run_end",
                "new_rows": len(all_rows),
                "done_total": len(done_set),
                "text_model": args.gemini_model_name,
                "gemini_only": True,
            },
        )

    out_json = os.path.join(output_dir, f"gemini_only_{ts}.json")
    payload = {
        "rows": all_rows,
        "meta": {
            "runner": "gemini_only_api_hierarchical",
            "text_model": args.gemini_model_name,
            "gemini_only": True,
            "trace_log": trace_path,
            "rows_jsonl": rows_jsonl_path,
            "resume_state": resume_state_path,
            "input_sample_count": len(apk_files),
            "done_total": len(done_set),
            "created_at": now_iso(),
        },
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    print(f"[GeminiOnly] output: {out_json}")
    print(f"[GeminiOnly] trace: {trace_path}")
    print(f"[GeminiOnly] rows: {rows_jsonl_path}")
    print(f"[GeminiOnly] state: {resume_state_path}")
    print(f"[GeminiOnly] done_total: {len(done_set)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
