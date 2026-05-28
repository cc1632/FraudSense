#!/usr/bin/env python3


from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, List

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from src.scam_intent.hierarchical_fraud import DecisionResult, HierarchicalFraudDetector


def resolve_apk_path(raw_path: str) -> str:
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


def load_samples(data_json: str, apk_dir: str, default_label: int, limit: int) -> List[Dict]:
    samples: List[Dict] = []
    skipped_missing = 0

    
    if apk_dir:
        resolved_dir = resolve_apk_path(apk_dir)
        if not resolved_dir or not os.path.isdir(resolved_dir):
            raise ValueError(f"apk_dir is not a valid directory: {apk_dir}")
        for apk_path in sorted(glob.glob(os.path.join(resolved_dir, "**", "*.apk"), recursive=True)):
            samples.append({"apk_path": apk_path, "label": int(default_label)})
    elif data_json:
        with open(data_json, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError("data_json must be a JSON array")
        for row in data:
            apk_path = row.get("apk_path") or row.get("path") or row.get("file")
            resolved_apk = resolve_apk_path(apk_path)
            if not resolved_apk:
                skipped_missing += 1
                continue
            label = int(row.get("label", default_label))
            samples.append({"apk_path": resolved_apk, "label": label})
    else:
        raise ValueError("--apk-dir is required (directory input mode)")

    if limit > 0:
        samples = samples[:limit]
    if skipped_missing:
        print(f"[load_samples] Skipped entries due to missing apk path: {skipped_missing}")
    if not samples:
        raise ValueError("No valid APK samples found")
    return samples


def compute_metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, float]:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)

    total = max(len(y_true), 1)
    acc = (tp + tn) / total
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = (2 * prec * rec) / max(prec + rec, 1e-12)
    return {
        "acc": acc,
        "prec": prec,
        "rec": rec,
        "f1": f1,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
    }


def pct(v: float) -> float:
    return round(v * 100, 1)


def run_variant(samples: List[Dict], variant: str, stage: str, feature_flags: Dict[str, bool],
                cache_dir: str, include_llm_details: bool = True, external_cache_dir: str = "") -> Dict:
    detector = HierarchicalFraudDetector(
        feature_ablation=feature_flags,
        enable_multimodal_cache=True,
        multimodal_cache_dir=cache_dir,
        external_cache_dir=external_cache_dir,
    )

    y_true: List[int] = []
    y_pred: List[int] = []
    vision_calls = 0
    vision_cache_hits = 0
    sample_results: List[Dict] = []

    for s in samples:
        r = detector.analyze(s["apk_path"])
        pred = 1 if r.final_decision == DecisionResult.SCAM else 0
        y_true.append(int(s["label"]))
        y_pred.append(pred)

        for call in r.llm_interactions:
            if call.get("has_image"):
                vision_calls += 1
                if call.get("cache_hit"):
                    vision_cache_hits += 1

        sample_row = {
            "apk_path": s["apk_path"],
            "label": int(s["label"]),
            "prediction": pred,
            "final_decision": r.final_decision.value,
            "stages_executed": r.stages_executed,
            "exit_stage": getattr(r, "exit_stage", r.stages_executed),
        }
        if include_llm_details:
            sample_row["llm_interactions"] = r.llm_interactions
        sample_results.append(sample_row)

    m = compute_metrics(y_true, y_pred)
    return {
        "variant": variant,
        "assigned_stage": stage,
        "acc": pct(m["acc"]),
        "prec": pct(m["prec"]),
        "rec": pct(m["rec"]),
        "f1": pct(m["f1"]),
        "f1_raw": m["f1"],
        "vision_calls": vision_calls,
        "vision_cache_hits": vision_cache_hits,
        "feature_ablation": feature_flags,
        "samples": sample_results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Feature-level ablation (5 requested feature groups)")
    parser.add_argument("--data-json", type=str, default="", help="(Deprecated) JSON array with apk_path/path/file and label")
    parser.add_argument("--apk-dir", type=str, default="", help="APK directory (directory input mode, preferred)")
    parser.add_argument("--default-label", type=int, default=0, help="Fallback label when missing")
    parser.add_argument("--limit", type=int, default=0, help="Max number of samples to evaluate")
    parser.add_argument("--output-dir", type=str, default="exp/ablation/results")
    parser.add_argument("--cache-dir", type=str, default="data/outputs/multimodal_cache")
    parser.add_argument("--external-cache-dir", type=str, default="",
                        help="External cache dir for cached vision results (e.g. testurls_test)")
    parser.add_argument("--include-llm-details", action="store_true", default=True,
                        help="Include per-sample LLM prompt/response traces in output JSON")
    parser.add_argument("--no-include-llm-details", action="store_false", dest="include_llm_details",
                        help="Do not include per-sample LLM prompt/response traces")
    args = parser.parse_args()

    samples = load_samples(args.data_json, args.apk_dir, args.default_label, args.limit)

    base_flags = {
        "text": False,
        "brand_verification": False,
        "multimodal": False,
        "framework_functionality": False,
        "encryption_obfuscation": False,
    }

    variants = [
        ("Full Model", "—", dict(base_flags)),
        ("w/o Text", "Stage 1", {**base_flags, "text": True}),
        ("w/o Impersonation Verification", "Stage 1", {**base_flags, "brand_verification": True}),
        ("w/o Multimodal", "Stage 1", {**base_flags, "multimodal": True}),
        ("w/o Framework Functionality", "Stage 2", {**base_flags, "framework_functionality": True}),
        ("w/o Encryption & Obfuscation", "Stage 2/3", {**base_flags, "encryption_obfuscation": True}),
    ]

    rows = []
    for variant_name, stage, flags in variants:
        print(f"[Feature Ablation] Running: {variant_name} ({len(samples)} samples)")
        rows.append(run_variant(samples, variant_name, stage, flags, args.cache_dir, args.include_llm_details, args.external_cache_dir))

    baseline = next((r for r in rows if r["variant"] == "Full Model"), None)
    baseline_f1 = baseline["f1_raw"] if baseline else 0.0
    for r in rows:
        if r["variant"] == "Full Model":
            r["delta_f1"] = None
        else:
            r["delta_f1"] = round((r["f1_raw"] - baseline_f1) * 100, 1)

    os.makedirs(args.output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(args.output_dir, f"feature_ablation_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)

    print("\n=== Table 5: Feature-level Ablation ===")
    print("Variant | Assigned Stage | Acc | Prec | Rec | F1 | ΔF1 | VisionCalls | CacheHits")
    for r in rows:
        delta = "—" if r["delta_f1"] is None else r["delta_f1"]
        print(
            f"{r['variant']} | {r['assigned_stage']} | {r['acc']} | {r['prec']} | {r['rec']} | {r['f1']} | "
            f"{delta} | {r['vision_calls']} | {r['vision_cache_hits']}"
        )
    print(f"[Feature Ablation] Output: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
