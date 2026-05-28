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
    candidate = os.path.join(str(PROJECT_ROOT), raw_path)
    if os.path.exists(candidate):
        return os.path.abspath(candidate)
    return ""


def load_samples(apk_dir: str, data_json: str, default_label: int, limit: int) -> List[Dict]:
    samples: List[Dict] = []
    if apk_dir:
        resolved = resolve_apk_path(apk_dir)
        if not resolved or not os.path.isdir(resolved):
            raise ValueError(f"apk_dir is not a valid directory: {apk_dir}")
        for p in sorted(glob.glob(os.path.join(resolved, "**", "*.apk"), recursive=True)):
            samples.append({"apk_path": p, "label": default_label})
    elif data_json:
        with open(data_json, "r", encoding="utf-8") as f:
            data = json.load(f)
        for row in data:
            apk_path = resolve_apk_path(row.get("apk_path") or row.get("path") or row.get("file") or "")
            if apk_path:
                samples.append({"apk_path": apk_path, "label": int(row.get("label", default_label))})
    else:
        raise ValueError("--apk-dir or --data-json is required")
    if limit > 0:
        samples = samples[:limit]
    if not samples:
        raise ValueError("No valid APK samples found")
    return samples


def compute_metrics(y_true: List[int], y_pred: List[int]) -> Dict:
    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    total = max(len(y_true), 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {"acc": (tp + tn) / total, "prec": prec, "rec": rec,
            "f1": (2 * prec * rec) / max(prec + rec, 1e-12),
            "tp": tp, "tn": tn, "fp": fp, "fn": fn}


def main() -> int:
    parser = argparse.ArgumentParser(description="Feature ablation: w/o Encryption & Obfuscation")
    parser.add_argument("--apk-dir", type=str, default="")
    parser.add_argument("--data-json", type=str, default="")
    parser.add_argument("--default-label", type=int, default=0)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--output-dir", type=str, default="exp/ablation/results")
    parser.add_argument("--cache-dir", type=str, default="data/outputs/multimodal_cache")
    parser.add_argument("--external-cache-dir", type=str, default="",
                        help="External cache dir for cached vision results")
    parser.add_argument("--include-llm-details", action="store_true", default=True)
    parser.add_argument("--no-include-llm-details", action="store_false", dest="include_llm_details")
    args = parser.parse_args()

    samples = load_samples(args.apk_dir, args.data_json, args.default_label, args.limit)

    feature_ablation = {
        "text": False,
        "brand_verification": False,
        "multimodal": False,
        "framework_functionality": False,
        "encryption_obfuscation": True,  
    }

    detector = HierarchicalFraudDetector(
        feature_ablation=feature_ablation,
        enable_multimodal_cache=True,
        multimodal_cache_dir=args.cache_dir,
        external_cache_dir=args.external_cache_dir,
    )

    y_true, y_pred = [], []
    sample_results = []

    for i, s in enumerate(samples, 1):
        print(f"[w/o Encryption] ({i}/{len(samples)}) {os.path.basename(s['apk_path'])}")
        r = detector.analyze(s["apk_path"])
        pred = 1 if r.final_decision == DecisionResult.SCAM else 0
        y_true.append(int(s["label"]))
        y_pred.append(pred)

        row = {
            "apk_path": s["apk_path"],
            "label": int(s["label"]),
            "prediction": pred,
            "final_decision": r.final_decision.value,
            "stages_executed": r.stages_executed,
        }
        if args.include_llm_details:
            row["llm_interactions"] = r.llm_interactions
        sample_results.append(row)

    m = compute_metrics(y_true, y_pred)
    result = {
        "variant": "w/o Encryption & Obfuscation",
        "assigned_stage": "Stage 2/3",
        "feature_ablation": feature_ablation,
        "acc": round(m["acc"] * 100, 1),
        "prec": round(m["prec"] * 100, 1),
        "rec": round(m["rec"] * 100, 1),
        "f1": round(m["f1"] * 100, 1),
        "tp": m["tp"], "tn": m["tn"], "fp": m["fp"], "fn": m["fn"],
        "num_samples": len(samples),
        "samples": sample_results,
    }

    os.makedirs(args.output_dir, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = os.path.join(args.output_dir, f"ablation_wo_encryption_{ts}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print(f"\n=== w/o Encryption & Obfuscation Results ===")
    print(f"Acc={result['acc']}  Prec={result['prec']}  Rec={result['rec']}  F1={result['f1']}")
    print(f"Output: {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
