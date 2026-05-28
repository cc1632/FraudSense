

import json
import importlib
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRAUD_PROJECT = PROJECT_ROOT / "Prompts" / "fraud_detection_project"
sys.path.insert(0, str(FRAUD_PROJECT))

from api_model_matrix import model_matrix

try:
    llm_call = importlib.import_module("fraud_detection.detector.llm_client").llm_call
except Exception as e:
    raise ImportError(
        "Failed to load fraud_detection.detector.llm_client. "
        f"Ensure path exists: {FRAUD_PROJECT}"
    ) from e


def main() -> int:
    prompt = "Reply exactly: OK"
    rows = []

    items = list(model_matrix().items())
    items.reverse()  

    for key, cfg in items:
        try:
            resp = llm_call(prompt, cfg, system_prompt="You are a strict echo assistant.")
            content = (resp.get("content", "") or "").strip()
            if not content:
                raise ValueError("Empty response content")
            rows.append(
                {
                    "model_key": key,
                    "model_name": cfg["name"],
                    "ok": True,
                    "tokens_in": resp.get("tokens_in", 0),
                    "tokens_out": resp.get("tokens_out", 0),
                    "preview": content[:120],
                }
            )
        except Exception as e:
            rows.append(
                {
                    "model_key": key,
                    "model_name": cfg["name"],
                    "ok": False,
                    "error": str(e),
                }
            )

    print(json.dumps(rows, ensure_ascii=False, indent=2))
    
    if any(not r.get("ok") for r in rows):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
