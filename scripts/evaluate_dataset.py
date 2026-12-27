"""CLI evaluator for external labeled forensic/CIC-IDS2017 CSV datasets (5-fold CV)."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

BACKEND = Path(__file__).resolve().parents[1] / "backend"
sys.path.insert(0, str(BACKEND))

from app.ml.external_eval import cross_validate_rf, parse_labeled_csv  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate FusionTrace Random Forest on a labeled CSV (CIC-IDS2017 or FusionTrace schema).")
    parser.add_argument("csv_path", type=Path, help="Path to authorized labeled CSV dataset")
    parser.add_argument("--schema", choices=["auto", "cic_ids2017", "tabular"], default="auto")
    parser.add_argument("--folds", type=int, default=5)
    args = parser.parse_args()

    text = args.csv_path.read_text(encoding="utf-8", errors="replace")
    rows, labels, mode, notes = parse_labeled_csv(text, schema=args.schema)
    result = cross_validate_rf(rows, labels, k=args.folds)
    print(json.dumps({"schema_detected": mode, "notes": notes, "evaluation": result}, indent=2))


if __name__ == "__main__":
    main()
