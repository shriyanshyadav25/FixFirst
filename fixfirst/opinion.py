"""Step 4: a second opinion from FixFirst's own model (see MODEL.md)."""

import csv
import gzip
import json
from pathlib import Path

SCORES_FILE = Path(__file__).resolve().parent / "model_scores.csv.gz"
RESULTS_FILE = Path(__file__).resolve().parent / "model_results.json"


def get_opinions():
    """Return {flaw id: place}, where 0.01 means the top 1% of all flaws by chance of attack."""
    if not SCORES_FILE.exists():
        return {}
    with gzip.open(SCORES_FILE, "rt", encoding="utf-8", newline="") as file:
        return {row["id"]: float(row["place"]) for row in csv.DictReader(file)}


def get_results():
    """Return how the model did in its test, or None if it hasn't been trained."""
    return json.loads(RESULTS_FILE.read_text(encoding="utf-8")) if RESULTS_FILE.exists() else None
