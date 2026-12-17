"""Calcul du score et du verdict à partir des findings."""
from pathlib import Path

import yaml

DEFAULT_CONFIG = Path(__file__).parent / "config" / "weights.yaml"


def load_config(path=DEFAULT_CONFIG) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def compute_verdict(findings: list, config=None):
    cfg = config or load_config()
    weights = cfg["weights"]
    cap = cfg["max_occurrences"]
    mult = cfg["severity_multiplier"]

    counts = {}
    score = 0.0
    for f in findings:
        rule = f["rule"]
        counts[rule] = counts.get(rule, 0) + 1
        if counts[rule] > cap:
            continue  # plafonnement : 50 subprocess ne font pas exploser le score
        score += weights.get(rule, 10) * mult.get(f["severity"], 1.0)

    score = min(100, round(score))
    if score >= cfg["thresholds"]["high"]:
        verdict = "HIGH"
    elif score >= cfg["thresholds"]["medium"]:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"
    return score, verdict