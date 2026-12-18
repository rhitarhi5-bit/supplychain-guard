"""Calcul du score et du verdict à partir des findings."""
from pathlib import Path

import yaml

DEFAULT_CONFIG = Path(__file__).parent / "config" / "weights.yaml"

# Fichiers exécutés à l'installation : leurs findings pèsent plein pot
INSTALL_FILES = {"setup.py", "setup.cfg", "pyproject.toml"}
# Règles toujours traitées comme critiques, quel que soit le fichier
ALWAYS_FULL = {"SC-006", "SC-009"}


def load_config(path=DEFAULT_CONFIG) -> dict:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _is_install(f: dict) -> bool:
    if f["rule"] in ALWAYS_FULL:
        return True
    return f["file"].rsplit("/", 1)[-1] in INSTALL_FILES or f["file"].startswith("(")


def compute_verdict(findings: list, config=None):
    cfg = config or load_config()
    weights = cfg["weights"]
    cap = cfg["max_occurrences"]
    mult = cfg["severity_multiplier"]
    app_factor = cfg.get("non_install_factor", 0.25)
    app_cap = cfg.get("non_install_cap", 45)

    counts = {}
    install_score = 0.0
    app_score = 0.0
    for f in findings:
        install = _is_install(f)
        key = (f["rule"], install)
        counts[key] = counts.get(key, 0) + 1
        if counts[key] > cap:
            continue
        pts = weights.get(f["rule"], 10) * mult.get(f["severity"], 1.0)
        if install:
            install_score += pts
        else:
            app_score += pts * app_factor

    # Le code applicatif seul ne peut pas dépasser MEDIUM : revue manuelle, pas rejet
    app_score = min(app_score, app_cap)
    score = min(100, round(install_score + app_score))

    if score >= cfg["thresholds"]["high"]:
        verdict = "HIGH"
    elif score >= cfg["thresholds"]["medium"]:
        verdict = "MEDIUM"
    else:
        verdict = "LOW"
    return score, verdict