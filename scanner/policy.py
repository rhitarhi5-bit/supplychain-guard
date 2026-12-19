
"""Application de la politique GRC Supplychain-Guard."""

from pathlib import Path

import yaml


DEFAULT_POLICY = Path(__file__).parent / "config" / "policy.yaml"


def load_policy(path=DEFAULT_POLICY):
    """Charge et valide la politique GRC."""
    with open(path, encoding="utf-8") as f:
        policy = yaml.safe_load(f)

    if not isinstance(policy, dict) or "thresholds" not in policy:
        raise ValueError("Configuration de politique invalide.")

    for level in ("low", "medium", "high"):
        if level not in policy["thresholds"]:
            raise ValueError(f"Seuil manquant : {level}")

    return policy


def evaluate_policy(score, policy=None, checks=None):
    """
    Transforme le score technique en décision GRC.

    checks contient uniquement des contrôles réellement vérifiés.
    Exemple : {"unauthorized_source": True}
    """
    cfg = policy or load_policy()
    checks = checks or {}

    thresholds = cfg["thresholds"]
    reasons = []

    # Contrôles explicites confirmés
    reject_conditions = {
        "confirmed_typosquatting":
            "Usurpation de nom de paquet confirmée.",
        "confirmed_malicious_install_script":
            "Comportement malveillant d'installation confirmé.",
        "unauthorized_source":
            "Source du paquet non autorisée.",
    }

    review_conditions = {
        "unknown_maintainer":
            "Mainteneur non suffisamment vérifié.",
        "new_package":
            "Nouveau paquet nécessitant une vérification.",
    }

    for condition, reason in reject_conditions.items():
        if checks.get(condition) is True:
            reasons.append(reason)

    if reasons:
        return {"decision": "REJECT", "reasons": reasons}

    for condition, reason in review_conditions.items():
        if checks.get(condition) is True:
            reasons.append(reason)

    if score >= thresholds["high"]["min"]:
        decision = "REJECT"
        reasons.append("Score de risque élevé.")
    elif score >= thresholds["medium"]["min"]:
        decision = "REVIEW"
        reasons.append("Score de risque moyen.")
    else:
        decision = "ACCEPT"
        reasons.append("Score de risque faible.")

    # Une vérification complémentaire peut imposer REVIEW,
    # mais ne peut pas annuler un REJECT.
    if reasons and decision == "ACCEPT" and any(
        checks.get(condition) is True
        for condition in review_conditions
    ):
        decision = "REVIEW"

    return {"decision": decision, "reasons": reasons}
