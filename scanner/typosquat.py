"""SC-009 : détection de typosquatting par distance d'édition."""
import re
from pathlib import Path

from rapidfuzz.distance import DamerauLevenshtein

from .rules.static_rules import make_finding

DEFAULT_LIST = Path(__file__).parent / "config" / "popular_packages.txt"
PREFIXES = ("python-", "py-")
SUFFIXES = ("-python", "-py", "-lib", "-official", "-dev", "2", "3")


def normalize(name: str) -> str:
    """Normalisation PEP 503."""
    return re.sub(r"[-_.]+", "-", name).lower()


def load_popular(path=DEFAULT_LIST) -> set:
    p = Path(path)
    if not p.is_file():
        return set()
    lines = p.read_text(encoding="utf-8").splitlines()
    return {normalize(l.strip()) for l in lines if l.strip() and not l.startswith("#")}


def _strip_affixes(n: str) -> str:
    for pre in PREFIXES:
        if n.startswith(pre):
            n = n[len(pre):]
    for suf in SUFFIXES:
        if n.endswith(suf):
            n = n[: -len(suf)]
    return n


def check_name(name: str, popular=None) -> list:
    """Retourne une liste de findings (vide si le nom est sain)."""
    n = normalize(name)
    popular = load_popular() if popular is None else {normalize(p) for p in popular}
    if len(n) < 4 or n in popular:
        return []  # nom trop court (faux positifs) ou paquet populaire lui-même

    stripped = _strip_affixes(n)
    best = None  # (distance, cible, type)
    for p in popular:
        if len(p) < 4:
            continue
        if stripped != n and stripped == p:
            cand = (0, p, "préfixe/suffixe ajouté")
        else:
            d = DamerauLevenshtein.distance(n, p)
            allowed = 1 if len(p) < 9 else 2
            if d > allowed:
                continue
            cand = (d, p, "distance d'édition")
        if best is None or cand[0] < best[0]:
            best = cand

    if not best:
        return []
    d, target, kind = best
    severity = "high" if (d <= 1) else "medium"
    return [make_finding(
        "SC-009", severity, "(nom du paquet)", 0, name,
        f"Nom très proche du paquet populaire '{target}' "
        f"({kind}, distance {d}) : typosquatting possible",
    )]
