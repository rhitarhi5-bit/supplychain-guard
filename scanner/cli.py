"""CLI : python -m scanner.cli scan <nom_ou_chemin> --index-url URL --json out.json --md out.md"""
import argparse
import hashlib
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from .extract import ExtractionError, extract_archive
from .fetch import FetchError, fetch_package
from .rules.static_rules import scan_directory
from .typosquat import check_name
from .scoring import compute_verdict
from .policy import evaluate_policy

EXIT_CODES = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
EXIT_ERROR = 3


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def name_version(filename: str):
    stem = re.sub(r"\.(tar\.gz|tgz|zip|whl|tar\.bz2|tar)$", "", filename)
    if "-" in stem:
        n, v = stem.rsplit("-", 1)
        return n, v
    return stem, "unknown"


def run_scan(root: Path) -> list:
    return scan_directory(root)



RECOMMENDATION = {
    "ACCEPT": "Installation autorisée sous réserve du respect des contrôles de sécurité.",
    "REVIEW": "Revue manuelle requise avant installation.",
    "REJECT": "REJETER : ne pas installer ce paquet.",
}


def write_md(result: dict, path: Path) -> None:
    lines = [
         f"# Rapport de scan : {result['package']} {result['version']}",
        "",
         f"- **Verdict technique : {result['verdict']}** (score {result['score']}/100)",
         f"- **Décision GRC : {result['decision']}**",
         f"- **Recommandation :** {RECOMMENDATION[result['decision']]}",
         f"- **Justifications :** {' '.join(result['decision_reasons'])}",
        f"- SHA-256 : `{result.get('sha256') or 'n/a'}`",
        f"- Date : {result['timestamp']}",
        f"- Nombre de findings : {len(result['findings'])}",
        "",
    ]
    if result["findings"]:
        lines += [
            "## Éléments suspects",
            "",
            "| Règle | Gravité | Fichier | Ligne | Explication |",
            "|---|---|---|---|---|",
        ]
        for f in result["findings"]:
            expl = f["explanation"].replace("|", "\\|")
            lines.append(
                f"| {f['rule']} | {f['severity']} | `{f['file']}` | "
                f"{f['line']} | {expl} |"
            )
        lines += ["", "## Extraits de code", ""]
        for f in result["findings"]:
            if f["snippet"]:
                lines += [
                    f"**{f['rule']}**, `{f['file']}` ligne {f['line']} :",
                    "```python",
                    f["snippet"],
                    "```",
                    "",
                ]
    else:
        lines.append("Aucun élément suspect détecté.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

def append_audit(result: dict, path="reports/audit_log.jsonl") -> None:
    entry = {
        "timestamp": result["timestamp"],
        "package": result["package"],
        "version": result["version"],
        "sha256": result.get("sha256"),
        "score": result["score"],
        "verdict": result["verdict"],
        "decision": result["decision"],
        "decision_reasons": result["decision_reasons"],
        "rules": sorted({f["rule"] for f in result["findings"]}),
    }
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")    


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="scanner")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Analyser un paquet avant installation")
    scan.add_argument("target", help="nom du paquet ou chemin vers archive/dossier")
    scan.add_argument("--index-url", help="ex : http://localhost:8080/simple/")
    scan.add_argument("--json", dest="json_out")
    scan.add_argument("--md", dest="md_out")
    args = parser.parse_args(argv)

    tmp_dirs = []
    try:
        target = Path(args.target)
        if target.exists():
            archive = target
        else:
            if not args.index_url:
                print("Erreur : --index-url requis pour un nom de paquet", file=sys.stderr)
                return EXIT_ERROR
            archive = fetch_package(args.target, args.index_url)
            tmp_dirs.append(archive.parent)

        root = extract_archive(archive)
        if archive.is_file():
            tmp_dirs.append(root)

        name, version = name_version(archive.name)
        findings = run_scan(root) + check_name(name)

        # Calcul du risque technique
        score, verdict = compute_verdict(findings)

        # Application de la politique GRC
        policy_result = evaluate_policy(score)

        result = {
            "package": name,
            "version": version,
            "sha256": sha256_of(archive) if archive.is_file() else None,
            "score": score,
            "verdict": verdict,
            "findings": findings,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "decision": policy_result["decision"],
            "decision_reasons": policy_result["reasons"],
        }

        if args.json_out:
            out = Path(args.json_out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.md_out:
            write_md(result, Path(args.md_out))

        append_audit(result)
        print(f"[{verdict}] {name} {version} - score {score} - {len(findings)} finding(s)")
        return {
             "ACCEPT": 0,
             "REVIEW": 1,
             "REJECT": 2,
               }[policy_result["decision"]]

    except (FetchError, ExtractionError) as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        for d in tmp_dirs:
            if d.name.startswith("scg_"):
                shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
