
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


EXIT_CODES = {
    "ACCEPT": 0,
    "REVIEW": 1,
    "REJECT": 2,
}

EXIT_ERROR = 3


def sha256_of(path: Path) -> str:
    """Calcule le SHA-256 d'un fichier."""
    h = hashlib.sha256()

    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)

    return h.hexdigest()


def name_version(filename: str):
    """Extrait le nom et la version depuis le nom de l'archive."""
    stem = re.sub(
        r"\.(tar\.gz|tgz|zip|whl|tar\.bz2|tar)$",
        "",
        filename,
    )

    if "-" in stem:
        name, version = stem.rsplit("-", 1)
        return name, version

    return stem, "unknown"


def run_scan(root: Path) -> list:
    """Lance l'analyse statique du répertoire extrait."""
    return scan_directory(root)


RECOMMENDATION = {
    "ACCEPT": (
        "Installation autorisée sous réserve du respect "
        "des contrôles de sécurité."
    ),
    "REVIEW": "Revue manuelle requise avant installation.",
    "REJECT": "REJETER : ne pas installer ce paquet.",
}


def write_md(result: dict, path: Path) -> None:
    """Génère un rapport Markdown UTF-8."""

    lines = [
        f"# Rapport de scan : {result['package']} {result['version']}",
        "",
        f"- **Verdict technique : {result['verdict']}** "
        f"(score {result['score']}/100)",
        f"- **Décision GRC : {result['decision']}**",
        f"- **Recommandation :** "
        f"{RECOMMENDATION[result['decision']]}",
        f"- **Justifications :** "
        f"{' '.join(result['decision_reasons'])}",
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

        for finding in result["findings"]:
            explanation = finding["explanation"].replace("|", "\\|")

            lines.append(
                f"| {finding['rule']} | {finding['severity']} | "
                f"`{finding['file']}` | {finding['line']} | "
                f"{explanation} |"
            )

        lines += ["", "## Extraits de code", ""]

        for finding in result["findings"]:
            if finding["snippet"]:
                lines += [
                    f"**{finding['rule']}**, "
                    f"`{finding['file']}` ligne {finding['line']} :",
                    "```python",
                    finding["snippet"],
                    "```",
                    "",
                ]

    else:
        lines.append("Aucun élément suspect détecté.")

    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8",
    )


def append_audit(result: dict, path="reports/audit_log.jsonl") -> None:
    """Ajoute une entrée au journal d'audit JSONL."""

    entry = {
        "timestamp": result["timestamp"],
        "package": result["package"],
        "version": result["version"],
        "sha256": result.get("sha256"),
        "score": result["score"],
        "verdict": result["verdict"],
        "decision": result["decision"],
        "decision_reasons": result["decision_reasons"],
        "rules": sorted({
            finding["rule"]
            for finding in result["findings"]
        }),
    }

    audit_path = Path(path)
    audit_path.parent.mkdir(parents=True, exist_ok=True)

    with open(audit_path, "a", encoding="utf-8") as f:
        f.write(
            json.dumps(entry, ensure_ascii=False) + "\n"
        )


def main(argv=None) -> int:
    """Point d'entrée principal du scanner."""

    parser = argparse.ArgumentParser(prog="scanner")

    sub = parser.add_subparsers(
        dest="command",
        required=True,
    )

    scan = sub.add_parser(
        "scan",
        help="Analyser un paquet avant installation",
    )

    scan.add_argument(
        "target",
        help="Nom du paquet ou chemin vers archive/dossier",
    )

    scan.add_argument(
        "--index-url",
        help="Ex : http://localhost:8080/simple/",
    )

    scan.add_argument(
        "--json",
        dest="json_out",
    )

    scan.add_argument(
        "--md",
        dest="md_out",
    )

    args = parser.parse_args(argv)

    tmp_dirs = []

    try:
        target = Path(args.target)

        if target.exists():
            archive = target

        else:
            if not args.index_url:
                print(
                    "Erreur : --index-url requis pour un nom de paquet",
                    file=sys.stderr,
                )
                return EXIT_ERROR

            archive = fetch_package(
                args.target,
                args.index_url,
            )

            tmp_dirs.append(archive.parent)

        root = extract_archive(archive)

        if archive.is_file():
            tmp_dirs.append(root)

        name, version = name_version(archive.name)

        findings = (
            run_scan(root)
            + check_name(name)
        )

        # Calcul du risque technique
        score, verdict = compute_verdict(findings)

        # Application de la politique GRC
        policy_result = evaluate_policy(score)

        result = {
            "package": name,
            "version": version,
            "sha256": (
                sha256_of(archive)
                if archive.is_file()
                else None
            ),
            "score": score,
            "verdict": verdict,
            "findings": findings,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "decision": policy_result["decision"],
            "decision_reasons": policy_result["reasons"],
        }

        # Génération du rapport JSON
        if args.json_out:
            json_path = Path(args.json_out)
            json_path.parent.mkdir(
                parents=True,
                exist_ok=True,
            )

            json_path.write_text(
                json.dumps(
                    result,
                    indent=2,
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )

        # Génération du rapport Markdown
        if args.md_out:
            write_md(
                result,
                Path(args.md_out),
            )

        # Journalisation
        append_audit(result)

        print(
            f"[{verdict}] {name} {version} "
            f"- score {score} - {len(findings)} finding(s)"
        )

        return EXIT_CODES[policy_result["decision"]]

    except (FetchError, ExtractionError) as error:
        print(
            f"Erreur : {error}",
            file=sys.stderr,
        )
        return EXIT_ERROR

    finally:
        for directory in tmp_dirs:
            if directory.name.startswith("scg_"):
                shutil.rmtree(
                    directory,
                    ignore_errors=True,
                )


if __name__ == "__main__":
    sys.exit(main())
