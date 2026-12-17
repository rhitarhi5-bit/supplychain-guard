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


def compute_verdict(findings: list):
    """Placeholder du scoring (étape 4)."""
    return 0, "LOW"


def write_md(result: dict, path: Path) -> None:
    lines = [
        f"# Rapport de scan : {result['package']} {result['version']}",
        f"- Verdict : **{result['verdict']}** (score {result['score']})",
        f"- SHA-256 : `{result.get('sha256', '')}`",
        f"- Findings : {len(result['findings'])}",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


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
        score, verdict = compute_verdict(findings)
        result = {
            "package": name,
            "version": version,
            "sha256": sha256_of(archive) if archive.is_file() else None,
            "score": score,
            "verdict": verdict,
            "findings": findings,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        if args.json_out:
            out = Path(args.json_out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.md_out:
            write_md(result, Path(args.md_out))

        print(f"[{verdict}] {name} {version} - score {score} - {len(findings)} finding(s)")
        return EXIT_CODES[verdict]

    except (FetchError, ExtractionError) as e:
        print(f"Erreur : {e}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        for d in tmp_dirs:
            if d.name.startswith("scg_"):
                shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
