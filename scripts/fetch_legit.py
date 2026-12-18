"""Télécharge les sdist de paquets légitimes depuis pypi.org (sans exécuter pip)."""
from pathlib import Path

from scanner.fetch import fetch_package

PACKAGES = ["requests", "flask", "click", "six", "urllib3"]
DEST = Path("tests/legit")

for name in PACKAGES:
    try:
        path = fetch_package(name, "https://pypi.org/simple/", dest=DEST)
        print("OK  ", path.name)
    except Exception as e:
        print("ECHEC", name, "-", e)
