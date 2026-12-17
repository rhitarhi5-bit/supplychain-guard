"""Téléchargement d'une sdist depuis un index (API simple PEP 503), SANS exécuter pip."""
import re
import tempfile
import urllib.request
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

from packaging.version import InvalidVersion, Version

MAX_DOWNLOAD = 50 * 1024 * 1024  # 50 Mo


class FetchError(Exception):
    pass


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for key, value in attrs:
                if key == "href" and value:
                    self.links.append(value)


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


def _version_of(filename: str):
    stem = re.sub(r"\.(tar\.gz|zip)$", "", filename)
    try:
        return Version(stem.rsplit("-", 1)[1])
    except (IndexError, InvalidVersion):
        return Version("0")


def fetch_package(name: str, index_url: str, dest=None, timeout: int = 30) -> Path:
    """Télécharge la dernière sdist de `name`. index_url ex : http://localhost:8080/simple/"""
    page_url = index_url.rstrip("/") + "/" + _normalize(name) + "/"
    try:
        with urllib.request.urlopen(page_url, timeout=timeout) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    except Exception as e:
        raise FetchError(f"Index inaccessible ({page_url}) : {e}") from e

    parser = _LinkParser()
    parser.feed(html)
    candidates = []
    for href in parser.links:
        url = urljoin(page_url, href).split("#")[0]
        filename = Path(urlparse(url).path).name
        if filename.endswith((".tar.gz", ".zip")):
            candidates.append((_version_of(filename), url, filename))
    if not candidates:
        raise FetchError(f"Aucune sdist trouvée pour '{name}'")

    _, url, filename = max(candidates, key=lambda c: c[0])
    dest = Path(dest) if dest else Path(tempfile.mkdtemp(prefix="scg_dl_"))
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / filename
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            data = resp.read(MAX_DOWNLOAD + 1)
    except Exception as e:
        raise FetchError(f"Échec du téléchargement : {e}") from e
    if len(data) > MAX_DOWNLOAD:
        raise FetchError("Fichier trop volumineux")
    target.write_bytes(data)
    return target
    