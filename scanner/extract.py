"""Extraction sécurisée d'une archive de paquet (protection path traversal)."""
import tarfile
import tempfile
import zipfile
from pathlib import Path

MAX_FILES = 5000
MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 Mo


class ExtractionError(Exception):
    pass


def _is_within(base: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False


def _extract_tar(archive: Path, dest: Path) -> None:
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        if len(members) > MAX_FILES:
            raise ExtractionError("Trop de fichiers dans l'archive")
        if sum(m.size for m in members) > MAX_TOTAL_BYTES:
            raise ExtractionError("Archive trop volumineuse (zip bomb ?)")
        safe = []
        for m in members:
            if not _is_within(dest, dest / m.name):
                raise ExtractionError(f"Path traversal détecté : {m.name}")
            if m.issym() or m.islnk():
                raise ExtractionError(f"Lien symbolique refusé : {m.name}")
            if m.isdev():
                continue  # on ignore les fichiers spéciaux
            safe.append(m)
        kwargs = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
        tar.extractall(dest, members=safe, **kwargs)


def _extract_zip(archive: Path, dest: Path) -> None:
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES:
            raise ExtractionError("Trop de fichiers dans l'archive")
        if sum(i.file_size for i in infos) > MAX_TOTAL_BYTES:
            raise ExtractionError("Archive trop volumineuse (zip bomb ?)")
        for i in infos:
            if not _is_within(dest, dest / i.filename):
                raise ExtractionError(f"Path traversal détecté : {i.filename}")
        zf.extractall(dest)


def extract_archive(source, dest=None) -> Path:
    """Retourne le dossier à analyser. Si `source` est un dossier, il est renvoyé tel quel."""
    source = Path(source)
    if source.is_dir():
        return source
    if not source.is_file():
        raise ExtractionError(f"Introuvable : {source}")
    dest = Path(dest) if dest else Path(tempfile.mkdtemp(prefix="scg_"))
    dest.mkdir(parents=True, exist_ok=True)
    name = source.name.lower()
    try:
        if name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar")):
            _extract_tar(source, dest)
        elif name.endswith((".zip", ".whl")):
            _extract_zip(source, dest)
        else:
            raise ExtractionError(f"Format non supporté : {source.name}")
    except (tarfile.TarError, zipfile.BadZipFile) as e:
        raise ExtractionError(f"Archive corrompue : {e}") from e
    return dest
    