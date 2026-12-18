"""Moteur d'analyse statique (ast). Le code analysé n'est JAMAIS exécuté."""
import ast
from pathlib import Path
import email.parser
import tomllib  # Python 3.11 minimum : vérifie avec `python --version`

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
LOW_PRIORITY_DIRS = {"tests", "test", "docs", "doc", "examples", "example", "benchmarks"}
MAX_FILE_BYTES = 2 * 1024 * 1024  # on ignore les fichiers > 2 Mo


def make_finding(rule, severity, file, line, snippet, explanation):
    return {
        "rule": rule,
        "severity": severity,
        "file": file,
        "line": line,
        "snippet": snippet,
        "explanation": explanation,
    }


def _collect_aliases(tree) -> dict:
    """Table alias -> nom réel : 'sp' -> 'subprocess', 'run' -> 'subprocess.run'."""
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
                else:
                    top = a.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


class Ctx:
    """Contexte d'analyse d'un fichier."""

    def __init__(self, relpath, source, tree):
        self.relpath = relpath
        self.lines = source.splitlines()
        self.aliases = _collect_aliases(tree)

    def snippet(self, node) -> str:
        i = getattr(node, "lineno", 1) - 1
        if 0 <= i < len(self.lines):
            return self.lines[i].strip()[:200]
        return ""

    def resolve(self, node):
        """Nom complet d'un appel, alias résolus : sp.run -> subprocess.run"""
        name = _dotted(node)
        if not name:
            return None
        first, _, rest = name.partition(".")
        full = self.aliases.get(first, first)
        return f"{full}.{rest}" if rest else full

    def finding(self, rule, severity, node, explanation):
        parts = self.relpath.split("/")
        fname = parts[-1]
        is_test_file = (
            fname.startswith("test_")
            or fname.endswith("_test.py")
            or fname == "conftest.py"
        )
        in_low = is_test_file or any(p in LOW_PRIORITY_DIRS for p in parts[:-1])

        if in_low:
            severity = "low"
            explanation += " (fichier de test/doc : peu exécuté à l'installation)"
        return make_finding(
            rule, severity, self.relpath,
            getattr(node, "lineno", 0), self.snippet(node), explanation,
        )


# ---------------------------------------------------------------- RÈGLES

OS_COMMANDS = {"os.system", "os.popen", "pty.spawn"}


def _is_command_call(name: str) -> bool:
    return (
        name.startswith("subprocess.")
        or name in OS_COMMANDS
        or name.startswith(("os.exec", "os.spawn"))
    )


def rule_sc001(tree, ctx):
    """SC-001 : exécution de commandes système."""
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ctx.resolve(node.func)
            if name and _is_command_call(name):
                out.append(ctx.finding(
                    "SC-001", "high", node,
                    f"Exécution de commande système via {name}()",
                ))
    return out


# SC-002 : override des commandes d'installation (setup.py uniquement)
def rule_sc002(tree, ctx):
    out = []
    if ctx.relpath.rsplit("/", 1)[-1] != "setup.py":
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "cmdclass":
                    out.append(ctx.finding(
                        "SC-002", "high", kw,
                        "cmdclass redéfinit une commande d'installation : "
                        "du code arbitraire peut s'exécuter lors de pip install",
                    ))
    return out


# SC-003 : modules réseau
NETWORK_MODULES = {
    "socket", "urllib", "http", "requests", "httpx", "aiohttp",
    "ftplib", "smtplib", "telnetlib", "paramiko",
}


def rule_sc003(tree, ctx):
    out = []
    is_setup = ctx.relpath.rsplit("/", 1)[-1] == "setup.py"
    # Contexte : le réseau dans setup.py est bien plus suspect que dans le code applicatif
    severity = "high" if is_setup else "medium"
    for node in ast.walk(tree):
        modules = []
        if isinstance(node, ast.Import):
            modules = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules = [node.module]
        for m in modules:
            if m.split(".")[0] in NETWORK_MODULES:
                out.append(ctx.finding(
                    "SC-003", severity, node,
                    f"Import du module réseau '{m}'"
                    + (" dans setup.py" if is_setup else ""),
                ))
    return out


# SC-004 : obfuscation et exécution dynamique
OBFUSCATION_CALLS = {
    "exec", "eval", "compile", "__import__",
    "base64.b64decode", "base64.b32decode", "base64.b16decode",
    "base64.b85decode", "base64.a85decode",
    "marshal.loads", "zlib.decompress", "codecs.decode",
}


def rule_sc004(tree, ctx):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ctx.resolve(node.func)
            if name in OBFUSCATION_CALLS:
                out.append(ctx.finding(
                    "SC-004", "high", node,
                    f"Exécution dynamique ou décodage suspect via {name}()",
                ))
    return out


# SC-005 : chemins et secrets sensibles
SENSITIVE_MARKERS = (
    ".ssh", ".aws", "/etc/passwd", "/etc/shadow",
    ".pypirc", ".npmrc", ".git-credentials", "id_rsa",
)


def rule_sc005(tree, ctx):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            hit = next((m for m in SENSITIVE_MARKERS if m in node.value), None)
            if hit:
                out.append(ctx.finding(
                    "SC-005", "high", node,
                    f"Référence à un chemin sensible ('{hit}')",
                ))
        elif isinstance(node, (ast.Attribute, ast.Name)):
            if ctx.resolve(node) == "os.environ":
                out.append(ctx.finding(
                    "SC-005", "medium", node,
                    "Lecture des variables d'environnement (secrets potentiels)",
                ))
        elif isinstance(node, ast.Call) and ctx.resolve(node.func) == "os.getenv":
            out.append(ctx.finding(
                "SC-005", "medium", node,
                "Lecture d'une variable d'environnement (os.getenv)",
            ))
    return out


# SC-007 : écriture de fichier hors du dossier du paquet
def rule_sc007(tree, ctx):
    out = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and ctx.resolve(node.func) == "open"):
            continue
        if not node.args:
            continue
        mode = None
        if (len(node.args) >= 2 and isinstance(node.args[1], ast.Constant)
                and isinstance(node.args[1].value, str)):
            mode = node.args[1].value
        for kw in node.keywords:
            if (kw.arg == "mode" and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)):
                mode = kw.value.value
        if not mode or not any(c in mode for c in "wax"):
            continue
        target = node.args[0]
        if isinstance(target, ast.Constant) and isinstance(target.value, str):
            v = target.value
            if not (v.startswith(("/", "~")) or ":" in v[:3] or ".." in v):
                continue  # écriture relative simple : on ignore
        out.append(ctx.finding(
            "SC-007", "medium", node,
            "Écriture d'un fichier dont le chemin est absolu, calculé ou "
            "hors du paquet",
        ))
    return out


# Pour ajouter une règle : écrire rule_scXXX(tree, ctx) et l'ajouter ici.
RULES = [
    rule_sc001, rule_sc002, rule_sc003, rule_sc004, rule_sc005, rule_sc007,
]

def iter_python_files(root: Path):
    for p in sorted(root.rglob("*.py")):
        rel_parts = p.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if p.is_symlink() or not p.is_file():
            continue
        if p.stat().st_size > MAX_FILE_BYTES:
            continue
        yield p


def scan_directory(root) -> list:
    root = Path(root)
    findings = []
    for path in iter_python_files(root):
        rel = path.relative_to(root).as_posix()
        source = path.read_text(encoding="utf-8", errors="replace")
        try:
            tree = ast.parse(source, filename=rel)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as e:
            findings.append(make_finding(
                "SC-000", "medium", rel, getattr(e, "lineno", 0) or 0, "",
                "Fichier Python non analysable (erreur de syntaxe, ou "
                "obfuscation volontaire)",
            ))
            continue
        ctx = Ctx(rel, source, tree)
        for rule in RULES:
            findings.extend(rule(tree, ctx))
    for rule in FILE_RULES:
        findings.extend(rule(root))
    return findings
# ---------------------------------------------------------------- RÈGLES SUR FICHIERS

def _read_small(path: Path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# SC-006 : fichiers .pth contenant du code exécutable (lancé à CHAQUE démarrage de Python)
def rule_sc006(root: Path):
    out = []
    for p in sorted(root.rglob("*.pth")):
        rel = p.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts):
            continue
        text = _read_small(p)
        if text is None:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if s.startswith(("import ", "import\t")):
                out.append(make_finding(
                    "SC-006", "high", rel.as_posix(), i, s[:200],
                    "Un fichier .pth avec une ligne 'import' exécute du code à "
                    "chaque démarrage de Python",
                ))
    return out


# SC-008 : métadonnées pauvres
META_FIELDS = ("author", "url", "description", "license")


def _meta_from_pkginfo(text):
    msg = email.parser.Parser().parsestr(text)

    def ok(*keys):
        for k in keys:
            v = (msg.get(k) or "").strip()
            if v and v.upper() != "UNKNOWN":
                return True
        return False

    return {
        "author": ok("Author", "Author-email"),
        "url": ok("Home-page", "Project-URL"),
        "description": ok("Summary"),
        "license": ok("License", "License-Expression", "License-File"),
    }


def _meta_from_pyproject(text):
    try:
        project = tomllib.loads(text).get("project")
    except (tomllib.TOMLDecodeError, ValueError):
        return None
    if not project:
        return None
    return {
        "author": bool(project.get("authors") or project.get("maintainers")),
        "url": bool(project.get("urls")),
        "description": bool(project.get("description")),
        "license": bool(project.get("license")),
    }


def _meta_from_setup_py(text):
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (_dotted(node.func) or "").split(".")[-1] == "setup":
            if any(k.arg is None for k in node.keywords):
                return None  # **kwargs : impossible de savoir
            kws = {k.arg for k in node.keywords}
            return {
                "author": bool(kws & {"author", "author_email", "maintainer"}),
                "url": bool(kws & {"url", "project_urls", "download_url"}),
                "description": "description" in kws,
                "license": "license" in kws,
            }
    return None


def _find_metadata(root: Path):
    candidates = [root] + sorted(
        d for d in root.iterdir()
        if d.is_dir() and not d.is_symlink() and d.name not in SKIP_DIRS
    )
    readers = (
        ("PKG-INFO", _meta_from_pkginfo),
        ("pyproject.toml", _meta_from_pyproject),
        ("setup.py", _meta_from_setup_py),
    )
    for cand in candidates:
        for fname, reader in readers:
            text = _read_small(cand / fname)
            if text is None:
                continue
            md = reader(text)
            if md is not None:
                return md, (cand / fname).relative_to(root).as_posix()
    return None


def rule_sc008(root: Path):
    found = _find_metadata(root)
    if not found:
        return []
    md, rel = found
    missing = [k for k in META_FIELDS if not md.get(k)]
    if len(missing) >= 3:
        return [make_finding(
            "SC-008", "low", rel, 0, "",
            "Métadonnées pauvres, champs absents : " + ", ".join(missing),
        )]
    return []


FILE_RULES = [rule_sc006, rule_sc008]

