"""Moteur d'analyse statique (ast). Le code analysé n'est JAMAIS exécuté."""
import ast
from pathlib import Path

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv"}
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


# Pour ajouter une règle : écrire rule_scXXX(tree, ctx) et l'ajouter ici.
RULES = [rule_sc001]


# ---------------------------------------------------------------- MOTEUR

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
    return findings
