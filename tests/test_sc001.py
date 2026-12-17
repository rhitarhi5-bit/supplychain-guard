from scanner.rules.static_rules import scan_directory


def scan_code(tmp_path, code):
    (tmp_path / "setup.py").write_text(code, encoding="utf-8")
    return scan_directory(tmp_path)


def rules_of(findings):
    return [f["rule"] for f in findings]


def test_os_system_detected(tmp_path):
    f = scan_code(tmp_path, "import os\nos.system('whoami')\n")
    assert rules_of(f) == ["SC-001"]


def test_alias_detected(tmp_path):
    f = scan_code(tmp_path, "import subprocess as sp\nsp.run(['ls'])\n")
    assert "SC-001" in rules_of(f)


def test_from_import_detected(tmp_path):
    f = scan_code(tmp_path, "from subprocess import Popen\nPopen('ls')\n")
    assert "SC-001" in rules_of(f)


def test_clean_code_no_finding(tmp_path):
    f = scan_code(tmp_path, "import os\nprint(os.path.join('a', 'b'))\n")
    assert f == []


def test_line_number_is_correct(tmp_path):
    f = scan_code(tmp_path, "import os\n\nos.system('id')\n")
    assert f[0]["line"] == 3
    assert f[0]["file"] == "setup.py"


def test_syntax_error_is_flagged(tmp_path):
    f = scan_code(tmp_path, "def (:\n")
    assert rules_of(f) == ["SC-000"]
    