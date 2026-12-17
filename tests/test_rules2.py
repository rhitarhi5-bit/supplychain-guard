from scanner.rules.static_rules import scan_directory
from scanner.typosquat import check_name


def rules_of(findings):
    return [f["rule"] for f in findings]


def scan_setup(tmp_path, code):
    (tmp_path / "setup.py").write_text(code, encoding="utf-8")
    return scan_directory(tmp_path)


# ---- SC-006
def test_sc006_pth_with_import(tmp_path):
    (tmp_path / "evil.pth").write_text("import os; os.system('id')\n", encoding="utf-8")
    assert rules_of(scan_directory(tmp_path)) == ["SC-006"]


def test_sc006_plain_pth_ok(tmp_path):
    (tmp_path / "paths.pth").write_text("./libs\n", encoding="utf-8")
    assert scan_directory(tmp_path) == []


# ---- SC-008
def test_sc008_poor_metadata(tmp_path):
    code = "from setuptools import setup\nsetup(name='a', version='1')\n"
    assert "SC-008" in rules_of(scan_setup(tmp_path, code))


def test_sc008_complete_metadata(tmp_path):
    code = ("from setuptools import setup\n"
            "setup(name='a', author='x', url='u', description='d', license='MIT')\n")
    assert "SC-008" not in rules_of(scan_setup(tmp_path, code))


def test_sc008_skipped_without_setup_call(tmp_path):
    assert "SC-008" not in rules_of(scan_setup(tmp_path, "x = 1\n"))


# ---- SC-009
def test_sc009_transposition_detected():
    f = check_name("reqeusts", {"requests"})
    assert rules_of(f) == ["SC-009"] and f[0]["severity"] == "high"


def test_sc009_exact_name_is_ok():
    assert check_name("requests", {"requests"}) == []


def test_sc009_prefix_detected():
    assert "SC-009" in rules_of(check_name("python-requests", {"requests"}))


def test_sc009_unrelated_name_ok():
    assert check_name("totally-different", {"requests"}) == []


def test_sc009_short_names_ignored():
    assert check_name("abc", {"abd"}) == []
    