from scanner.rules.static_rules import scan_directory


def scan_code(tmp_path, code, filename="setup.py"):
    (tmp_path / filename).write_text(code, encoding="utf-8")
    return scan_directory(tmp_path)


def rules_of(findings):
    return [f["rule"] for f in findings]


def test_sc004_exec(tmp_path):
    assert "SC-004" in rules_of(scan_code(tmp_path, "exec('print(1)')\n"))


def test_sc004_alias_b64decode(tmp_path):
    code = "from base64 import b64decode\nb64decode('aGk=')\n"
    assert "SC-004" in rules_of(scan_code(tmp_path, code))


def test_sc003_import_socket(tmp_path):
    assert "SC-003" in rules_of(scan_code(tmp_path, "import socket\n"))


def test_sc003_from_import(tmp_path):
    code = "from urllib.request import urlopen\n"
    assert "SC-003" in rules_of(scan_code(tmp_path, code))


def test_sc003_more_severe_in_setup(tmp_path):
    f = scan_code(tmp_path, "import socket\n", "setup.py")
    assert f[0]["severity"] == "high"


def test_sc005_ssh_path(tmp_path):
    code = "p = '~/.ssh/id_rsa'\n"
    assert "SC-005" in rules_of(scan_code(tmp_path, code))


def test_sc005_environ(tmp_path):
    code = "import os\nx = os.environ['HOME']\n"
    assert "SC-005" in rules_of(scan_code(tmp_path, code))


def test_sc002_cmdclass_in_setup(tmp_path):
    code = "from setuptools import setup\nsetup(name='a', cmdclass={})\n"
    assert "SC-002" in rules_of(scan_code(tmp_path, code))


def test_sc002_ignored_outside_setup(tmp_path):
    code = "def setup(**k): pass\nsetup(cmdclass={})\n"
    assert "SC-002" not in rules_of(scan_code(tmp_path, code, "other.py"))


def test_sc007_write_computed_path(tmp_path):
    code = "p = '/tmp/x'\nopen(p, 'w').write('hi')\n"
    assert "SC-007" in rules_of(scan_code(tmp_path, code))


def test_sc007_read_is_ignored(tmp_path):
    code = "open('README.md', 'r').read()\n"
    assert "SC-007" not in rules_of(scan_code(tmp_path, code))


def test_clean_setup_has_no_findings(tmp_path):
    code = (
        "from setuptools import setup\n"
        "setup(name='a', version='1.0', author='x', url='https://x.org',\n"
        "      description='d', license='MIT')\n"
    )
    assert scan_code(tmp_path, code) == []