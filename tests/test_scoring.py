from scanner.scoring import compute_verdict


def f(rule, sev="high", file="setup.py"):
    return {"rule": rule, "severity": sev, "file": file}


def test_no_findings_is_low():
    assert compute_verdict([]) == (0, "LOW")


def test_trojan_package_is_high():
    findings = [
        f("SC-002"),
        f("SC-007", "medium", "setup.py"),
        f("SC-008", "low", "PKG-INFO"),
        f("SC-009", "high", "(nom du paquet)"),
    ]
    assert compute_verdict(findings)[1] == "HIGH"


def test_cap_per_rule_in_setup():
    many = [f("SC-001") for _ in range(50)]
    assert compute_verdict(many)[0] == 90  # 3 x 30


def test_app_code_capped_below_high():
    many = [f(r, "high", "pkg/core.py") for r in
            ("SC-001", "SC-003", "SC-004", "SC-005", "SC-007") for _ in range(10)]
    score, verdict = compute_verdict(many)
    assert score <= 45 and verdict == "MEDIUM"


def test_single_network_import_is_low():
    assert compute_verdict([f("SC-003", "medium", "pkg/http.py")])[1] == "LOW"