import pytest

from scanner.policy import evaluate_policy, load_policy


@pytest.mark.parametrize(
    "score, expected",
    [
        (0, "ACCEPT"),
        (10, "ACCEPT"),
        (29, "ACCEPT"),
        (30, "REVIEW"),
        (40, "REVIEW"),
        (59, "REVIEW"),
        (60, "REJECT"),
        (76, "REJECT"),
        (100, "REJECT"),
    ],
)
def test_score_thresholds(score, expected):
    result = evaluate_policy(score)
    assert result["decision"] == expected
    assert len(result["reasons"]) > 0


def test_load_policy():
    policy = load_policy()
    assert "thresholds" in policy
    assert policy["thresholds"]["low"]["min"] == 0
    assert policy["thresholds"]["medium"]["min"] == 30
    assert policy["thresholds"]["high"]["min"] == 60


@pytest.mark.parametrize(
    "condition",
    [
        "confirmed_typosquatting",
        "confirmed_malicious_install_script",
        "unauthorized_source",
    ],
)
def test_confirmed_reject_conditions(condition):
    result = evaluate_policy(10, checks={condition: True})
    assert result["decision"] == "REJECT"


@pytest.mark.parametrize(
    "condition",
    [
        "unknown_maintainer",
        "new_package",
    ],
)
def test_review_conditions(condition):
    result = evaluate_policy(10, checks={condition: True})
    assert result["decision"] == "REVIEW"


def test_reject_has_priority_over_review():
    result = evaluate_policy(
        10,
        checks={
            "unauthorized_source": True,
            "unknown_maintainer": True,
        },
    )
    assert result["decision"] == "REJECT"


def test_high_score_cannot_be_downgraded():
    result = evaluate_policy(
        80,
        checks={"unknown_maintainer": True},
    )
    assert result["decision"] == "REJECT"


def test_false_checks_do_not_trigger_rejection():
    result = evaluate_policy(
        10,
        checks={"unauthorized_source": False},
    )
    assert result["decision"] == "ACCEPT"
