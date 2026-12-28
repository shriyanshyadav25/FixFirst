"""Tests for training the model. Skipped unless requirements-model.txt is installed."""

import pytest

pd = pytest.importorskip("pandas")
pytest.importorskip("sklearn")

from model import train
from model.collect import CISA, NVD, describe


def flaw(text="A flaw.", **changes):
    return {"id": "CVE-2025-1", "published": "2025-01-01", "descriptions": [{"lang": "en", "value": text}], **changes}


def score(source, number):
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"
    return {"source": source, "cvssData": {"baseScore": number, "vectorString": vector}}


def test_facts_are_read():
    row = describe(flaw(
        "Unauthenticated SQL problem in the admin page.",
        metrics={"cvssMetricV31": [score(CISA, 9.9), score(NVD, 8.8), score("acme", 7.7)]},
        weaknesses=[{"description": [{"value": "CWE-89"}]}],
        affected=[{"source": "acme", "affectedData": [{"vendor": "Acme, Inc."}]}],
    ))
    assert (row["severity"], row["vendor"]) == (7.7, "acme")
    assert row["over_internet"] and row["no_account_needed"] and not row["no_click_needed"]
    assert (row["steals_data"], row["changes_data"], row["stops_service"]) == (2, 1, 0)
    assert row["sql_injection"] and row["says_no_login"] and row["says_admin"] and not row["bad_upload"]


def test_words_that_give_away_the_answer_are_ignored():
    assert not describe(flaw("A flaw. Firewall flaw exploited in the wild. More."))["says_network_device"]


@pytest.fixture
def history(monkeypatch):
    """Four flaws from one company. Only OLD is attacked before 1 April, and SOON just after."""
    monkeypatch.setattr(train, "_epss_on", lambda day: pd.Series({"SOON": 0.5, "LATE": 0.1}))
    table = pd.DataFrame({
        "id": ["OLD", "SOON", "LATE", "FUTURE"], "vendor": "acme",
        "published": ["2025-01-01", "2025-01-01", "2025-01-01", "2025-05-01"],
        "attacked": ["2025-02-01", "2025-04-01", "2025-07-01", "2025-05-02"],
        "exploit_date": [None, "2025-04-01", "2025-03-31", None],
    })
    for name in ("published", "attacked", "exploit_date"):
        table[name] = pd.to_datetime(table[name])
    return train.snapshot(table, "2025-04-01").set_index("id")


def test_snapshot_never_sees_the_future(history):
    assert list(history.index) == ["SOON", "LATE"]                     # not attacked yet, and published
    assert list(history["answer"]) == [True, False]                    # LATE is attacked after 3 months
    assert list(history["vendor_attacks"]) == [1, 1]                   # only OLD's attack was known
    assert list(history["vendor_flaws"]) == [3, 3]                     # FUTURE didn't exist yet
    assert list(history["attack_code_public"]) == [False, True]


def test_answer_is_not_one_of_the_facts():
    assert not {"answer", "attacked", "published", "id", "exploit_date"} & set(train.WITH_EPSS)


def test_position_is_counted_within_each_quarter():
    table = pd.DataFrame({"day": ["a", "a", "b", "b"]})
    assert list(train.position(table, pd.Series([1, 9, 8, 2]))) == [1.0, 0.5, 0.5, 1.0]
