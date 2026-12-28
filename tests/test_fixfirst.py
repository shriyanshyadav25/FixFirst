"""Run with: python -m pytest

These tests never use the internet. They use small made-up examples instead.
"""

import gzip
import json
import os
import sys
from pathlib import Path

import pytest
import requests

from fixfirst import __main__, feeds
from fixfirst.opinion import get_opinions, get_results
from fixfirst.page import in_words, make_page
from fixfirst.ranking import percent, rank, short
from fixfirst.reader import Flaw, ReportError, read_report
from fixfirst.usage import check_usage

SAMPLE_CODE = str(Path(__file__).parent.parent / "samples" / "pygoat-code")
SAMPLE = str(Path(__file__).parent.parent / "samples" / "pygoat.json")
CHANCES = {"CVE-LIKELY": 0.5, "CVE-RARE": 0.001, "CVE-USED": 0.02}
USED = {"CVE-USED": {"since": "2024-01-31", "product": "Acme Mail", "ransomware": True}}


def finding(id="CVE-RARE", package="django", severity=7.5, **changes):
    """One made-up Trivy warning."""
    return {
        "VulnerabilityID": id, "PkgName": package, "InstalledVersion": "1.0", "FixedVersion": "1.1",
        "Title": f"Problem in {package}", "Severity": "HIGH", "CVSS": {"nvd": {"V3Score": severity}},
        "PrimaryURL": f"https://example.com/{id}", **changes,
    }


@pytest.fixture
def read(tmp_path):
    """Save made-up warnings as a Trivy report, then read it. Each argument is one scanned file."""
    def save_and_read(*files):
        results = [{"Target": f"file{n}.txt", "Vulnerabilities": items} for n, items in enumerate(files)]
        path = tmp_path / "scan.json"
        path.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "/home/me/shop", "Results": results}))
        return read_report(path)
    return save_and_read


# --- Reading the report ---

def test_repeated_flaws_are_merged(read):
    scan = read([finding(package="Django")], [finding(package="django", InstalledVersion="2.0")])
    assert scan.warnings == 2
    assert len(scan.flaws) == 1
    assert scan.flaws[0].places == [
        {"file": "file0.txt", "installed": "1.0"}, {"file": "file1.txt", "installed": "2.0"},
    ]


def test_report_keeps_only_the_folder_name(read):
    assert read([finding()]).name == "shop"


def test_severity_uses_the_most_trusted_score(read):
    scores = {"redhat": {"V3Score": 5.0}, "nvd": {"V3Score": 9.1, "V40Score": 3.0}}
    assert read([finding(CVSS=scores)]).flaws[0].severity == 9.1


def test_severity_is_guessed_only_when_there_is_no_score(read):
    flaw = read([finding(CVSS=None, Severity="CRITICAL")]).flaws[0]
    assert (flaw.severity, flaw.severity_guessed) == (9.5, True)


@pytest.mark.parametrize("report", [{}, {"SchemaVersion": 2}, {"SchemaVersion": 2, "Results": [{"Target": "a"}]}])
def test_an_unchecked_project_is_never_called_safe(tmp_path, report):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(report))
    with pytest.raises(ReportError):
        read_report(path)


def test_report_saved_by_windows_powershell(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Vulnerabilities": [finding()]}]}), encoding="utf-16")
    assert len(read_report(path).flaws) == 1


# --- Checking the code ---

@pytest.fixture
def use(tmp_path):
    """Save a small project, then say how it uses the package in shop/requirements.txt."""
    def save_and_check(package, files, listed_in="shop/requirements.txt"):
        for name, text in files.items():
            path = tmp_path / "project" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        flaw = Flaw(id="CVE-LIKELY", package=package, fixed="", title="", link="", severity=8.0,
                    severity_guessed=False, places=[{"file": listed_in, "installed": "1.0"}])
        check_usage(tmp_path / "project", [flaw])
        return flaw
    return save_and_check


@pytest.mark.parametrize("package, code", [
    ("requests", "import requests"),
    ("pillow", "from PIL import Image"),
    ("PyYAML", "def load():\n    import yaml as y"),
    ("protobuf", "from google import protobuf"),
    ("python-dotenv", "from dotenv import load_dotenv"),
    ("django-allauth", 'INSTALLED_APPS = ["allauth.account"]'),
])
def test_package_is_found_in_code(use, package, code):
    flaw = use(package, {"shop/a.py": "\n" + code})
    assert flaw.use == "used"
    assert flaw.places[0]["used_at"].startswith("shop/a.py, line ")


def test_similar_names_and_comments_do_not_count(use):
    code = "import requests_mock\nfrom . import requests\n# import requests\nx = 'we use requests here'"
    assert use("requests", {"shop/a.py": code}).use == "not seen"


def test_notebooks_are_read(use):
    cells = [{"cell_type": "markdown", "source": ["# import flask"]},
             {"cell_type": "code", "source": ["!pip install x\n", "pip install y\n", "import requests"]}]
    flaw = use("requests", {"shop/a.ipynb": json.dumps({"cells": cells})})
    assert flaw.places[0]["used_at"] == "shop/a.ipynb, cell 2"
    assert use("flask", {}).use == "not seen"


def test_each_app_is_checked_against_its_own_list(use):
    files = {"shop/a.py": "x = 1", "shop/admin/requirements.txt": "", "shop/admin/b.py": "import flask",
             "shop/venv/pyvenv.cfg": "", "shop/venv/c.py": "import flask"}
    assert use("flask", files).use == "not seen"


@pytest.mark.parametrize("files, listed_in", [
    ({"shop/a.py": "print 'old Python 2 code'"}, "shop/requirements.txt"),
    ({"shop/a.ipynb": "damaged"}, "shop/requirements.txt"),
    ({"other/a.py": "x = 1"}, "shop/requirements.txt"),
    ({"shop/a.py": "x = 1"}, "shop/package-lock.json"),
])
def test_unknown_is_never_called_unused(use, files, listed_in):
    flaw = use("flask", files, listed_in)
    assert flaw.use == "unknown"
    assert rank([flaw], {}, CHANCES)[0].risk == pytest.approx(40)


def test_risk_is_halved_when_no_use_is_seen(use):
    flaw = rank([use("flask", {"shop/a.py": "x = 1"})], {}, CHANCES)[0]
    assert flaw.risk == pytest.approx(20)  # half of 50% x 8.0
    assert "Another package may still need it" in flaw.reasons[-1]


# --- Ranking ---

def test_likely_attack_beats_higher_severity(read):
    scan = read([finding("CVE-RARE", severity=9.8), finding("CVE-LIKELY", severity=7.0)])
    first, second = rank(scan.flaws, {}, CHANCES)
    assert (first.id, first.rank, first.severity_rank) == ("CVE-LIKELY", 1, 2)
    assert first.risk == pytest.approx(35)  # 50% chance x 7.0 damage
    assert (second.id, second.severity_rank) == ("CVE-RARE", 1)


def test_flaw_already_used_by_hackers_counts_as_certain(read):
    flaw = rank(read([finding("CVE-USED", severity=8.0)]).flaws, USED, CHANCES)[0]
    assert (flaw.risk, flaw.group) == (80, "now")
    assert "31 Jan 2024, under Acme Mail" in flaw.reasons[0]
    assert "ransomware" in flaw.reasons[1]


def test_missing_attack_data_is_not_treated_as_safe(read):
    flaw = rank(read([finding("GHSA-NEW", severity=10.0)]).flaws, {}, CHANCES)[0]
    assert flaw.chance == pytest.approx(sum(CHANCES.values()) / 3)
    assert "no attack data" in flaw.reasons[0]


def test_ranking_never_drops_a_flaw():
    scan = read_report(SAMPLE)
    ranked = rank(scan.flaws, {}, CHANCES)
    assert (scan.warnings, len(ranked)) == (587, 234)
    assert [flaw.rank for flaw in ranked] == list(range(1, 235))
    assert sorted(flaw.severity_rank for flaw in ranked) == list(range(1, 235))


def test_numbers_are_easy_to_read():
    assert [short(n) for n in (88.0, 9.96, 6.24, 0.04)] == ["88", "10", "6.2", "under 0.1"]
    assert [percent(n) for n in (0.9999, 0.4149, 0.0062, 0.00001)] == ["over 99%", "41%", "0.6%", "under 0.1%"]
    assert [in_words(n) for n in (["a"], ["a", "b"], ["a", "b", "c"])] == ["a", "a and b", "a, b and c"]


# --- Downloading attack data ---

EPSS_FILE = gzip.compress(b"#model_version:v1,score_date:2026-01-02T12:00:00Z\ncve,epss,percentile\nCVE-1,0.25,0.9\n")


@pytest.fixture
def internet(tmp_path, monkeypatch):
    """A pretend internet. Add pages with internet[address] = content; any other address fails."""
    pages, visits = {}, []

    def get(url, timeout):
        visits.append(url)
        if url not in pages:
            raise requests.ConnectionError("blocked")
        response = requests.Response()
        response.status_code, response._content = 200, pages[url]
        return response

    monkeypatch.setattr(feeds, "DATA_FOLDER", tmp_path / "data")
    monkeypatch.setattr(feeds.requests, "get", get)
    pages["visits"] = visits
    return pages


def test_backup_address_is_used_and_the_copy_is_saved(internet):
    internet[feeds.EPSS_BACKUP_URL] = EPSS_FILE
    assert feeds.get_attack_chances() == ({"CVE-1": 0.25}, "2026-01-02")
    assert len(internet["visits"]) == 2
    feeds.get_attack_chances()
    assert len(internet["visits"]) == 2  # the saved copy was used, so no new download


def test_damaged_download_is_ignored(internet):
    internet[feeds.KEV_URLS[0]] = b"<html>Site under maintenance</html>"
    with pytest.raises(feeds.FeedError):
        feeds.get_known_attacks()
    assert not (feeds.DATA_FOLDER / "kev.json").exists()


def test_old_copy_is_used_when_offline(internet, capsys):
    feeds.DATA_FOLDER.mkdir()
    saved = feeds.DATA_FOLDER / "epss.csv.gz"
    saved.write_bytes(EPSS_FILE)
    os.utime(saved, (0, 0))  # pretend the file is very old
    assert feeds.get_attack_chances()[1] == "2026-01-02"
    assert "older saved copy" in capsys.readouterr().out


# --- Our own model ---

def test_model_adds_an_opinion_but_never_changes_the_order(read):
    def ranked(opinions):
        return rank(read([finding("CVE-RARE"), finding("CVE-LIKELY"), finding("CVE-USED")]).flaws, USED, CHANCES, opinions)
    plain, advised = ranked(None), ranked({"CVE-RARE": 0.0201, "CVE-LIKELY": 0.7, "CVE-USED": 0.1})
    assert [(f.id, f.risk) for f in plain] == [(f.id, f.risk) for f in advised]
    reasons = {f.id: f.reasons[-1] for f in advised}
    assert "top 3% of all flaws" in reasons["CVE-RARE"]
    assert "lower half" in reasons["CVE-LIKELY"]
    assert "model" not in reasons["CVE-USED"]  # already attacked, so there is nothing to predict


def test_model_files_are_included():
    assert all(0 < place <= 1 for place in get_opinions().values())
    assert set(get_results()["methods"]) >= {"Our model", "EPSS", "Severity only"}


# --- The web page ---

def test_page_shows_hidden_code_as_plain_text(read):
    attack = '"><script>alert(1)</script>'
    scan = read([finding(package=attack, Title=attack, FixedVersion=attack, PrimaryURL="javascript:alert(1)")])
    page = make_page(scan, rank(scan.flaws, {}, CHANCES), "2026-01-02")
    assert "<script>alert" not in page
    assert "javascript:" not in page


def test_page_for_a_project_without_flaws(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Packages": [{"Name": "six"}]}]}))
    scan = read_report(path)
    assert "found no known flaws" in make_page(scan, rank(scan.flaws, {}, CHANCES), "2026-01-02")


def test_whole_program(tmp_path, monkeypatch, capsys):
    page = tmp_path / "page.html"
    monkeypatch.setattr(__main__, "get_known_attacks", lambda: {})
    monkeypatch.setattr(__main__, "get_attack_chances", lambda: (CHANCES, "2026-01-02"))
    monkeypatch.setattr(sys, "argv", ["fixfirst", SAMPLE, "--code", SAMPLE_CODE, "--output", str(page)])
    __main__.main()
    assert "587 warnings -> 234 different flaws" in capsys.readouterr().out
    assert page.read_text(encoding="utf-8").count("<tr data-group") == 234
    assert "dockerized_labs/a9_uckv_lab/app.py, line 4" in page.read_text(encoding="utf-8")
    assert "Can our own model spot attacks early?" in page.read_text(encoding="utf-8")
