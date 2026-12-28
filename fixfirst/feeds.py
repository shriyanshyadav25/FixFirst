"""Step 3: download what is known about real attacks."""

import csv
import gzip
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

DATA_FOLDER = Path(__file__).resolve().parent.parent / "data"
ONE_DAY = 24 * 60 * 60  # seconds

# KEV: flaws that hackers have already used, listed by CISA (a US government agency).
# The second address is a backup, because some networks block GitHub's file site.
KEV_URLS = [
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
]

# EPSS: the estimated chance that each flaw is attacked in the next 30 days. One file per day.
EPSS_DAY_URL = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main/{0:%Y}/epss_scores-{0:%Y-%m-%d}.csv.gz"
EPSS_BACKUP_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


class FeedError(Exception):
    """The attack data couldn't be downloaded and there is no saved copy."""


def get_known_attacks():
    """Return {flaw id: {"since": date, "product": name, "ransomware": True/False}}."""
    return _load("kev.json", KEV_URLS, _parse_kev)


def get_attack_chances():
    """Return ({flaw id: chance from 0 to 1}, date of the scores)."""
    # Today's file may not be published yet, so also try the two days before it.
    today = datetime.now(timezone.utc)
    days = [EPSS_DAY_URL.format(today - timedelta(days=back)) for back in range(3)]
    return _load("epss.csv.gz", [days[0], EPSS_BACKUP_URL, *days[1:]], _parse_epss)


def _parse_kev(content):
    return {
        item["cveID"]: {
            "since": item["dateAdded"],
            "product": f"{item['vendorProject']} {item['product']}",
            "ransomware": item.get("knownRansomwareCampaignUse") == "Known",
        }
        for item in json.loads(content)["vulnerabilities"]
    }


def _parse_epss(content):
    # The first line looks like: #model_version:v2026.06.15,score_date:2026-12-26T12:00:21Z
    first_line, *lines = gzip.decompress(content).decode().splitlines()
    date = first_line.split("score_date:")[1][:10]
    return {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}, date


def _load(name, urls, parse):
    """Use today's saved copy if there is one. Otherwise download a new one."""
    saved = DATA_FOLDER / name
    if saved.exists() and time.time() - saved.stat().st_mtime < ONE_DAY:
        return parse(saved.read_bytes())

    problem = None
    for url in urls:
        try:
            response = requests.get(url, timeout=(10, 60))  # seconds to connect, seconds to answer
            response.raise_for_status()
            data = parse(response.content)
        except Exception as error:  # site blocked, file missing or damaged: try the next address
            problem = error
            continue
        # Save under a temporary name first, so an interrupted save never leaves half a file.
        DATA_FOLDER.mkdir(exist_ok=True)
        temporary = DATA_FOLDER / f"{name}.part"
        temporary.write_bytes(response.content)
        temporary.replace(saved)
        return data

    if saved.exists():
        print(f"Warning: couldn't update {name}, so an older saved copy is being used.")
        return parse(saved.read_bytes())
    raise FeedError(f"Couldn't download {name}. Check your internet connection and try again.\n({problem})")
