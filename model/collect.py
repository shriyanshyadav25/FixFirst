"""Part 1: download every flaw numbered CVE-2017 or later and turn each one into simple facts.

Only facts that don't give away the answer are kept. See "Traps" in MODEL.md.
"""

import csv
import io
import json
import lzma
import re
from concurrent.futures import ProcessPoolExecutor
from datetime import date

import pandas as pd
import requests

from fixfirst.feeds import DATA_FOLDER

FOLDER = DATA_FOLDER / "model"
FLAWS_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{}.json.xz"
EXPLOITS_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
FIRST_YEAR = 2017  # almost every flaw since then got a modern severity score when it was published

NVD = "nvd@nist.gov"
CISA = "134c704f-9b21-4f2e-91b3-4a467353bcc0"  # often adds its details after an attack

# Kinds of mistake (CWE numbers) that lead to a flaw.
MISTAKES = {
    "runs_commands": "77 78 88", "runs_code": "94 95 917 1336", "sql_injection": "89",
    "cross_site_scripting": "79 80", "reads_other_files": "22 23 36 73", "unsafe_loading": "502",
    "login_bypass": "287 288 289 290 306 1390", "missing_permission": "266 269 284 285 639 862 863",
    "memory_error": "119 120 121 122 125 190 415 416 787 843", "bad_upload": "434",
    "server_requests": "918", "forged_requests": "352", "exposed_password": "259 522 798 1392",
    "leaks_information": "200 209 532",
}
# Words in the description.
WORDS = {
    "says_run_code": r"remote code execution|execute arbitrary (?:code|commands)|arbitrary code|command injection",
    "says_no_login": r"unauthenticated|without authentication|pre-auth",
    "says_admin": r"\badmin|management interface|web interface|console",
    "says_network_device": r"vpn|gateway|firewall|router|appliance|firmware",
    "says_kernel": r"kernel|driver|privilege",
    "says_plugin": r"plugin|wordpress|theme",
    "says_browser": r"browser|chrome|webkit|javascript engine|v8\b",
    "says_upload": r"upload",
    "says_bypass": r"bypass",
    "says_crash": r"denial.of.service|crash",
    "says_local": r"local (?:attacker|user)",
    "says_public": r"disclosed to the public|publicly|proof.of.concept",
}
MISTAKES = {name: {f"CWE-{number}" for number in numbers.split()} for name, numbers in MISTAKES.items()}
WORDS = {name: re.compile(pattern) for name, pattern in WORDS.items()}
GIVES_IT_AWAY = re.compile(r"\b(?:in the wild|exploited|exploitation|aware of)\b")


def collect():
    """Return a table with one row per flaw. Takes a few minutes the first time."""
    saved = FOLDER / "flaws.pkl"
    if saved.exists():
        return pd.read_pickle(saved)

    FOLDER.mkdir(parents=True, exist_ok=True)
    years = range(date.today().year, FIRST_YEAR - 1, -1)
    with ProcessPoolExecutor(max_workers=4) as workers:
        flaws = pd.DataFrame([row for rows in workers.map(_one_year, years) for row in rows])

    print("Downloading the list of public attack code")
    exploits = {}
    for row in csv.DictReader(io.StringIO(_download(EXPLOITS_URL).decode("utf-8"))):
        for flaw_id in re.findall(r"CVE-\d+-\d+", row["codes"]):
            exploits[flaw_id] = min(exploits.get(flaw_id, "9999"), row["date_added"] or "9999")
    flaws["exploit_date"] = pd.to_datetime(flaws["id"].map(exploits), errors="coerce")
    flaws["published"] = pd.to_datetime(flaws["published"])
    flaws = flaws[flaws["published"] >= f"{FIRST_YEAR}-01-01"].reset_index(drop=True)
    flaws.to_pickle(saved)
    return flaws


def _download(url):
    response = requests.get(url, timeout=(10, 120))
    response.raise_for_status()
    return response.content


def _one_year(year):
    print(f"Downloading flaws from {year}")
    items = json.loads(lzma.decompress(_download(FLAWS_URL.format(year))))["cve_items"]
    return [describe(item) for item in items if item.get("vulnStatus") != "Rejected"]


def describe(item):
    """Turn one flaw from the public database into a row of simple facts."""
    text = next((d["value"] for d in item["descriptions"] if d["lang"] == "en"), "").lower()
    text = ". ".join(part for part in text.split(". ") if not GIVES_IT_AWAY.search(part))
    kinds = {d["value"] for w in item.get("weaknesses", []) for d in w["description"]}
    severity, details = _severity(item.get("metrics", {}))
    damage = {"L": 1, "H": 2}

    row = {
        "id": item["id"],
        "published": item["published"],
        "vendor": _vendor(item),
        "severity": severity,
        "over_internet": details.get("AV") == "N",
        "easy": details.get("AC") == "L",
        "no_account_needed": details.get("PR") == "N",
        "no_click_needed": details.get("UI") == "N",
        "steals_data": damage.get(details.get("C", details.get("VC")), 0),
        "changes_data": damage.get(details.get("I", details.get("VI")), 0),
        "stops_service": damage.get(details.get("A", details.get("VA")), 0),
    }
    row.update({name: bool(numbers & kinds) for name, numbers in MISTAKES.items()})
    row.update({name: bool(pattern.search(text)) for name, pattern in WORDS.items()})
    return row


def _severity(metrics):
    """Prefer the score from whoever reported the flaw, then NVD's, then CISA's later one."""
    scores = [
        ({NVD: 1, CISA: 2}.get(score["source"], 0), kind == "cvssMetricV40", score["cvssData"])
        for kind in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40")
        for score in metrics.get(kind, [])
    ]
    if not scores:
        return 7.0, {}  # a typical score, so that "no score yet" isn't a hint
    best = min(scores, key=lambda score: score[:2])[2]
    return best["baseScore"], dict(part.split(":") for part in best["vectorString"].split("/")[1:])


def _vendor(item):
    """The company or project behind the product, spelled the same way every time."""
    names = [
        product.get("vendor") or ""
        for source in item.get("affected", []) if source["source"] not in (NVD, CISA)
        for product in source.get("affectedData", [])
    ]
    names += [
        match["criteria"].split(":")[3]
        for setup in item.get("configurations", []) for node in setup.get("nodes", [])
        for match in node.get("cpeMatch", []) if match.get("vulnerable")
    ]
    name = next((name.lower() for name in names if name.lower() not in ("", "n/a", "unknown")), "")
    name = re.sub(r"\b(?:inc|corporation|corp|ltd|foundation|software|systems|llc)\b", "", name)
    return re.sub(r"[^a-z0-9]+", "", name)
