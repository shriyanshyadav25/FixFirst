"""Step 1: run the scanner (or read its report) and merge repeated flaws."""

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


class ReportError(Exception):
    """The scan failed, or the report couldn't be used."""


@dataclass
class Flaw:
    id: str                 # e.g. CVE-2023-4863
    package: str            # e.g. pillow
    fixed: str              # the versions with the fix, or "" if there isn't one yet
    title: str
    link: str
    severity: float         # 0 to 10: how much damage it could do
    severity_guessed: bool  # True if we only had a word like "HIGH", not a number
    places: list = field(default_factory=list)  # every file it was found in

    # usage.py fills this in.
    use: str = "not checked"    # or "used", "not seen" or "unknown"

    # ranking.py fills these in.
    chance: float = 0.0     # chance of attack, 0 to 1
    chance_from: str = ""   # "real attacks", "estimate" or "average"
    risk: float = 0.0       # 0 to 100
    group: str = ""         # "now", "soon" or "later"
    rank: int = 0
    severity_rank: int = 0  # where it would be if we sorted by severity alone
    reasons: list = field(default_factory=list)


@dataclass
class Scan:
    name: str
    date: str
    warnings: int           # how many warnings the scanner gave, repeats included
    flaws: list


# Several organisations may score the same flaw. We trust them in this order.
SCORE_SOURCES = ["nvd", "ghsa", "redhat"]

# If nobody published a number, use the middle of the range for the scanner's label.
LABEL_SCORES = {"CRITICAL": 9.5, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 2.0}


def scan_folder(folder):
    """Scan a project folder with Trivy and return the result."""
    if shutil.which("trivy") is None:
        raise ReportError(
            "Trivy isn't installed. Install it (see README.md), "
            "or give FixFirst a saved Trivy report instead of a folder."
        )
    with tempfile.TemporaryDirectory() as temp:
        report = Path(temp) / "report.json"
        command = ["trivy", "fs", "--quiet", "--disable-telemetry", "--scanners", "vuln",
                   "--format", "json", "--output", str(report), str(Path(folder).resolve())]
        result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace")
        if result.returncode != 0:
            raise ReportError(f"Trivy couldn't finish the scan:\n{result.stderr.strip()}")
        return read_report(report)


def read_report(path):
    """Read a Trivy JSON report and return the result."""
    try:
        # Passing bytes lets json work out the encoding. Windows PowerShell saves UTF-16.
        report = json.loads(Path(path).read_bytes())
    except ValueError:
        report = None
    if not isinstance(report, dict) or "SchemaVersion" not in report:
        raise ReportError(
            f"{path} isn't a Trivy JSON report. Create one with:\n"
            "  trivy fs --scanners vuln --format json --output report.json <project folder>"
        )

    results = report.get("Results") or []
    if not any(result.get("Packages") or result.get("Vulnerabilities") for result in results):
        # Trivy stays silent when it can't check a project. That must not look like "no flaws".
        raise ReportError(
            "Trivy found no packages it could check, so this doesn't mean the project is safe.\n"
            "For Python, requirements.txt needs exact versions, such as django==4.2.\n"
            "To create one from your installed packages: pip freeze > requirements.txt"
        )

    flaws = {}
    names = {}
    warnings = 0
    for result in results:
        for item in result.get("Vulnerabilities") or []:
            warnings += 1
            # "Django" and "django" are the same package, so use one spelling for both.
            package = names.setdefault(item["PkgName"].lower(), item["PkgName"])
            # The same flaw often appears in many files. Keep it once and list the places.
            key = (item["VulnerabilityID"], package, item.get("FixedVersion", ""))
            if key not in flaws:
                flaws[key] = _make_flaw(item, package)
            place = {"file": result.get("Target", ""), "installed": item.get("InstalledVersion", "")}
            if place not in flaws[key].places:
                flaws[key].places.append(place)

    return Scan(
        # Use only the folder's name. The full path could reveal details about your computer.
        name=Path(report.get("ArtifactName", "")).name or Path(path).stem,
        date=report.get("CreatedAt", "")[:10],
        warnings=warnings,
        flaws=list(flaws.values()),
    )


def _make_flaw(item, package):
    severity, guessed = _severity(item)
    link = item.get("PrimaryURL", "")
    return Flaw(
        id=item["VulnerabilityID"],
        package=package,
        fixed=item.get("FixedVersion", ""),
        title=item.get("Title") or item["VulnerabilityID"],
        # A report is outside data, so only let normal web links onto the page.
        link=link if link.startswith("https://") else "",
        severity=severity,
        severity_guessed=guessed,
    )


def _severity(item):
    """Return the severity score from 0 to 10, and whether we had to guess it."""
    scores = item.get("CVSS") or {}
    sources = SCORE_SOURCES + sorted(set(scores) - set(SCORE_SOURCES))
    # Version 3 comes first because almost every flaw has one, so the scores stay comparable.
    for version in ("V3Score", "V40Score", "V2Score"):
        for source in sources:
            score = scores.get(source, {}).get(version)
            if score:
                return float(score), False
    return LABEL_SCORES.get(item.get("Severity"), 5.0), True
