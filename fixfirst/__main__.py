"""Run FixFirst with: python -m fixfirst <project folder or Trivy report>"""

import argparse
import sys
import webbrowser
from pathlib import Path

from fixfirst.feeds import FeedError, get_attack_chances, get_known_attacks
from fixfirst.opinion import get_opinions, get_results
from fixfirst.page import make_page
from fixfirst.ranking import rank, short
from fixfirst.reader import ReportError, read_report, scan_folder
from fixfirst.usage import check_usage


def main():
    parser = argparse.ArgumentParser(
        prog="python -m fixfirst", description="Shows which security flaws to fix first, and why."
    )
    parser.add_argument("project", type=Path, help="a project folder, or a saved Trivy JSON report")
    parser.add_argument("--code", type=Path, help="the project's code, if you gave a saved report")
    parser.add_argument("--output", type=Path, default=Path("report.html"), help="where to save the page")
    parser.add_argument("--open", action="store_true", help="open the page in your browser")
    options = parser.parse_args()
    if not options.project.exists():
        parser.error(f"{options.project} doesn't exist")
    code = options.code or (options.project if options.project.is_dir() else None)
    if code and not code.is_dir():
        parser.error(f"{code} isn't a folder")

    try:
        if options.project.is_dir():
            print("Scanning. The first time takes longer, because Trivy downloads its list of flaws.")
            scan = scan_folder(options.project)
        else:
            scan = read_report(options.project)
        known_attacks = get_known_attacks()
        chances, scores_date = get_attack_chances()
    except (ReportError, FeedError) as error:
        sys.exit(f"Error: {error}")

    if code:
        check_usage(code, scan.flaws)
    flaws = rank(scan.flaws, known_attacks, chances, get_opinions())
    options.output.write_text(make_page(scan, flaws, scores_date, get_results()), encoding="utf-8")

    urgent = [flaw for flaw in flaws if flaw.group == "now"]
    print(f"\n{scan.warnings} warnings -> {len(flaws)} different flaws -> {len(urgent)} to fix now\n")
    if urgent:
        print(f"{'#':>3}  {'Risk':>4}  {'Flaw':<20} {'Package':<20} {'Your code':<12} By severity alone")
        for flaw in urgent[:10]:
            print(f"{flaw.rank:>3}  {short(flaw.risk):>4}  {flaw.id:<20} {flaw.package:<20} {flaw.use:<12} #{flaw.severity_rank}")
        print()
    page = options.output.resolve()
    print(f"Full list with reasons: {page}")
    if options.open:
        webbrowser.open(page.as_uri())


if __name__ == "__main__":
    main()
