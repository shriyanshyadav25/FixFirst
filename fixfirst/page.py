"""Step 6: turn the ranked list into a web page."""

from collections import Counter
from math import log10
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from fixfirst import ranking

GROUPS = {"now": "Fix now", "soon": "Fix soon", "later": "Fix later"}


def make_page(scan, flaws, scores_date, results=None):
    """Fill in dashboard.html and return the finished page as text."""
    # autoescape shows any HTML hidden in a report as plain text, so it can never run.
    templates = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True)
    templates.filters.update(
        short=ranking.short,
        percent=ranking.percent,
        date=ranking.readable_date,
        chart_position=chart_position,
        in_words=in_words,
    )
    return templates.get_template("dashboard.html").render(
        scan=scan,
        flaws=flaws,
        groups=GROUPS,
        counts=Counter(flaw.group for flaw in flaws),
        urgent_packages=sorted({flaw.package for flaw in flaws if flaw.group == "now"}),
        severe=[flaw for flaw in flaws if flaw.severity >= 9],
        uses=Counter(flaw.use for flaw in flaws),
        scores_date=scores_date,
        results=results,
        fix_now=ranking.FIX_NOW,
        fix_soon=ranking.FIX_SOON,
    )


def in_words(names):
    """["a", "b", "c"] -> "a, b and c"."""
    return " and ".join([", ".join(names[:-1]), names[-1]] if len(names) > 1 else names)


def chart_position(flaw):
    """Where to draw a flaw, as CSS. Further right = more damage, higher = likelier attack."""
    # Most chances are tiny, so each step up the chart means 10 times likelier:
    # 0.01%, 0.1%, 1%, 10%, 100%.
    height = 1 + log10(max(flaw.chance, 0.0001)) / 4
    return f"left: {10 * flaw.severity:.1f}%; top: {100 * (1 - height):.1f}%"
