"""Step 5: decide the order, and explain it.

    risk = chance of attack x possible damage        (from 0 to 100)
    ... and half of that if the project's code doesn't seem to use the package

Chance of attack: 100% if hackers already use the flaw, otherwise the EPSS estimate.
Possible damage: the severity score out of 10.

Our own model's opinion is shown beside each flaw, but it doesn't change the order. MODEL.md says why.
"""

from datetime import date
from math import ceil
from statistics import fmean

# These limits are a judgement call. A later version should test them against past attacks.
FIX_NOW = 10
FIX_SOON = 1

# Half, not zero, because the check can be wrong: another package may use this one.
NOT_SEEN = 0.5


def rank(flaws, known_attacks, chances, opinions=None):
    """Score and explain every flaw. Returns them with the most urgent first."""
    average = fmean(chances.values())

    for flaw in flaws:
        if flaw.id in known_attacks:
            attack = known_attacks[flaw.id]
            flaw.chance, flaw.chance_from = 1.0, "real attacks"
            flaw.reasons = [
                "Hackers have already used this flaw in real attacks. It has been on the US "
                f"government's list since {readable_date(attack['since'])}, under {attack['product']}."
            ]
            if attack["ransomware"]:
                flaw.reasons.append("It has been used in ransomware attacks.")
        elif flaw.id in chances:
            flaw.chance, flaw.chance_from = chances[flaw.id], "estimate"
            flaw.reasons = [f"Estimated chance of attack in the next 30 days: {percent(flaw.chance)}."]
        else:
            # No data doesn't mean no danger, so assume an average flaw instead of zero.
            flaw.chance, flaw.chance_from = average, "average"
            flaw.reasons = [
                "There is no attack data for this flaw, so check it yourself. "
                f"The average chance ({percent(average)}) was used."
            ]

        flaw.risk = 100 * flaw.chance * flaw.severity / 10
        if flaw.use == "not seen":
            flaw.risk *= NOT_SEEN
        flaw.group = _group(flaw.risk)
        flaw.reasons.append(
            f"Possible damage: about {flaw.severity:g} out of 10, estimated from the scanner's label."
            if flaw.severity_guessed
            else f"Possible damage: {flaw.severity:g} out of 10."
        )
        if flaw.use == "used":
            seen_at = next(place["used_at"] for place in flaw.places if place["use"] == "used")
            flaw.reasons.append(f"Your code uses {flaw.package}: {seen_at}.")
        elif flaw.use == "not seen":
            flaw.reasons.append(
                f"Your code doesn't seem to use {flaw.package} directly, so the risk was halved. "
                "Another package may still need it."
            )
        elif flaw.use == "unknown":
            flaw.reasons.append(f"Couldn't check whether your code uses {flaw.package}.")
        if opinions and flaw.id in opinions and flaw.id not in known_attacks:
            flaw.reasons.append(f"Our model puts it in the {_place(opinions[flaw.id])} of all flaws for chance of attack.")

    # For comparison: where would each flaw be if we sorted by severity alone?
    # Ties go to the riskier flaw, which gives the severity list its best possible result.
    by_severity = sorted(flaws, key=lambda flaw: (-flaw.severity, -flaw.risk, flaw.id, flaw.package))
    for position, flaw in enumerate(by_severity, start=1):
        flaw.severity_rank = position

    ranked = sorted(flaws, key=lambda flaw: (-flaw.risk, -flaw.severity, flaw.id, flaw.package))
    for position, flaw in enumerate(ranked, start=1):
        flaw.rank = position
    return ranked


def _place(place):
    """0.024 -> "top 3%". Always rounded up, so it never sounds more urgent than it is."""
    return f"top {ceil(100 * place)}%" if place <= 0.5 else "lower half"


def _group(risk):
    risk = round(risk, 1)  # the same rounding the reader sees
    if risk >= FIX_NOW:
        return "now"
    if risk >= FIX_SOON:
        return "soon"
    return "later"


def short(number):
    """Round for easy reading: 41.49 -> 41, 6.24 -> 6.2, 0.04 -> under 0.1."""
    if number < 0.1:
        return "under 0.1"
    return f"{number:.0f}" if number >= 9.95 else f"{number:.1f}"


def percent(chance):
    """0.4149 -> 41%, 0.0062 -> 0.6%."""
    return "over 99%" if chance > 0.99 else f"{short(100 * chance)}%"


def readable_date(text):
    """2023-09-13 -> 13 Sep 2023."""
    day = date.fromisoformat(text)
    return f"{day.day} {day:%b %Y}"
