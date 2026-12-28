"""Part 2: replay history, train the model, and test it on attacks it has never seen.

On the first day of each quarter we ask: of all the flaws known today, which will hackers be
seen attacking in the next 3 months? "Seen attacking" means added to CISA's list (KEV).

    python -m model.train           test on 2026, then save scores for FixFirst
"""

import json
from datetime import date

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from fixfirst.feeds import EPSS_DAY_URL, get_known_attacks
from fixfirst.opinion import RESULTS_FILE, SCORES_FILE
from model.collect import FOLDER, MISTAKES, WORDS, _download, collect

FIRST_QUARTER = "2022-04-01"  # KEV began in late 2021 and was first filled with old attacks
TEST_YEAR = 2026

FACTS = [
    "severity", "over_internet", "easy", "no_account_needed", "no_click_needed",
    "steals_data", "changes_data", "stops_service",
    "vendor_attacks", "vendor_attacks_this_year", "vendor_flaws", "vendor_attack_rate",
    "age", "attack_code_public", *MISTAKES, *WORDS,
]
WITH_EPSS = [*FACTS, "epss_rank"]


def snapshot(flaws, day):
    """What was known on this day, plus the answer: was the flaw attacked in the next 3 months?"""
    today = pd.Timestamp(day)
    known = flaws[flaws["published"] < today]
    attacked = known[known["attacked"] < today]
    this_year = attacked[attacked["attacked"] >= today - pd.DateOffset(years=1)]

    table = known[~(known["attacked"] < today)].copy()  # already attacked: nothing to predict
    table["day"] = day
    table["answer"] = table["attacked"] < today + pd.DateOffset(months=3)
    table["age"] = (today - table["published"]).dt.days
    table["attack_code_public"] = table["exploit_date"] < today

    def count(rows):
        return table["vendor"].map(rows["vendor"].value_counts()).fillna(0).where(table["vendor"] != "", 0)

    table["vendor_attacks"] = count(attacked)
    table["vendor_attacks_this_year"] = count(this_year)
    table["vendor_flaws"] = count(known)
    table["vendor_attack_rate"] = (table["vendor_attacks"] + 0.05) / (table["vendor_flaws"] + 20)

    epss = table["id"].map(_epss_on(day))
    table["epss"] = epss.fillna(epss.median())
    table["epss_rank"] = table["epss"].rank(pct=True)
    return table


def _epss_on(day):
    """The EPSS estimates exactly as they were published on that day."""
    saved = FOLDER / f"epss-{day}.csv.gz"
    if not saved.exists():
        content = _download(EPSS_DAY_URL.format(date.fromisoformat(day)))
        saved.write_bytes(content)
    return pd.read_csv(saved, comment="#").set_index("cve")["epss"]


def train(rows, facts):
    """Train 3 models that differ only by chance. Their average is steadier than one."""
    # Attacks are very rare, so keep all of them but only 6% of the other rows. This is faster
    # and doesn't change the order much. It does inflate the chances, so we only use the order.
    lucky = np.random.default_rng(0).random(len(rows)) < 0.06
    rows = rows[rows["answer"] | lucky]
    models = [
        HistGradientBoostingClassifier(
            max_iter=150, learning_rate=0.05, max_leaf_nodes=8, min_samples_leaf=40,
            l2_regularization=5, max_features=0.5, random_state=seed,
        ).fit(rows[facts].astype(float), rows["answer"])
        for seed in range(3)
    ]
    return lambda table: np.mean([m.predict_proba(table[facts].astype(float))[:, 1] for m in models], axis=0)


def position(table, score):
    """Where each flaw stands in its quarter: 0.01 means the top 1%. Ties are broken by lot."""
    lot = np.random.default_rng(1).random(len(table))
    order = pd.DataFrame({"day": table["day"], "score": score, "lot": lot}, index=table.index)
    order = order.sort_values(["score", "lot"], ascending=False)
    size = order.groupby("day")["score"].transform("size")
    return ((order.groupby("day").cumcount() + 1) / size).reindex(table.index)


def quarters(first, last):
    return [str(day.date()) for day in pd.date_range(first, last, freq="QS")]


def main():
    flaws = collect()
    attacks = {flaw_id: attack["since"] for flaw_id, attack in get_known_attacks().items()}
    flaws["attacked"] = pd.to_datetime(flaws["id"].map(attacks))

    print("Replaying history, one quarter at a time")
    past = pd.concat([snapshot(flaws, day) for day in quarters(FIRST_QUARTER, f"{TEST_YEAR - 1}-10-01")])
    exam = pd.concat([snapshot(flaws, day) for day in quarters(f"{TEST_YEAR}-01-01", f"{TEST_YEAR}-10-01")],
                     ignore_index=True)

    print(f"Training on {past['answer'].sum()} attacks up to the end of {TEST_YEAR - 1}")
    places = {
        "Severity only": position(exam, exam["severity"]),
        "EPSS": position(exam, exam["epss"]),
        "EPSS x severity (FixFirst's formula)": position(exam, exam["epss"] * exam["severity"]),
        "Our model without EPSS": position(exam, train(past, FACTS)(exam)),
        "Our model": position(exam, train(past, WITH_EPSS)(exam)),
    }
    caught = {name: place[exam["answer"]].to_numpy() for name, place in places.items()}
    results = {"test_year": TEST_YEAR, "attacks": int(exam["answer"].sum()),
               "flaws_per_quarter": int(len(exam) / exam["day"].nunique()), "methods": {}}

    print(f"\nTest on {TEST_YEAR}: {results['attacks']} attacks the model has never seen")
    print(f"{'Attacks found in the...':38} top 1%  top 5%  top 10%")
    for name, place in caught.items():
        shares = [float((place <= top).mean()) for top in (0.01, 0.05, 0.10)]
        results["methods"][name] = dict(zip(("top 1%", "top 5%", "top 10%"), shares))
        print(f"{name:38} " + "  ".join(f"{share:6.0%}" for share in shares))

    # Would the result hold with slightly different attacks? Draw them again 10,000 times.
    ours, epss = caught["Our model"] <= 0.10, caught["EPSS"] <= 0.10
    draws = np.random.default_rng(2).integers(0, len(ours), (10_000, len(ours)))
    results["model_range"] = np.percentile(ours[draws].mean(axis=1), [2.5, 97.5]).tolist()
    results["lead_over_epss_range"] = np.percentile((ours * 1.0 - epss)[draws].mean(axis=1), [2.5, 97.5]).tolist()
    print("Likely range for our model's top 10%: {:.0%} to {:.0%}".format(*results["model_range"]))
    print("Likely lead over EPSS: {:+.0%} to {:+.0%}".format(*results["lead_over_epss_range"]))
    exam[["id", "day", "vendor", "answer"]].assign(**places).to_pickle(FOLDER / "exam.pkl")

    # The test is over, so the version used by FixFirst can learn from the newest attacks too.
    print("\nTraining the final version and scoring every flaw")
    finished = [day for day in quarters(f"{TEST_YEAR}-01-01", date.today())
                if pd.Timestamp(day) + pd.DateOffset(months=3) <= pd.Timestamp.today()]
    model = train(pd.concat([past, exam[exam["day"].isin(finished)]]), WITH_EPSS)
    latest = max(day for day in (str((pd.Timestamp.today() - pd.Timedelta(days=back)).date()) for back in (1, 2, 3))
                 if _available(day))
    now = snapshot(flaws, latest)
    now["place"] = position(now, model(now)).round(4).clip(lower=0.0001)
    now[["id", "place"]].sort_values("id").to_csv(SCORES_FILE, index=False, compression={"method": "gzip", "mtime": 0})
    results["scored_on"] = latest
    RESULTS_FILE.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Saved {len(now)} scores to {SCORES_FILE}")


def _available(day):
    try:
        _epss_on(day)
        return True
    except Exception:
        return False


if __name__ == "__main__":
    main()
