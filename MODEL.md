# The model

**Question:** of all the flaws known today, which ones will hackers be seen attacking in the next 3 months?

## Result

The model learned from 373 attacks between April 2022 and December 2025. It was then tested on **130 attacks from 2026 that it had never seen**, up to 26 December. Before each quarter, every method put all known flaws in order. The table shows how many of the flaws attacked during that quarter were near the top.

| Method | Top 1% | Top 5% | Top 10% |
|---|---|---|---|
| Severity only | 12% | 20% | 38% |
| EPSS estimate | 15% | 31% | 39% |
| EPSS × severity (FixFirst's formula) | 16% | 30% | 38% |
| Our model without EPSS | 32% | 55% | 68% |
| **Our model** | **43%** | **62%** | **76%** |

- With a different set of attacks, the 76% would likely fall between 68% and 83%.
- Results change by about 2 points between versions of the libraries. This table is from scikit-learn 1.10 on Python 3.15.
- The score was not steady: 83%, 100%, 80% and then 54% in the last quarter. EPSS also dropped then, from 43% to 24%.

"Attacked" means added to CISA's list of flaws used in real attacks (KEV).

## Why it doesn't change FixFirst's order

- **It's mostly tested on other software.** Most attacks on the list are on products from big companies. Only 12 of the 130 were on flaws reported through GitHub, as open-source flaws often are. The model caught 7 of those and EPSS caught 5, which is too few to prove anything.
- **The comparison favours our model.** It was trained to predict CISA's list. EPSS predicts any attack attempt, seen by many sensors, in the next 30 days. So this shows our model is better at *this* question, not better than EPSS overall.

So the model is shown as a second opinion beside each flaw.

## How it works

1. `model/collect.py` downloads about 346,000 flaws numbered CVE-2017 or later and turns each into simple facts, such as "can be attacked over the internet" or "needs no login".
2. `model/train.py` goes back to the first day of each quarter and rebuilds what was known on that day: the flaws, the attacks so far, the public attack code and the real EPSS file from that date.
3. It trains a gradient-boosted tree model. That is many small decision trees, each fixing the mistakes of the ones before it.
4. After the test, it trains again with the newest attacks added and saves a place for every flaw. FixFirst reads that file, so using FixFirst doesn't need any machine learning packages.

The design was chosen using 2025 only. The 2026 test was looked at only after the design was fixed.

## Traps

- **Attacked flaws are described better afterwards.** Of flaws from 2015, 70% of the attacked ones have NVD's modern severity score but only 3% of the rest do, because many were re-scored later. A model could "predict" attacks just by noticing that. So flaws numbered before 2017 are left out, and CISA's later scores are used only when there's no other.
- **Some descriptions give the answer away**, such as "exploited in the wild". Those sentences are removed.
- **Accuracy is useless here.** Only about 1 flaw in 7,700 is attacked in a quarter, so a model that always says "no" is over 99.9% accurate. That's why the table counts attacks near the top instead.

## Attempts to break the result

| Check | Top 10% |
|---|---|
| Full model | 78% |
| Only facts with a date, which can't leak the future | 72% |
| Trained on shuffled answers, so it should do no better than luck (10%) | 12% |
| Simple rule: companies whose flaws are attacked most often | 45% |
| Only companies never attacked before (36 attacks) | 61% (EPSS 28%) |

These checks used an older version of scikit-learn, where the full model scored 78%.

## Limits

- Descriptions and scores are today's versions, not the ones from each past date. The "only facts with a date" check suggests this matters little.
- CISA's list isn't complete, so some "not attacked" flaws may have been attacked.
- The saved places get old. Train again every few months.

## Train it yourself

You don't need this to use FixFirst. It downloads about 150 MB and takes a few minutes. A second run uses the saved downloads; delete the `data/model` folder first to get new ones.

```bash
python -m pip install -r requirements-model.txt
```

```bash
python -m model.train
```

Data: NVD (through the [fkie-cad mirror](https://github.com/fkie-cad/nvd-json-data-feeds)), CISA KEV, [EPSS](https://www.first.org/epss/) and [Exploit-DB](https://gitlab.com/exploit-database/exploitdb).
