# FixFirst

**Shows which security flaws to fix first, and why.**

A security scanner can report hundreds of flaws at once, and no team can fix them all today. Sorting by severity doesn't solve this, because severity shows how bad an attack could be, not how likely it is. FixFirst puts the flaws that are both dangerous and likely to be attacked at the top, with a plain-English reason for each. It also checks whether your code uses each affected package, and adds a second opinion from its own machine learning model.

![The FixFirst dashboard](docs/dashboard.png)

## Results from a real scan

This is a scan of [PyGoat](https://github.com/adeyosemanputra/pygoat), a practice app that is insecure on purpose, on 26 December 2026.

| Step | Count |
|---|---|
| Warnings from the scanner | 587 |
| Different flaws, without repeats | 234 |
| Flaws to fix now | 7 |
| Flaws in packages the code doesn't seem to use | 80 |

Only one of these flaws, CVE-2023-4863, is on the US government's list of flaws already used by hackers. Sorting by severity puts it at #24. FixFirst puts it at #1.

The formula is designed to do that, so it isn't proof that the whole ranking is accurate. The attack estimates also change daily, so your numbers may differ a little.

## The model

The model learned from past attacks and was tested on 130 attacks from 2026 that it had never seen. This is how many of them were already in the top 10% of each list, before they were reported:

| Method | Attacks caught in the top 10% |
|---|---|
| Severity only | 38% |
| EPSS estimate | 39% |
| **FixFirst's model** (uses EPSS as one input) | **76%** |

Most of those attacks were on products from big companies, not open-source packages. So the model gives a second opinion and doesn't change the order. [MODEL.md](MODEL.md) has the method, the checks and the limits.

## Run it

You need Python 3.10 or newer. To check, run `python --version` on Windows, or `python3 --version` on macOS or Linux. If yours is older or missing, install the latest version from [python.org](https://www.python.org/downloads/) and open a new terminal window.

Next, create a separate space for the project's packages.

On Windows:

```bash
python -m venv .venv
```

```bash
.venv\Scripts\activate
```

If PowerShell says that running scripts is disabled, use Command Prompt instead.

On macOS or Linux:

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

The line you type on should now start with `(.venv)`. Each time you open a new terminal window, run the second command again.

Then, on any system, install the packages and open the example report:

```bash
python -m pip install -r requirements.txt
```

```bash
python -m fixfirst samples/pygoat.json --code samples/pygoat-code --open
```

To run the tests:

```bash
python -m pytest
```

The tests for training the model are skipped unless you also install `requirements-model.txt`.

## Scan your own project

1. Install the free scanner, [Trivy](https://github.com/aquasecurity/trivy/releases/tag/v0.77.0). This project was tested with version 0.77.0. Never use versions 0.69.4 to 0.69.6, because [attackers tampered with them](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23).
2. Make sure your `requirements.txt` has exact versions, such as `django==4.2`. Trivy skips loose ones, such as `django>=4`.
3. Run FixFirst on the project's folder:

```bash
python -m fixfirst path/to/your/project --open
```

This scans the packages and checks your code. If you already have a saved Trivy report, give FixFirst the report and add `--code path/to/your/project`.

## How the score works

**Risk = chance of attack × possible damage**, shown from 0 to 100. It's halved if your code doesn't seem to use the package.

- **Chance of attack** is 100% if the flaw is on the [CISA KEV list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of flaws already used in attacks. Otherwise it's the [EPSS](https://www.first.org/epss/) estimate for the next 30 days.
- **Possible damage** is the flaw's published severity score (CVSS) out of 10.
- **Your code** uses a package if it imports it, or names it in a setting. FixFirst reads Python files and notebooks but never runs them. If it can't read some of the code, it says so and leaves the risk alone.
- **Fix now** means a risk of 10 or more. **Fix soon** means 1 to 10. **Fix later** is anything lower.
- If a flaw has no attack data, FixFirst uses the average chance and says so. It never treats missing data as safe.

## Files

| File | Job |
|---|---|
| `fixfirst/reader.py` | Runs Trivy, reads its report and merges repeated flaws |
| `fixfirst/usage.py` | Looks for each package in the project's code |
| `fixfirst/feeds.py` | Downloads the attack data once a day |
| `fixfirst/opinion.py` | Reads the model's saved opinions |
| `fixfirst/ranking.py` | Scores, sorts and explains the flaws |
| `fixfirst/page.py`, `fixfirst/dashboard.html` | Create the web page |
| `fixfirst/__main__.py` | Runs the steps in order |
| `model/collect.py` | Downloads past flaws and turns them into facts |
| `model/train.py` | Trains and tests the model |
| `tests/` | Checks that everything works |

## Limits

- Using a package doesn't prove that your code reaches the faulty part of it.
- A package can matter without being imported. For example, Flask needs Werkzeug. That's why the risk is halved, not removed. Half is a judgement call that hasn't been tested yet.
- The code check only works for Python.
- FixFirst's formula was no better than severity alone at finding the 2026 attacks in the top 10% (both 38%). The model did better, but it's hardly tested on open-source packages.
- It only knows about flaws that Trivy finds.

It changes the order of the flaws and never hides one.

## Next steps

- [x] Read the scan and add attack data
- [x] Rank the flaws and show a dashboard
- [x] Check whether the project's code uses each affected package
- [x] Train a model and test it against past attacks
- [ ] Post the top fixes on GitHub pull requests
- [ ] Put it online

## Credits

Attack data: CISA KEV, EPSS by FIRST.org and Exploit-DB. Past flaws: NVD, through the fkie-cad mirror. Scanner and flaw details: Trivy by Aqua Security. Practice app: OWASP PyGoat.
