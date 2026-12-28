"""Step 2: look for each flawed package in the project's own Python code."""

import ast
import json
import os
import warnings
from pathlib import Path

# The files that list an app's packages. A project can hold several apps, each with its own list.
PACKAGE_LISTS = {"requirements.txt", "Pipfile.lock", "poetry.lock", "uv.lock"}

# Some packages have a different name in code: you install "pillow" but write "import PIL".
NAMES_IN_CODE = {
    "beautifulsoup4": "bs4", "gitpython": "git", "mysqlclient": "mysqldb", "opencv-python": "cv2",
    "pillow": "pil", "protobuf": "google.protobuf", "psycopg2-binary": "psycopg2", "pycryptodome": "crypto",
    "djangorestframework": "rest_framework", "pyjwt": "jwt", "pyopenssl": "openssl", "pyyaml": "yaml",
    "scikit-learn": "sklearn", "setuptools": "pkg_resources", "attrs": "attr",
}


class App:
    """One package list and the code that belongs to it."""

    def __init__(self):
        self.names = {}         # each name the code uses -> where we first saw it
        self.files = 0
        self.all_read = True    # False if some of the code couldn't be read


def check_usage(folder, flaws):
    """Note for every flaw whether the project's code uses the affected package."""
    folder = Path(folder)
    apps = _read_code(folder, {Path(place["file"]).parent for flaw in flaws for place in flaw.places})
    for flaw in flaws:
        for place in flaw.places:
            file = Path(place["file"])
            app = apps.get(file.parent)
            if file.name not in PACKAGE_LISTS or app is None:
                place["use"] = "unknown"    # not Python, or there is no code beside this list
                continue
            place["used_at"] = _find(flaw.package, app.names)
            # Only say "not seen" after reading everything. Otherwise we simply don't know.
            place["use"] = "used" if place["used_at"] else "not seen" if app.files and app.all_read else "unknown"

        # One app that uses the package is enough. "not seen" needs every app to agree.
        uses = {place["use"] for place in flaw.places}
        flaw.use = "used" if "used" in uses else "unknown" if "unknown" in uses else "not seen"


def _read_code(folder, app_folders):
    """Read every Python file and notebook. Each belongs to the nearest folder above it that has a package list."""
    apps = {path: App() for path in app_folders}
    for current, subfolders, files in os.walk(folder):
        # Skip hidden folders and installed packages, because they aren't the project's own code.
        subfolders[:] = sorted(
            name for name in subfolders
            if not name.startswith(".") and name not in ("node_modules", "site-packages")
            and not (Path(current) / name / "pyvenv.cfg").exists()
        )
        here = Path(current).relative_to(folder)
        if PACKAGE_LISTS & set(files):
            apps.setdefault(here, App())
        app = next((apps[path] for path in (here, *here.parents) if path in apps), None)
        if app is None:
            continue
        for name in sorted(files):
            if name.endswith((".py", ".ipynb")):
                app.files += 1
                _read_file(Path(current) / name, (here / name).as_posix(), app)
    return apps


def _read_file(path, shown_as, app):
    try:
        if path.suffix == ".py":
            _read_names(path.read_bytes(), shown_as + ", line {line}", app)
        else:
            cells = json.loads(path.read_bytes())["cells"]
            for number, cell in enumerate(cells, start=1):
                lines = "".join(cell["source"]).splitlines()
                # Lines such as "%matplotlib inline" and "pip install nltk" are commands, not Python.
                if cell["cell_type"] == "code" and not (lines and lines[0].startswith("%%")):
                    code = "\n".join("" if line.startswith(("%", "!", "pip ")) else line for line in lines)
                    _read_names(code, f"{shown_as}, cell {number}", app)
    except (OSError, SyntaxError, ValueError, KeyError, TypeError, RecursionError, MemoryError):
        app.all_read = False


def _read_names(code, place, app):
    """Note every name that a piece of code imports or mentions."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(code)    # this reads the code but never runs it
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):                              # import yaml
            names = [item.name for item in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:    # from PIL import Image
            names = [f"{node.module}.{item.name}" for item in node.names]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Django loads packages by name, such as "allauth.urls" in its settings.
            if all(part.isidentifier() for part in node.value.split(".")):
                names = [node.value]
        for name in names:
            app.names.setdefault(name.lower(), place.replace("{line}", str(getattr(node, "lineno", ""))))


def _find(package, names):
    """Return where the code uses a package, or None."""
    package = package.lower().replace("_", "-").replace(".", "-")
    in_code = [NAMES_IN_CODE.get(package), package.replace("-", "_")]
    for prefix in ("python-", "django-"):    # python-dotenv is "dotenv" in code
        in_code.append(package.removeprefix(prefix).replace("-", "_"))
    for wanted in filter(None, in_code):
        for name, seen_at in names.items():
            if name == wanted or name.startswith(wanted + "."):
                return seen_at
    return None
