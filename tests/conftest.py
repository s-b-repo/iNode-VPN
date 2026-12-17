"""Make the bundled backend importable however pytest is invoked:
from the repo root (`pytest`), from backends/h3csvpn/ (its pyproject
testpaths point here), or in CI. No packages need to be installed."""
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKENDS = os.path.join(REPO_ROOT, "backends")
if BACKENDS not in sys.path:
    sys.path.insert(0, BACKENDS)
