"""The one place that knows the version: the VERSION file."""
import os

try:
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "VERSION"), encoding="utf-8") as _f:
        VERSION = _f.read().strip() or "dev"
except OSError:
    VERSION = "dev"
