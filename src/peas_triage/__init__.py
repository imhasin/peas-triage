"""peas-triage: triage/reader for saved linPEAS / winPEAS output. Offline, stdlib only."""
from .engine import __version__, main, run_linux, run_windows

__all__ = ["__version__", "main", "run_linux", "run_windows"]
