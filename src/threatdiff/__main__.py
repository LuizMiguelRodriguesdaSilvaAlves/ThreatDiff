"""Allow running ThreatDiff with python -m threatdiff."""

from threatdiff.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
