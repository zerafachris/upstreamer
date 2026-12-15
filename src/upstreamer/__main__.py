"""Allow `python -m upstreamer ...` (used by generated systemd units and crontab lines)."""

from upstreamer.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
