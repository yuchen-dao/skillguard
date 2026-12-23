"""Allow running `python -m skillguard` directly."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
