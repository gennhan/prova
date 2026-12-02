"""Entrypoint for `python -m prova`."""

import sys

from prova.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
