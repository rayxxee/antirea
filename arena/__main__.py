"""Module entrypoint for `python -m arena`."""

import sys
from arena.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
