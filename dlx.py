#!/usr/bin/env python3
"""dlx launcher.

Works on a bare Python 3.9+ install with no third-party packages:

    python dlx.py --help
    python dlx.py doctor
    python dlx.py get https://example.com/file.bin --sha256 <hex>
"""

import sys

if sys.version_info < (3, 9):
    sys.stderr.write("dlx requires Python 3.9 or newer\n")
    raise SystemExit(2)

from dlx.cli import run  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run())
