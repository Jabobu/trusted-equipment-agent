"""Generate a P-256 comms keypair for signing setup messages.

    python -m protocol.setup.keygen [--out PATH]

The keypair JSON (``private_key``, ``public_key``) is written to ``--out`` with
mode 0600, or to stdout when no path is given.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .messages import canonical_json_text
from .signing import generate_keypair_hex


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="setup-keygen", description="generate a P-256 comms keypair")
    parser.add_argument("--out", help="write the keypair JSON to this file (mode 0600)")
    args = parser.parse_args(argv)
    text = canonical_json_text(generate_keypair_hex(), include_signature=True) + "\n"
    if not args.out:
        sys.stdout.write(text)
        return 0
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    out.chmod(0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
