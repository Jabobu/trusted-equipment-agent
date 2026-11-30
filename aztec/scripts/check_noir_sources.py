"""Verify the released Git trees resolved by Nargo 1.0.0-rc.3."""
import argparse
import json
from pathlib import Path
import subprocess


def check_sources(target, before_compile):
    pins = json.loads((Path(__file__).resolve().parents[1] / "native-toolchain.json").read_text())
    for source, commit in pins["noir_dependencies"].items():
        if target == "circuit" and source != "noir-lang/poseidon/v0.3.0":
            continue
        cache = Path.home() / "nargo/github.com" / source
        if before_compile and not cache.exists():
            continue  # The compiler will fetch this source by tag.
        revision = subprocess.check_output(["git", "-C", cache, "rev-parse", "HEAD"], text=True).strip()
        status = subprocess.check_output(["git", "-C", cache, "status", "--porcelain", "--untracked-files=all"], text=True)
        if revision != commit or status:
            raise SystemExit(f"Unapproved Noir dependency tree: {source} (expected {commit})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=("circuit", "contract", "registry_contract"))
    parser.add_argument("--before-compile", action="store_true")
    args = parser.parse_args()
    check_sources(args.target, args.before_compile)
