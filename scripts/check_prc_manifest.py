"""Check recorded integration input hashes, or print them for deliberate repinning.

This never discovers device identities, commissions a runtime or rewrites trust
pins. Scene source verification is a separate `runtime.prc.setup --source-only`
operation and runs before any delegated scene validator.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, default=ROOT / 'integration/prc/dependencies.json')
    parser.add_argument('--print-source-hashes', action='store_true',
                        help='Print current hashes for review; do not modify the manifest')
    args = parser.parse_args()
    document = json.loads(args.manifest.read_bytes())
    expected = document['integration_source_inputs']['sha256']
    if not expected:
        raise SystemExit('Integration source input inventory is empty')
    actual = {}
    for relative in expected:
        if (not relative or Path(relative).is_absolute() or '..' in Path(relative).parts):
            raise SystemExit('Integration input must be repository-relative without parent traversal: ' + relative)
        path = ROOT / relative
        if (not path.is_relative_to(ROOT) or path.is_symlink()
                or not path.is_file() or path.resolve() != path):
            raise SystemExit('Non-ordinary integration input: ' + relative)
        actual[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    if args.print_source_hashes:
        print(json.dumps(actual, indent=2, sort_keys=True))
        return
    differences = [relative for relative in expected if expected[relative] != actual[relative]]
    if differences:
        raise SystemExit('Integration input differs from recorded source: ' + ', '.join(differences))
    print('INTEGRATION_SOURCE_INPUTS_OK', len(actual))


if __name__ == '__main__':
    main()
