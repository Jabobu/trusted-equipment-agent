"""Check public local links and source syntax without importing application code."""
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {'.git', '.prc-local', '.venv', 'node_modules', 'target', 'build',
            'artifacts', 'generated', 'testdata', '__pycache__'}


def sources(suffix):
    return sorted(path for path in ROOT.rglob('*' + suffix)
                  if not EXCLUDED.intersection(path.relative_to(ROOT).parts))


def main():
    errors = []
    for path in sources('.md'):
        for target in re.findall(r'\[[^\]]+\]\(([^)]+)\)', path.read_text()):
            target = target.strip('<>')
            if urlsplit(target).scheme or target.startswith('#'):
                continue
            relative = unquote(target.split('#', 1)[0])
            if relative and not (path.parent / relative).resolve().exists():
                errors.append(f'{path.relative_to(ROOT)}: missing link {target}')
    for path in sources('.py'):
        try:
            compile(path.read_bytes(), str(path), 'exec')
        except (SyntaxError, UnicodeError) as error:
            errors.append(f'{path.relative_to(ROOT)}: {error}')
    for path in sources('.sh'):
        result = subprocess.run(['bash', '-n', str(path)], text=True, capture_output=True)
        if result.returncode:
            errors.append(f'{path.relative_to(ROOT)}: {result.stderr.strip()}')
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print('Public local links and Python/shell syntax checked')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
