"""Check public local links and source syntax without importing application code."""
from pathlib import Path
import os
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]


def main():
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT)
    files = [ROOT / os.fsdecode(name) for name in tracked.split(b'\0') if name]
    missing = [p for p in files if not p.is_file()]
    if missing:
        for path in missing:
            print(f'Missing tracked file: {path.relative_to(ROOT)}', file=sys.stderr)
        return 1
    public = set(files)
    for path in files:
        public.update(parent for parent in path.parents if parent.is_relative_to(ROOT))
    errors = []
    for path in (p for p in files if p.suffix == '.md'):
        for target in re.findall(r'\[[^\]]+\]\(([^)]+)\)', path.read_text()):
            target = target.strip('<>')
            if urlsplit(target).scheme or target.startswith('#'):
                continue
            relative = unquote(target.split('#', 1)[0])
            if relative and (path.parent / relative).resolve() not in public:
                errors.append(f'{path.relative_to(ROOT)}: missing link {target}')
    for path in (p for p in files if p.suffix == '.py'):
        try:
            compile(path.read_bytes(), str(path), 'exec')
        except (SyntaxError, UnicodeError) as error:
            errors.append(f'{path.relative_to(ROOT)}: {error}')
    for path in (p for p in files if p.suffix == '.sh'):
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
