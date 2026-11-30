"""Retained input paths are a store implementation detail."""
import ast
from pathlib import Path


def test_provider_callers_do_not_construct_input_paths():
    provider = Path(__file__).resolve().parents[2] / 'runtime' / 'cell' / 'provider'
    violations = []
    for path in sorted(provider.glob('*.py')):
        if path.name == 'store.py' or path.name.startswith('test_'):
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                if isinstance(node.right, ast.Constant) and node.right.value == 'inputs':
                    violations.append(f'{path.name}:{node.lineno}')
            if isinstance(node, ast.Call):
                name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', '')
                if name in {'join', 'joinpath', 'open', 'Path'}:
                    for arg in node.args:
                        if (isinstance(arg, ast.Constant) and isinstance(arg.value, str) and
                                (arg.value == 'inputs' or '/inputs/' in arg.value or arg.value.endswith('/inputs'))):
                            violations.append(f'{path.name}:{node.lineno}')
    assert not violations, 'input paths outside store.py: ' + ', '.join(violations)
