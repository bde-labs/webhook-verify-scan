"""Smoke tests for the packaged console script and the module entry point."""
import importlib
import inspect
import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import List
from typing import Dict, List, Optional, Tuple

COMMAND = 'webhook-verify-scan'
PACKAGE = 'webhook_verify_scan'
SPEC = 'webhook_verify_scan.cli:main_cli'
ROOT = Path(__file__).resolve().parents[1]
CLEAN = ['samples/safe.py']
FLAGGED = ['samples/plain-compare.py']
STDIN_ARGS = None
STDIN_SAMPLE = None


def project_scripts(path: Path) -> Dict[str, str]:
    found: Dict[str, str] = {}
    in_scripts = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            in_scripts = line == "[project.scripts]"
            continue
        if not in_scripts or not line or line.startswith("#"):
            continue
        script_name, value = line.split("=", 1)
        found[script_name.strip()] = value.strip().strip("\"'")
    return found


def resolve(args: List[str]) -> List[str]:
    return [str(ROOT / arg) if arg.startswith("samples/") else arg for arg in args]


def invoke(func, argv: List[str], stdin_bytes: Optional[bytes] = None) -> Tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    saved_argv, saved_stdin = sys.argv, sys.stdin
    sys.argv = list(argv)
    if stdin_bytes is not None:
        sys.stdin = io.TextIOWrapper(io.BytesIO(stdin_bytes), encoding="utf-8")
    try:
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = func()
            except SystemExit as exc:
                code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv, sys.stdin = saved_argv, saved_stdin
    return code, out.getvalue(), err.getvalue()


class ConsoleScriptTest(unittest.TestCase):
    def setUp(self) -> None:
        self.assertEqual(project_scripts(ROOT / "pyproject.toml"), {COMMAND: SPEC})
        mod_name, fn_name = SPEC.split(":")
        self.func = getattr(importlib.import_module(mod_name), fn_name)

    def test_entry_point_takes_no_required_arguments(self) -> None:
        required = [
            p for p in inspect.signature(self.func).parameters.values()
            if p.default is inspect.Parameter.empty
            and p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        self.assertEqual(required, [])

    def test_clean_sample_exits_zero(self) -> None:
        code, out, err = invoke(self.func, [COMMAND] + resolve(CLEAN))
        self.assertEqual(code, 0, err)
        self.assertTrue(out.strip())

    def test_flagged_sample_exits_one(self) -> None:
        code, out, err = invoke(self.func, [COMMAND] + resolve(FLAGGED))
        self.assertEqual(code, 1, err)
        self.assertTrue(out.strip())

    def test_bad_arguments_exit_two(self) -> None:
        code, _, err = invoke(self.func, [COMMAND])
        self.assertEqual(code, 2)
        self.assertIn("error", err.lower())

    def test_stdin_dash_reads_standard_input_bytes(self) -> None:
        if STDIN_SAMPLE is None:
            self.skipTest("command does not read standard input")
        data = (ROOT / STDIN_SAMPLE).read_bytes()
        code, out, err = invoke(self.func, [COMMAND] + list(STDIN_ARGS), stdin_bytes=data)
        self.assertEqual(code, 1, err)
        self.assertTrue(out.strip())

    def test_python_dash_m_package_matches_console_script(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for args, expected in ((CLEAN, 0), (FLAGGED, 1)):
            proc = subprocess.run(
                [sys.executable, "-B", "-m", PACKAGE] + resolve(args),
                cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, timeout=60,
            )
            self.assertEqual(proc.returncode, expected, proc.stderr)
            code, out, _ = invoke(self.func, [COMMAND] + resolve(args))
            self.assertEqual(code, expected)
            self.assertEqual(proc.stdout, out)


if __name__ == "__main__":
    unittest.main()
