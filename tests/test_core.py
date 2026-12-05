import hashlib
import hmac
import inspect
import io
import os
import unittest
from pathlib import Path
from typing import List

from webhook_verify_scan import cli
from webhook_verify_scan.load import InputError, read_source
from webhook_verify_scan.report import render
from webhook_verify_scan.scan import Finding, language, split_args
from tests.test_cli_samples import sample_bytes

ROOT = Path(__file__).resolve().parent.parent


class CoreTests(unittest.TestCase):
    def test_language_py(self) -> None:
        self.assertEqual([language('a.py'), language('dir/b.py')], ['py', 'py'])

    def test_language_js_ts_mjs_cjs(self) -> None:
        names = ('a.js', 'a.mjs', 'a.cjs', 'a.ts', 'a.tsx', 'a.mts', 'a.cts')
        self.assertEqual([language(x) for x in names], ['js'] * len(names))

    def test_language_extension_case_insensitive(self) -> None:
        self.assertEqual([language('A.PY'), language('a.TS'), language('B.TSX')], ['py', 'js', 'js'])

    def test_language_other_is_none(self) -> None:
        self.assertEqual([language(x) for x in ('a.txt', 'a.py.txt', 'py', '', 'a.ts.txt')], [None] * 5)

    def test_split_args_nested_and_strings(self) -> None:
        self.assertEqual(split_args('f(a, "x,)", [1, 2], g(3, 4))', 1), ['a', '"x,)"', '[1, 2]', 'g(3, 4)'])

    def test_split_args_empty_call(self) -> None:
        self.assertEqual(split_args('f()', 1), [])

    def test_split_args_unclosed_returns_none(self) -> None:
        self.assertIsNone(split_args('f(a, b', 1))

    def test_split_args_trims_spaces(self) -> None:
        self.assertEqual(split_args('f( a )', 1), ['a'])

    def read_data(self, data: bytes) -> str:
        return read_source('test.py', lambda path, size: data)

    def assert_input_error(self, data: bytes, message: str) -> None:
        with self.assertRaises(InputError) as error:
            self.read_data(data)
        self.assertEqual(str(error.exception), message)

    def test_read_ok(self) -> None:
        self.assertEqual(self.read_data(b'x = 1\n'), 'x = 1\n')

    def test_read_bom_removed(self) -> None:
        self.assertEqual(self.read_data(b'\xef\xbb\xbfx = 1\n'), 'x = 1\n')

    def test_read_empty_raises(self) -> None:
        self.assert_input_error(b'', 'input is empty')

    def test_read_bom_only_raises_empty(self) -> None:
        self.assert_input_error(b'\xef\xbb\xbf', 'input is empty')

    def test_read_exactly_1048576_bytes_ok(self) -> None:
        self.assertEqual(self.read_data(b'x' * 1048576), 'x' * 1048576)

    def test_read_1048577_bytes_raises(self) -> None:
        self.assert_input_error(b'x' * 1048577, 'input is too large')

    def test_read_not_utf8_raises(self) -> None:
        self.assert_input_error(b'\xff\xfe', 'input is not valid UTF-8')

    def test_read_oserror_raises(self) -> None:
        def fail(path: str, size: int) -> bytes:
            raise OSError()
        with self.assertRaises(InputError) as error:
            read_source('test.py', fail)
        self.assertEqual(str(error.exception), 'cannot read input')

    def test_read_asks_for_1048577_bytes(self) -> None:
        calls = []  # type: List[tuple]
        def read(path: str, size: int) -> bytes:
            calls.append((path, size))
            return b'x'
        self.assertEqual(read_source('test.py', read), 'x')
        self.assertEqual(calls, [('test.py', 1048577)])

    def test_render_clean(self) -> None:
        self.assertEqual(render('a.py', []), ('summary: 0 findings\n', 0))

    def test_render_findings_then_summary(self) -> None:
        findings = [Finding(3, 'first', 'detail one'), Finding(3, 'second', 'detail two')]
        self.assertEqual(render('a.py', findings), ('a.py:3: first: detail one\na.py:3: second: detail two\nsummary: 2 findings\n', 1))

    def test_github_docs_hmac_vector(self) -> None:
        digest = hmac.new("It's a Secret to Everybody".encode('utf-8'), msg='Hello, World!'.encode('utf-8'), digestmod=hashlib.sha256).hexdigest()
        self.assertEqual(digest, '757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17')
        self.assertIn('hmac.new(secret_token.encode("utf-8"), msg=payload_body, digestmod=hashlib.sha256).hexdigest()', sample_bytes('safe.py').decode('utf-8'))

    def test_check_script_is_executable(self) -> None:
        self.assertTrue((ROOT / 'check').is_file())
        self.assertTrue(os.access(ROOT / 'check', os.X_OK))

    def test_code_has_no_forbidden_calls(self) -> None:
        forbidden = ['os.environ', 'os.getenv', 'import os', 'sub' + 'process', 'import' + 'lib', 'ev' + 'al(', 'ex' + 'ec(', 'sock' + 'et', 'url' + 'lib', 'temp' + 'file', 'split' + 'lines']
        for name in ('scan.py', 'load.py', 'report.py', 'cli.py'):
            source = (ROOT / 'webhook_verify_scan' / name).read_text()
            for word in forbidden:
                self.assertNotIn(word, source)


class CliErrorTests(unittest.TestCase):
    def check_error(self, args: List[str], data: bytes, message: str) -> None:
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(args, out, err, lambda path, size: data), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: ' + message + '\n')

    def test_cli_no_file(self) -> None:
        self.check_error([], b'x', 'expected one FILE argument')

    def test_cli_two_files(self) -> None:
        self.check_error(['a.py', 'b.py'], b'x', 'expected one FILE argument')

    def test_cli_unknown_option(self) -> None:
        self.check_error(['--x'], b'x', 'unknown option')

    def test_cli_dash_is_unknown_option(self) -> None:
        self.check_error(['-'], b'x', 'unknown option')

    def test_cli_unsupported_type(self) -> None:
        def fail(path: str, size: int) -> bytes:
            self.fail('reader called')
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(['notes.txt'], out, err, fail), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: unsupported file type\n')

    def test_cli_tsx_mts_cts_are_supported(self) -> None:
        for name in ('hook.tsx', 'hook.mts', 'hook.cts'):
            out, err = io.StringIO(), io.StringIO()
            code = cli.main([name], out, err, lambda path, size: b'const x = 1;\n')
            self.assertEqual(err.getvalue(), '', name)
            self.assertEqual(code, 0, name)
            self.assertIn('summary: 0 findings\n', out.getvalue(), name)

    def test_cli_missing_file(self) -> None:
        def fail(path: str, size: int) -> bytes:
            raise OSError()
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(['missing.py'], out, err, fail), 2)
        self.assertEqual(out.getvalue(), '')
        self.assertEqual(err.getvalue(), 'error: cannot read input\n')

    def test_cli_empty_file_exit_2(self) -> None:
        self.check_error(['a.py'], b'', 'input is empty')

    def test_cli_not_utf8_exit_2(self) -> None:
        self.check_error(['a.py'], b'\xff', 'input is not valid UTF-8')

    def test_cli_too_large_exit_2(self) -> None:
        self.check_error(['a.py'], b'x' * 1048577, 'input is too large')

    def test_cli_error_does_not_echo_input(self) -> None:
        self.check_error(['a.py'], b'secret\xff', 'input is not valid UTF-8')

    def test_cli_module_runs_as_main(self) -> None:
        self.assertIn('if __name__ == "__main__":\n    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))', inspect.getsource(cli))
