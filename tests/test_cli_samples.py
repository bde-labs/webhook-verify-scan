import io
import unittest
from pathlib import Path

from webhook_verify_scan.cli import main

ROOT = Path(__file__).resolve().parent.parent


def sample_bytes(name: str) -> bytes:
    return (ROOT / "samples" / name).read_bytes()


class SampleTests(unittest.TestCase):
    def check_sample(self, name: str, expected: str, status: int) -> None:
        out, err = io.StringIO(), io.StringIO()
        def read_bytes(path: str, size: int) -> bytes:
            return sample_bytes(name)
        self.assertEqual(main(["samples/" + name], out, err, read_bytes), status)
        self.assertEqual(out.getvalue(), expected)
        self.assertEqual(err.getvalue(), "")

    def test_cli_self_minted_ts_exit_1(self) -> None:
        self.check_sample('self-minted.ts', 'samples/self-minted.ts:12: self-minted-signature: the signature given to constructEvent is made inside this function, not read from the request\nsummary: 1 findings\n', 1)

    def test_cli_self_minted_py_exit_1(self) -> None:
        self.check_sample('self-minted.py', 'samples/self-minted.py:8: self-minted-signature: the signature given to compare_digest is made inside this function, not read from the request\nsummary: 1 findings\n', 1)

    def test_cli_empty_secret_py_exit_1(self) -> None:
        self.check_sample('empty-secret.py', 'samples/empty-secret.py:3: empty-or-default-secret: WEBHOOK_SECRET falls back to a literal value when no secret is configured\nsamples/empty-secret.py:4: empty-or-default-secret: signing_key falls back to a literal value when no secret is configured\nsamples/empty-secret.py:6: empty-or-default-secret: label_secret is set to an empty string\nsamples/empty-secret.py:7: empty-or-default-secret: token_secret falls back to a literal value when no secret is configured\nsummary: 4 findings\n', 1)

    def test_cli_empty_secret_js_exit_1(self) -> None:
        self.check_sample('empty-secret.js', 'samples/empty-secret.js:3: empty-or-default-secret: webhookSecret falls back to a literal value when no secret is configured\nsamples/empty-secret.js:4: empty-or-default-secret: signingKey falls back to a literal value when no secret is configured\nsamples/empty-secret.js:6: empty-or-default-secret: secretValue is set to an empty string\nsummary: 3 findings\n', 1)

    def test_cli_plain_compare_py_exit_1(self) -> None:
        self.check_sample('plain-compare.py', 'samples/plain-compare.py:7: plain-compare: a signature is compared with ==; use a constant-time compare\nsamples/plain-compare.py:9: plain-compare: a signature is compared with !=; use a constant-time compare\nsummary: 2 findings\n', 1)

    def test_cli_plain_compare_js_exit_1(self) -> None:
        self.check_sample('plain-compare.js', 'samples/plain-compare.js:5: plain-compare: a signature is compared with ===; use a constant-time compare\nsummary: 1 findings\n', 1)

    def test_cli_reserialized_ts_exit_1(self) -> None:
        self.check_sample('reserialized.ts', 'samples/reserialized.ts:7: reserialized-body: constructEvent is given a re-serialized body; use the raw request body\nsummary: 1 findings\n', 1)

    def test_cli_reserialized_py_exit_1(self) -> None:
        self.check_sample('reserialized.py', 'samples/reserialized.py:8: reserialized-body: hmac.new is given a re-serialized body; use the raw request body\nsummary: 1 findings\n', 1)

    def test_cli_safe_py_exit_0(self) -> None:
        self.check_sample('safe.py', 'summary: 0 findings\n', 0)

    def test_cli_safe_ts_exit_0(self) -> None:
        self.check_sample('safe.ts', 'summary: 0 findings\n', 0)

