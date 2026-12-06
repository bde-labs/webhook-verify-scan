"""Regression tests for Codex P2 findings on the line scanner."""
import unittest

from webhook_verify_scan.scan import names_in, scan, split_args


def rules(code: str, lang: str):
    return [(f.line, f.rule) for f in scan(code, lang)]


class QuotedBracesInInterpolationTests(unittest.TestCase):
    def test_quoted_closing_brace_does_not_end_interpolation(self) -> None:
        cases = [
            ('def f(signature):\n    log(f"{\'}\' == signature}")', 'py'),
            ('function f(signature) {\n  log(`${"}" === signature}`);\n}', 'js'),
            ("function f(signature) {\n  log(`${'}' !== signature}`);\n}", 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(2, 'plain-compare')])

    def test_quoted_brace_then_literal_text_still_masked(self) -> None:
        code = 'def f(x):\n    log(f"{x + \'}\'} signature == expected")'
        self.assertEqual(scan(code, 'py'), [])


class RegexBracesInScopeTests(unittest.TestCase):
    def test_regex_brace_in_callback_does_not_keep_scope_open(self) -> None:
        for regex in (r'/\{/', r'/[{]/g', r'/\{\{/', r'/"{/'):
            code = ('function handle(p, s, items, req) {\n'
                    '  items.forEach((item) => {\n'
                    '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                    '    log(' + regex + '.test(item));\n'
                    '  });\n'
                    '  const h = req.headers["stripe-signature"];\n'
                    '  return stripe.webhooks.constructEvent(p, h, s);\n'
                    '}')
            with self.subTest(regex=regex):
                self.assertEqual(scan(code, 'js'), [])

    def test_division_is_not_a_regex(self) -> None:
        code = ('function handle(p, s, items, a, b) {\n'
                '  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  items.forEach((item) => { log(a / b / 2); });\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])


class SigningNameInStringTests(unittest.TestCase):
    def test_signing_name_in_string_argument_not_self_minted(self) -> None:
        cases = [
            ('function f(p, req, s) {\n  return stripe.webhooks.constructEvent(p, req.headers.get("generateTestHeaderString("), s);\n}', 'js'),
            ("def f(k, req):\n    return hmac.compare_digest(req.headers['hmac.new('], req.headers['x.digest('])", 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_signing_call_inside_interpolation_still_self_minted(self) -> None:
        code = 'function f(p, s) {\n  return stripe.webhooks.constructEvent(p, `${stripe.webhooks.generateTestHeaderString({ payload: p, secret: s })}`, s);\n}'
        self.assertEqual(rules(code, 'js'), [(2, 'self-minted-signature')])


class TemplateProvenanceTests(unittest.TestCase):
    def test_template_reassignment_keeps_minted_value(self) -> None:
        code = ('function f(p, s) {\n'
                '  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  h = `${h}`;\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])

    def test_template_alias_of_minted_value_is_minted(self) -> None:
        code = ('function f(p, s) {\n'
                '  const made = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  const h = `t=${made}`;\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])

    def test_template_of_request_value_clears_provenance(self) -> None:
        code = ('function f(p, s, req) {\n'
                '  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  h = `${req.headers["stripe-signature"]}`;\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])


class PropertyHasherTests(unittest.TestCase):
    def test_hasher_stored_in_property(self) -> None:
        cases = [
            ('class V {\n  verify(p, s) {\n    this.ctx = crypto.createHmac("sha256", s);\n    this.ctx.update(JSON.stringify(p));\n  }\n}', 'js', 4),
            ('class V:\n    def verify(self, p, k):\n        self.ctx = hashlib.sha256()\n        self.ctx.update(json.dumps(p).encode())', 'py', 4),
            ('class V:\n    def verify(self, p, k):\n        self.ctx = hmac.new(k, digestmod=hashlib.sha256)\n        self.ctx.update(json.dumps(p).encode())', 'py', 4),
        ]
        for code, lang, line in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(line, 'reserialized-body')])

    def test_non_hasher_property_update_not_flagged(self) -> None:
        code = 'class V {\n  save(p) {\n    this.ctx = new Map();\n    this.ctx.update(JSON.stringify(p));\n  }\n}'
        self.assertEqual(scan(code, 'js'), [])


    def test_property_overwritten_with_non_hasher_clears_provenance(self) -> None:
        cases = [
            ('class V {\n  verify(p, s) {\n    this.ctx = crypto.createHmac("sha256", s);\n    this.ctx = new Map();\n    this.ctx.update(JSON.stringify(p));\n  }\n}', 'js'),
            ('class V:\n    def verify(self, p, k):\n        self.ctx = hashlib.sha256()\n        self.ctx = {}\n        self.ctx.update(json.dumps(p).encode())', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_property_overwrite_that_keeps_hasher_keeps_provenance(self) -> None:
        cases = [
            # Conditional overwrite: provenance may survive.
            ('class V {\n  verify(p, s, f) {\n    this.ctx = crypto.createHmac("sha256", s);\n    if (f) this.ctx = new Map();\n    this.ctx.update(JSON.stringify(p));\n  }\n}', 'js', 5),
            ('class V:\n    def verify(self, p, k, f):\n        self.ctx = hashlib.sha256()\n        if f:\n            self.ctx = {}\n        self.ctx.update(json.dumps(p).encode())', 'py', 6),
            # Reads the old value.
            ('class V {\n  verify(p, s) {\n    this.ctx = crypto.createHmac("sha256", s);\n    this.ctx = wrap(this.ctx);\n    this.ctx.update(JSON.stringify(p));\n  }\n}', 'js', 5),
            ('class V:\n    def verify(self, p, k):\n        self.ctx = hashlib.sha256()\n        self.ctx = self.ctx.copy()\n        self.ctx.update(json.dumps(p).encode())', 'py', 5),
        ]
        for code, lang, line in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(line, 'reserialized-body')])

class QuotedMethodNameTests(unittest.TestCase):
    def test_quoted_and_computed_method_names_start_scope(self) -> None:
        for header in ('"verify"(p, h, s) {', "'verify'(p, h, s) {", '["verify"](p, h, s) {',
                       '[VERIFY](p, h, s) {', 'async "verify"(p, h, s) {'):
            # An object-literal method inside a function that minted h: the
            # method's own parameter h must not inherit that provenance.
            code = ('function make(p, s) {\n'
                    '  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                    '  return {\n'
                    '    ' + header + '\n'
                    '      return stripe.webhooks.constructEvent(p, h, s);\n'
                    '    },\n'
                    '  };\n'
                    '}')
            with self.subTest(header=header):
                self.assertEqual(scan(code, 'js'), [])



class ExportedDeclarationTests(unittest.TestCase):
    def test_exported_const_default_secret_is_found(self) -> None:
        for decl in ('export const', 'export let', 'export var'):
            code = '%s webhookSecret = process.env.WEBHOOK_SECRET || "dev";' % decl
            with self.subTest(decl=decl):
                self.assertEqual(rules(code, 'js'), [(1, 'empty-or-default-secret')])

    def test_exported_typed_const_empty_secret_is_found(self) -> None:
        code = 'export const webhookSecret: string = "";'
        self.assertEqual(rules(code, 'js'), [(1, 'empty-or-default-secret')])


class NestedCallOperandTests(unittest.TestCase):
    def test_left_call_with_comma_keeps_whole_operand(self) -> None:
        code = ('def f(request, expected):\n'
                '    if request.headers.get("X-Signature", "") == expected:\n'
                '        return True')
        self.assertEqual(rules(code, 'py'), [(2, 'plain-compare')])

    def test_both_operand_orders_agree(self) -> None:
        for line in ('req.get("X-Signature", "") === expected',
                     'expected === req.get("X-Signature", "")'):
            code = 'function f(req, expected) {\n  if (%s) { return 1; }\n}' % line
            with self.subTest(line=line):
                self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_bracketed_index_with_comma_on_left(self) -> None:
        code = ('def f(headers, expected):\n'
                '    return pick(headers, "x-signature")[0] == expected')
        self.assertEqual(rules(code, 'py'), [(2, 'plain-compare')])


class FStringMintedProvenanceTests(unittest.TestCase):
    def test_minted_value_inside_fstrings_is_self_minted(self) -> None:
        base = ('import hmac, hashlib\n'
                'def f(secret, body):\n'
                '    made = hmac.new(secret, body, hashlib.sha256).hexdigest()\n')
        for call in ('hmac.compare_digest(f"{made}", f"sha256={made}")',
                     'hmac.compare_digest(rf"{made}", made)',
                     'hmac.compare_digest(F"v1={made}", made)'):
            with self.subTest(call=call):
                self.assertEqual(rules(base + '    return ' + call, 'py'),
                                 [(4, 'self-minted-signature')])

    def test_conversion_flags_keep_minted_provenance(self) -> None:
        # `!s`, `!r`, and `!a` are not names the field reads.
        base = ('import hmac, hashlib\n'
                'def f(secret, body):\n'
                '    made = hmac.new(secret, body, hashlib.sha256).hexdigest()\n')
        for call in ('hmac.compare_digest(f"{made!s}", made)',
                     'hmac.compare_digest(f"{made!r}", made)',
                     'hmac.compare_digest(f"{made!a}", made)',
                     'hmac.compare_digest(f"{made!s:>64}", made)',
                     'hmac.compare_digest(f"sha256={made=!r}", made)'):
            with self.subTest(call=call):
                self.assertEqual(rules(base + '    return ' + call, 'py'),
                                 [(4, 'self-minted-signature')])

    def test_conversion_flags_are_not_names(self) -> None:
        self.assertEqual(names_in('f"{made!s}"'), {'made'})
        self.assertEqual(names_in('f"{made!r:>{width}}"'), {'made', 'width'})
        self.assertEqual(names_in('f"{header:{width!s}}"'), {'header', 'width'})
        self.assertEqual(names_in('f"{made!s:{width!r:{align!a}}}"'), {'made', 'width', 'align'})
        self.assertEqual(names_in('f"{header:{width != s}}"'), {'header', 'width', 's'})
        self.assertEqual(names_in('f"{made != s}"'), {'made', 's'})
        self.assertEqual(names_in('f"{(a!=b)!a}"'), {'a', 'b'})

    def test_nested_format_field_conversion_does_not_taint_name_s(self) -> None:
        code = ('import hmac, hashlib, json\n'
                'def f(secret, payload, header, width):\n'
                '    s = json.dumps(payload)\n'
                '    h = hmac.new(secret, b"", hashlib.sha256)\n'
                '    h.update(f"{header:{width!s}}".encode())\n'
                '    return h.hexdigest()')
        self.assertEqual(rules(code, 'py'), [])

    def test_header_with_conversion_flag_is_not_minted(self) -> None:
        code = ('import hmac, hashlib\n'
                'def f(secret, body, header):\n'
                '    made = hmac.new(secret, body, hashlib.sha256).hexdigest()\n'
                '    return hmac.compare_digest(f"{header!s}", made)')
        self.assertEqual(rules(code, 'py'), [])

    def test_header_in_fstring_is_not_minted(self) -> None:
        code = ('import hmac, hashlib\n'
                'def f(secret, body, header):\n'
                '    made = hmac.new(secret, body, hashlib.sha256).hexdigest()\n'
                '    return hmac.compare_digest(f"{header}", made)')
        self.assertEqual(rules(code, 'py'), [])


class SignatureMetadataCompareTests(unittest.TestCase):
    def test_metadata_comparisons_are_not_plain_compare(self) -> None:
        for line in ('signature_algorithm == "sha256"',
                     'signature_version == supported_version',
                     'digest_size == expected_size',
                     'sigVersion !== "v1"',
                     'SIGNATURE_SCHEME != scheme',
                     'signatureALG == supportedALG',
                     'signature_Algorithm == expected',
                     'Signature_ALGORITHM == expected',
                     'digestSIZE == 32',
                     'sigLEN != expected_len',
                     'HMACType == expected_type'):
            with self.subTest(line=line):
                self.assertEqual(rules('def f(x):\n    return ' + line, 'py'), [])

    def test_signature_values_are_still_plain_compare(self) -> None:
        for line in ('signature == expected',
                     'expected_digest == received',
                     'request.headers.get("X-Signature-Version", "") == expected',
                     'signature_algorithm == "sha256" and signature == expected',
                     'signatureALGx == expected',
                     'SIGNATURE == expected',
                     'signaturealg == expected'):
            with self.subTest(line=line):
                self.assertEqual(rules('def f(x):\n    return ' + line, 'py'), [(2, 'plain-compare')])


class NextLineMethodBraceTests(unittest.TestCase):
    """A method header whose body `{` starts the next line is its own scope."""

    def test_next_line_brace_method_does_not_inherit_minted_value(self) -> None:
        for header in ('second(p, sig, s)', 'async second(p, sig, s)', 'second(p: string, sig: string, s: string): Event',
                       '"second"(p, sig, s)', 'static second<T>(p, sig, s)'):
            code = ('class Handler {\n'
                    '  first(p, s)\n'
                    '  {\n'
                    '    const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                    '    return sig;\n'
                    '  }\n'
                    '  ' + header + '\n'
                    '  {\n'
                    '    return stripe.webhooks.constructEvent(p, sig, s);\n'
                    '  }\n'
                    '}')
            with self.subTest(header=header):
                self.assertEqual(scan(code, 'js'), [])

    def test_next_line_brace_method_still_reports_its_own_minted_value(self) -> None:
        code = ('class Handler {\n'
                '  handle(p, s)\n'
                '  {\n'
                '    const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '    return stripe.webhooks.constructEvent(p, sig, s);\n'
                '  }\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(5, 'self-minted-signature')])

    def test_call_statement_without_next_line_brace_is_not_a_scope(self) -> None:
        # A plain call line followed by code is no method header, so the
        # minted value stays in scope and the self-mint is still reported.
        code = ('function f(p, s) {\n'
                '  const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  prepare(p, s)\n'
                '  return stripe.webhooks.constructEvent(p, sig, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])

    def test_call_statement_before_standalone_block_is_not_a_scope(self) -> None:
        # In a function body, `prepare(p, s)` then a `{` line is a call and a
        # plain block. The block keeps the function's minted value in scope.
        for opener in ('function f(p, s) {', 'const f = (p, s) => {', 'if (ok) {'):
            code = (opener + '\n'
                    '  const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                    '  prepare(p, s)\n'
                    '  {\n'
                    '    stripe.webhooks.constructEvent(p, sig, s);\n'
                    '  }\n'
                    '}')
            with self.subTest(opener=opener):
                self.assertEqual(rules(code, 'js'), [(5, 'self-minted-signature')])

    def test_module_level_call_before_block_is_not_a_scope(self) -> None:
        code = ('const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                'prepare(p, s)\n'
                '{\n'
                '  stripe.webhooks.constructEvent(p, sig, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])

    def test_object_literal_next_line_brace_method_is_a_scope(self) -> None:
        for opener in ('const handlers = {', 'module.exports = {', 'export default {', 'register({',
                       'class Handler extends Base\n{'):
            code = (opener + '\n'
                    '  first(p, s)\n'
                    '  {\n'
                    '    const sig = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                    '    return sig;\n'
                    '  },\n'
                    '  second(p, sig, s)\n'
                    '  {\n'
                    '    return stripe.webhooks.constructEvent(p, sig, s);\n'
                    '  }\n'
                    '}')
            with self.subTest(opener=opener):
                self.assertEqual(scan(code, 'js'), [])


class MaskedMintProvenanceTests(unittest.TestCase):
    """A signing-call name only inside a string literal mints nothing."""

    def test_signing_name_in_string_does_not_mint(self) -> None:
        for rhs in ('req.headers["generateTestHeaderString("]', "req.headers['createHmac(']",
                    '`hmac.new(`'):
            code = ('function f(req, p, s) {\n'
                    '  const supplied = ' + rhs + ';\n'
                    '  return stripe.webhooks.constructEvent(p, supplied, s);\n'
                    '}')
            with self.subTest(rhs=rhs):
                self.assertEqual(scan(code, 'js'), [])
        code = ('def f(req, p, s):\n'
                '    supplied = req.headers["hmac.new("]\n'
                '    return stripe.Webhook.construct_event(p, supplied, s)')
        self.assertEqual(scan(code, 'py'), [])

    def test_real_signing_call_still_mints(self) -> None:
        code = ('function f(p, s) {\n'
                '  const supplied = stripe.webhooks.generateTestHeaderString({ payload: p, secret: "x(" });\n'
                '  return stripe.webhooks.constructEvent(p, supplied, s);\n'
                '}')
        self.assertEqual(rules(code, 'js'), [(3, 'self-minted-signature')])



class PrefixedFallbackLiteralTests(unittest.TestCase):
    # Codex r4797184916: a prefixed literal fallback is still a literal secret.
    def test_prefixed_literal_fallbacks_are_reported(self) -> None:
        for rhs in ('os.getenv("WEBHOOK_SECRET", b"")', 'os.getenv("WEBHOOK_SECRET", r"dev")',
                    'os.environ.get("WEBHOOK_SECRET", default=rb\'x\')', 'os.getenv("WEBHOOK_SECRET") or b""',
                    'os.getenv("WEBHOOK_SECRET") or R\'dev\''):
            with self.subTest(rhs=rhs):
                self.assertEqual(rules('WEBHOOK_SECRET = ' + rhs, 'py'), [(1, 'empty-or-default-secret')])

    def test_non_literal_fallbacks_stay_clean(self) -> None:
        for rhs in ('os.getenv("WEBHOOK_SECRET", load())', 'os.getenv("WEBHOOK_SECRET") or bdefault'):
            with self.subTest(rhs=rhs):
                self.assertEqual(scan('WEBHOOK_SECRET = ' + rhs, 'py'), [])

    # Codex r4797284650: an interpolated f-string fallback is computed, not a literal.
    def test_interpolated_fstring_fallbacks_stay_clean(self) -> None:
        for rhs in ('os.getenv("WEBHOOK_SECRET", f"{load_secret()}")',
                    'os.getenv("WEBHOOK_SECRET") or rf"{prefix}-{load_secret()}"',
                    'os.environ.get("WEBHOOK_SECRET", default=F\'{vault.read()}\')',
                    'os.getenv("WEBHOOK_SECRET") or fr"x{{y}}{load()}"'):
            with self.subTest(rhs=rhs):
                self.assertEqual(scan('WEBHOOK_SECRET = ' + rhs, 'py'), [])

    def test_constant_fstring_fallbacks_are_reported(self) -> None:
        for rhs in ('os.getenv("WEBHOOK_SECRET", f"dev")', 'os.getenv("WEBHOOK_SECRET") or rf\'dev-{{x}}\'',
                    'os.getenv("WEBHOOK_SECRET") or f""'):
            with self.subTest(rhs=rhs):
                self.assertEqual(rules('WEBHOOK_SECRET = ' + rhs, 'py'), [(1, 'empty-or-default-secret')])


class QuotedFallbackAndRegexCompareTests(unittest.TestCase):
    # A quoted example is not a fallback that runs. A regex literal is not a compare.
    def test_fallback_text_inside_a_string_is_not_a_secret(self) -> None:
        cases = [
            ('const webhookSecretExample = "process.env.WEBHOOK_SECRET || \'dev\'";', 'js'),
            ('webhook_secret = "os.getenv(\'WEBHOOK_SECRET\', \'dev\')"', 'py'),
            ('const signingSecretDoc = \'process.env.SIGNING_SECRET ?? "dev"\';', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_real_fallbacks_still_reported(self) -> None:
        cases = [
            ('const webhookSecret = process.env.WEBHOOK_SECRET || "dev";', 'js'),
            ('WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "dev")', 'py'),
            ('const signingSecret = process.env.SIGNING_SECRET ?? "dev";', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(1, 'empty-or-default-secret')])

    def test_regex_literal_compare_is_not_a_signature_compare(self) -> None:
        code = 'function f(value) {\n  return /signature==expected/.test(value);\n}'
        self.assertEqual(scan(code, 'js'), [])

    def test_compare_inside_template_interpolation_still_reported(self) -> None:
        code = 'function f(signature, expected) {\n  log(`${signature == expected}`);\n}'
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_compare_beside_a_regex_literal_still_reported(self) -> None:
        code = ('function f(signature, expected) {\n'
                '  return signature == expected && /signature==other/.test(signature);\n}')
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_fallback_inside_an_interpolation_is_reported(self) -> None:
        cases = [
            ('const webhookSecret = `${process.env.WEBHOOK_SECRET || "dev"}`;', 'js'),
            ('webhook_secret = f"{os.getenv(\'WEBHOOK_SECRET\', \'dev\')}"', 'py'),
            ('const signingSecret = `${process.env.SIGNING_SECRET ?? "dev"}`;', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(1, 'empty-or-default-secret')])

    def test_fallback_text_in_an_interpolation_string_stays_clean(self) -> None:
        cases = [
            ('webhook_secret = f"{\'os.getenv(\\"WEBHOOK_SECRET\\", \\"dev\\")\'}"', 'py'),
            ('const webhookSecret = `process.env.WEBHOOK_SECRET || "dev"`;', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_member_named_in_is_still_a_compare(self) -> None:
        code = ('function f(signature, expected) {\n'
                '  return obj.in / signature == expected / divisor;\n}')
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_regex_after_a_control_condition_is_not_a_compare(self) -> None:
        cases = [
            'function f(value) {\n  if (enabled) /signature==expected/.test(value);\n}',
            'function f(value) {\n  while (enabled) /signature==expected/.test(value);\n}',
            'function f(value) {\n  for (const item of items) /signature==expected/.test(value);\n}',
        ]
        for code in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, 'js'), [])

    def test_division_after_a_call_is_still_a_compare(self) -> None:
        code = ('function f(signature, expected) {\n'
                '  return foo(enabled) / signature == expected / divisor;\n}')
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_compare_after_a_control_condition_is_reported(self) -> None:
        code = ('function f(signature, expected) {\n'
                '  if (enabled) return signature == expected;\n}')
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])


class StandaloneValueLiteralTests(unittest.TestCase):
    # Codex r4797184927: an enum or event name literal is not a signature.
    def test_value_literal_operands_are_not_signatures(self) -> None:
        cases = [
            ('def f(event_type):\n    if event_type == "signature":\n        return 1', 'py'),
            ("def f(kind):\n    return kind != b'digest'", 'py'),
            ('function f(event) {\n  if (event.type === "signature.created") { return 1; }\n}', 'js'),
            ("function f(event) {\n  return ('signature.updated') !== event.type;\n}", 'js'),
            ('function f(event) {\n  return event.type === `signature.created`;\n}', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_accessor_and_interpolated_strings_still_count(self) -> None:
        cases = [
            ('def f(request, expected):\n    return request.headers.get("X-Signature") == expected', 'py'),
            ('function f(req, expected) {\n  return req.headers["x-signature"] === expected;\n}', 'js'),
            ('function f(sig, expected) {\n  return `${sig}` === expected;\n}', 'js'),
            ('def f(sig, expected):\n    return f"{sig}" == expected', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(2, 'plain-compare')])

class HmacDigestTests(unittest.TestCase):
    def test_one_shot_hmac_digest_with_reserialized_body(self) -> None:
        cases = [
            ('def f(secret, payload):\n    return hmac.digest(secret, json.dumps(payload).encode(), "sha256")', 2),
            ('def f(secret, payload):\n    return hmac.digest(secret, msg=json.dumps(payload).encode(), digest="sha256")', 2),
            ('def f(secret, payload):\n    data = json.dumps(payload).encode()\n    return hmac.digest(secret, data, "sha256")', 3),
        ]
        for code, line in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, 'py'), [(line, 'reserialized-body')])
                self.assertIn('hmac.digest is given a re-serialized body', scan(code, 'py')[0].detail)

    def test_one_shot_hmac_digest_with_raw_body_not_flagged(self) -> None:
        code = 'def f(secret, request):\n    return hmac.digest(secret, request.body, "sha256")'
        self.assertEqual(scan(code, 'py'), [])


class PrefixedEmptyLiteralTests(unittest.TestCase):
    # Codex r4797937359: a prefixed empty literal is a fixed empty value.
    def test_prefixed_empty_literal_is_not_a_signature_compare(self) -> None:
        for rhs in ('b""', "rb''", 'Br""', 'f""', "u''", 'RB""'):
            with self.subTest(rhs=rhs):
                code = 'def f(signature):\n    if signature == %s:\n        return 1' % rhs
                self.assertEqual(scan(code, 'py'), [])
                code = 'def f(signature):\n    return %s != signature' % rhs
                self.assertEqual(scan(code, 'py'), [])

    def test_prefixed_non_empty_literal_still_counts(self) -> None:
        for rhs in ('b"x"', "rb'0'"):
            with self.subTest(rhs=rhs):
                code = 'def f(signature):\n    return signature == %s' % rhs
                self.assertEqual(rules(code, 'py'), [(2, 'plain-compare')])


class BackslashParityTests(unittest.TestCase):
    # Codex r4797937372: a quote after an even run of backslashes closes
    # the string, so the call arguments still split.
    def test_split_args_even_backslashes_close_quote(self) -> None:
        self.assertEqual(split_args(r'f(a, "C:\\", b)', 1), ['a', r'"C:\\"', 'b'])
        self.assertEqual(split_args(r"f('\\\\', b)", 1), [r"'\\\\'", 'b'])

    def test_split_args_odd_backslashes_escape_quote(self) -> None:
        self.assertEqual(split_args(r'f(a, "x\"y", b)', 1), ['a', r'"x\"y"', 'b'])
        self.assertEqual(split_args(r'f(a, "x\\\"y", b)', 1), ['a', r'"x\\\"y"', 'b'])

    def test_reserialized_body_after_even_backslash_literal(self) -> None:
        code = (r'def f(secret, payload):' '\n'
                r'    return hmac.digest(secret, json.dumps(payload, indent="\\").encode(), "sha256")')
        self.assertEqual(rules(code, 'py'), [(2, 'reserialized-body')])

    def test_self_minted_after_even_backslash_literal(self) -> None:
        code = ('export async function h(req: any, s: string) {\n'
                r'  const event = stripe.webhooks.constructEvent(req.rawBody, '
                r'stripe.webhooks.generateTestHeaderString({ payload: req.rawBody, secret: "C:\\" }), s);'
                '\n}')
        self.assertEqual(rules(code, 'ts'), [(2, 'self-minted-signature')])



class LiteralTextIsNotCodeTests(unittest.TestCase):
    """Codex P2 on bde-labs/webhook-verify-scan#14: text inside literals."""

    MINT = 'const made = crypto.createHmac("sha256", s).update(b).digest("hex");'

    def test_function_text_in_string_does_not_open_scope(self) -> None:
        for extra in ('log("function");', "log('a => b');", 'log(`function ${n}`);',
                      'const re = /=>/;', '/* function */ log(1);'):
            with self.subTest(extra=extra):
                code = ('function h(b, s, n) {\n  %s %s\n'
                        '  return crypto.timingSafeEqual(made, made);\n}') % (self.MINT, extra)
                self.assertEqual(rules(code, 'js'), [(3, 'self-minted-signature')])

    def test_real_arrow_on_line_still_opens_scope(self) -> None:
        # The arrow is its own scope. Its parameter hides the outer minted
        # name, so the compare is not that outer signature. A string that
        # only looks like an arrow does not open a scope.
        code = ('function h(b, s) {\n  %s\n'
                '  const g = (made) => crypto.timingSafeEqual(made, made);\n}') % self.MINT
        self.assertEqual(rules(code, 'js'), [])

    def test_verifier_text_in_string_is_not_a_call(self) -> None:
        cases = [
            ('def f(s, b):\n    made = hmac.new(s, b, "sha256").hexdigest()\n'
             '    log("compare_digest(made, made)")', 'py'),
            ("def f(s, b):\n    made = hmac.new(s, b, 'sha256').hexdigest()\n"
             "    log(f'compare_digest(made, made) {s}')", 'py'),
            ('function h(b, s) {\n  %s\n  log("timingSafeEqual(made, made)");\n}' % self.MINT, 'js'),
            ('function h(b, s) {\n  %s\n  log(`timingSafeEqual(made, made)`);\n}' % self.MINT, 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [])

    def test_verifier_call_in_interpolation_still_counts(self) -> None:
        cases = [
            ('def f(s, b):\n    made = hmac.new(s, b, "sha256").hexdigest()\n'
             '    log(f"{hmac.compare_digest(made, made)}")', 'py'),
            ('function h(b, s) {\n  %s\n  log(`${crypto.timingSafeEqual(made, made)}`);\n}' % self.MINT, 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(3, 'self-minted-signature')])

    def test_body_call_text_in_string_is_not_a_call(self) -> None:
        cases = [
            ('function h(payload, header, secret) {\n'
             '  console.log("constructEvent(JSON.stringify(payload), header, secret)");\n}', 'js'),
            ("function h(payload, header, secret) {\n"
             "  console.log('x', `stripe.webhooks.constructEvent(JSON.stringify(payload), header, secret)`);\n}", 'js'),
            ('def f(secret, payload):\n    log("hmac.new(secret, json.dumps(payload), sha256)")', 'py'),
            ('def f(payload):\n    log("hashlib.sha256(json.dumps(payload))")', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [])

    def test_body_call_in_interpolation_still_counts(self) -> None:
        cases = [
            ('function h(payload, header, secret) {\n'
             '  log(`${stripe.webhooks.constructEvent(JSON.stringify(payload), header, secret)}`);\n}', 'js'),
            ('def f(secret, payload):\n    log(f"{hmac.new(secret, json.dumps(payload).encode(), sha256)}")', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(rules(code, lang), [(2, 'reserialized-body')])


class BlockCommentAndPropertyMintTests(unittest.TestCase):
    def test_unstarred_block_comment_interior_is_not_scanned(self) -> None:
        code = (
            "/*\n"
            "const sig = req.headers.sig;\n"
            "if (sig === expected) reject();\n"
            "*/\n"
        )
        self.assertEqual(rules(code, 'js'), [])

    def test_code_after_block_comment_keeps_its_line(self) -> None:
        code = (
            "/*\n"
            "if (sig === expected) reject();\n"
            "*/\n"
            'const sig = createHmac("sha256", key).digest("hex");\n'
            "if (sig === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [(5, 'plain-compare')])

    def test_code_on_the_block_comment_closing_line_is_scanned(self) -> None:
        code = (
            "/*\n"
            "if (sig === expected) reject();\n"
            '*/ const sig = createHmac("sha256", key).digest("hex");\n'
            "if (sig === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [(4, 'plain-compare')])

    def test_comment_marker_inside_a_string_does_not_hide_later_code(self) -> None:
        code = (
            'const label = "/*";\n'
            'const sig = createHmac("sha256", key).digest("hex");\n'
            "if (sig === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [(3, 'plain-compare')])

    def test_js_property_digest_is_a_plain_compare(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    if (this.expected === req.header) reject();\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(4, 'plain-compare')])

    def test_js_property_reassignment_clears_the_mint(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    this.expected = req.header;\n"
            "    if (this.expected === req.header) reject();\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [])

    def test_py_property_digest_is_a_plain_compare(self) -> None:
        code = (
            "def verify(self, header):\n"
            '    self.expected = hmac.new(self.key, b"body", "sha256").hexdigest()\n'
            "    return self.expected == header\n"
        )
        self.assertEqual(rules(code, 'py'), [(3, 'plain-compare')])

    def test_code_after_one_line_block_comment_is_scanned(self) -> None:
        code = (
            '/* note */ const expected = createHmac("sha256", key).digest("hex");\n'
            "if (expected === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [(2, 'plain-compare')])

    def test_one_line_block_comment_does_not_hide_the_next_line(self) -> None:
        code = (
            '/* note */ const expected = createHmac("sha256", key).digest("hex");\n'
            "const sig = req.headers.sig;\n"
            "if (expected === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [(3, 'plain-compare')])

    def test_unclosed_block_comment_still_hides_later_lines(self) -> None:
        code = (
            "/* still open\n"
            'const expected = createHmac("sha256", key).digest("hex");\n'
            "if (expected === header) reject();\n"
        )
        self.assertEqual(rules(code, 'js'), [])

    def test_js_property_preserving_call_is_a_plain_compare(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    if (this.expected.toLowerCase() === req.header) reject();\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(4, 'plain-compare')])

    def test_js_property_alias_is_a_plain_compare(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    const expected = this.expected;\n"
            "    if (expected === req.header) reject();\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(5, 'plain-compare')])

    def test_js_property_verifier_call_is_self_minted(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    return timingSafeEqual(this.expected, this.expected);\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(4, 'self-minted-signature')])

    def test_js_property_boolean_method_is_not_a_compare(self) -> None:
        code = (
            "class Handler {\n"
            "  verify(req) {\n"
            '    this.expected = createHmac("sha256", this.key).digest("hex");\n'
            "    if (this.expected.includes(':') === req.header.includes(':')) reject();\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [])

    def test_py_property_preserving_call_and_alias(self) -> None:
        code = (
            "def verify(self, header):\n"
            '    self.expected = hmac.new(self.key, b"body", "sha256").hexdigest()\n'
            "    made = self.expected\n"
            "    if made == header: reject()\n"
            "    return self.expected.lower() == header\n"
        )
        self.assertEqual(rules(code, 'py'), [(4, 'plain-compare'), (5, 'plain-compare')])

    def test_py_property_verifier_call_is_self_minted(self) -> None:
        code = (
            "def verify(self, header):\n"
            '    self.expected = hmac.new(self.key, b"body", "sha256").hexdigest()\n'
            "    return compare_digest(self.expected, self.expected)\n"
        )
        self.assertEqual(rules(code, 'py'), [(3, 'self-minted-signature')])


class PythonConstructEventTests(unittest.TestCase):
    # Codex public review r4801303495: stripe.Webhook.construct_event is the
    # Python verifier. A minted header and a re-serialized body both count.
    def test_construct_event_minted_header_is_self_minted(self) -> None:
        code = (
            "def f(p, s):\n"
            "    supplied = stripe.Webhook.generate_test_header_string(payload=p, secret=s)\n"
            "    return stripe.Webhook.construct_event(p, supplied, s)\n"
        )
        self.assertEqual(rules(code, 'py'), [(3, 'self-minted-signature')])

    def test_construct_event_reserialized_body(self) -> None:
        code = (
            "def f(payload, supplied, secret):\n"
            "    return stripe.Webhook.construct_event(json.dumps(payload), supplied, secret)\n"
        )
        self.assertEqual(rules(code, 'py'), [(2, 'reserialized-body')])

    def test_construct_event_name_in_a_string_is_not_a_call(self) -> None:
        code = 'note = "construct_event(json.dumps(payload), supplied, secret)"'
        self.assertEqual(scan(code, 'py'), [])

    def test_request_header_passed_to_construct_event_stays_clean(self) -> None:
        code = (
            "def f(req, p, s):\n"
            '    supplied = req.headers.get("Stripe-Signature")\n'
            "    return stripe.Webhook.construct_event(p, supplied, s)\n"
        )
        self.assertEqual(scan(code, 'py'), [])

    # Codex r4801522412: keyword arguments use the same slots.
    def test_construct_event_keyword_header_is_self_minted(self) -> None:
        code = (
            "def f(p, s):\n"
            "    supplied = stripe.Webhook.generate_test_header_string(payload=p, secret=s)\n"
            "    return stripe.Webhook.construct_event(payload=p, sig_header=supplied, secret=s)\n"
        )
        self.assertEqual(rules(code, 'py'), [(3, 'self-minted-signature')])

    def test_construct_event_keyword_payload_is_reserialized(self) -> None:
        code = (
            "def f(payload, supplied, secret):\n"
            "    return stripe.Webhook.construct_event(sig_header=supplied, payload=json.dumps(payload), secret=secret)\n"
        )
        self.assertEqual(rules(code, 'py'), [(2, 'reserialized-body')])

    def test_request_header_keyword_stays_clean(self) -> None:
        code = (
            "def f(req, p, s):\n"
            '    supplied = req.headers.get("Stripe-Signature")\n'
            "    return stripe.Webhook.construct_event(payload=p, sig_header=supplied, secret=s)\n"
        )
        self.assertEqual(scan(code, 'py'), [])


class PlainCompareGuardTests(unittest.TestCase):
    # Codex public review r4801303503: Buffer.byteLength is a length guard.
    def test_buffer_byte_length_is_not_a_plain_compare(self) -> None:
        code = (
            "if (Buffer.byteLength(signature) !== Buffer.byteLength(expected)) return;\n"
            "crypto.timingSafeEqual(signature, expected);\n"
        )
        self.assertEqual(scan(code, 'js'), [])

    # Codex public review r4801303506: signature! is still the signature.
    def test_typescript_non_null_signature_is_a_plain_compare(self) -> None:
        self.assertEqual(rules("signature! === candidate", 'js'), [(1, 'plain-compare')])
        self.assertEqual(rules("candidate === signature!", 'js'), [(1, 'plain-compare')])
        self.assertEqual(rules("signature != candidate", 'js'), [(1, 'plain-compare')])

    # Codex r4801522423: signature!===candidate is signature! === candidate.
    def test_typescript_non_null_glued_to_strict_equal(self) -> None:
        self.assertEqual(rules("signature!===candidate", 'js'), [(1, 'plain-compare')])
        self.assertEqual(rules("candidate!===signature", 'js'), [(1, 'plain-compare')])
        self.assertEqual(rules("signature!==candidate", 'js'), [(1, 'plain-compare')])
        self.assertEqual(rules("signature!=candidate", 'js'), [(1, 'plain-compare')])


class ChainedAssignmentTests(unittest.TestCase):
    # Public review bde-labs/webhook-verify-scan#30 r4808677064:
    # every target shares the final value.
    def test_chained_empty_secret_is_reported(self) -> None:
        py = 'webhook_secret = key = ""\n'
        js = 'const webhook_secret = key = "";\n'
        self.assertEqual(rules(py, "py"), [(1, "empty-or-default-secret")])
        self.assertEqual(rules(js, "js"), [(1, "empty-or-default-secret")])
        self.assertIn("webhook_secret", scan(py, "py")[0].detail)

    def test_chained_digest_mints_every_target(self) -> None:
        py = (
            "def verify(header):\n"
            "    made = expected = hmac.new(b\"k\", b\"body\").digest()\n"
            "    return header == expected\n"
        )
        js = (
            "function verify(header) {\n"
            "  const made = expected = createHmac(\"sha256\", key).update(body).digest();\n"
            "  return header === expected;\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(3, "plain-compare")])
        self.assertEqual(rules(js, "js"), [(3, "plain-compare")])

    def test_chained_dotted_target_is_minted(self) -> None:
        # A property in the chain shares the final digest.
        py = (
            "def verify(header):\n"
            "    made = self.saved = hmac.new(b\"k\", b\"body\").digest()\n"
            "    return compare_digest(made, self.saved)\n"
        )
        js = (
            "function verify(header) {\n"
            "  const made = this.saved = createHmac(\"sha256\", key).update(body).digest();\n"
            "  return timingSafeEqual(made, this.saved);\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(3, "self-minted-signature")])
        self.assertEqual(rules(js, "js"), [(3, "self-minted-signature")])

    def test_chained_dotted_empty_secret(self) -> None:
        py = 'x = self.webhook_secret = ""\n'
        js = 'const x = this.webhookSecret = "";\n'
        self.assertEqual(rules(py, "py"), [(1, "empty-or-default-secret")])
        self.assertEqual(rules(js, "js"), [(1, "empty-or-default-secret")])
        self.assertIn("webhook_secret", scan(py, "py")[0].detail)
        self.assertIn("webhookSecret", scan(js, "js")[0].detail)

    def test_chained_dotted_reassignment_clears_mint(self) -> None:
        py = (
            "def verify(self):\n"
            "    self.saved = hmac.new(b\"k\", b\"body\").digest()\n"
            "    made = self.saved = \"safe\"\n"
            "    return compare_digest(self.saved, self.saved)\n"
        )
        self.assertEqual(rules(py, "py"), [])

    def test_comparison_is_not_a_chained_assignment(self) -> None:
        code = "def verify(signature, expected):\n    return signature == expected\n"
        self.assertEqual(rules(code, "py"), [(2, "plain-compare")])

    # Public review bde-labs/webhook-verify-scan#30 r4808677068.
    def test_same_line_compares_are_one_finding(self) -> None:
        py = (
            "def verify(signature, expected, candidate):\n"
            "    return signature == expected; signature == candidate\n"
        )
        js = (
            "function verify(signature, expected, candidate) {\n"
            "  signature == expected; signature == candidate;\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(2, "plain-compare")])
        self.assertEqual(rules(js, "js"), [(2, "plain-compare")])
        self.assertEqual(len(scan(py, "py")), 1)
        self.assertEqual(len(scan(js, "js")), 1)


class OneLineBranchAndTsFieldTests(unittest.TestCase):
    def test_one_line_branch_empty_secret(self) -> None:
        py = 'if missing: webhook_secret = ""\n'
        js = 'if (missing) webhookSecret = "";\n'
        self.assertEqual(rules(py, "py"), [(1, "empty-or-default-secret")])
        self.assertEqual(rules(js, "js"), [(1, "empty-or-default-secret")])

    def test_one_line_branch_keeps_minted_and_reserialized_provenance(self) -> None:
        py = (
            "def verify(missing, key, payload, body):\n"
            "    if missing: expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n"
            "    if missing: body = json.dumps(payload)\n"
            "    hmac.new(key, body, hashlib.sha256)\n"
            "    return hmac.compare_digest(expected, expected)\n"
        )
        js = (
            "function verify(missing, key, req) {\n"
            "  let expected, body;\n"
            "  if (missing) expected = createHmac(\"sha256\", key).update(raw).digest(\"hex\");\n"
            "  if (missing) body = JSON.stringify(req.body);\n"
            "  createHmac(\"sha256\", key).update(body);\n"
            "  return timingSafeEqual(expected, expected);\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(4, "reserialized-body"), (5, "self-minted-signature")])
        self.assertEqual(rules(js, "js"), [(5, "reserialized-body"), (6, "self-minted-signature")])

    def test_one_line_branch_reassignment_does_not_clear_provenance(self) -> None:
        py = (
            "def verify(missing, key, body, safe_sig):\n"
            "    expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n"
            "    if missing: expected = safe_sig\n"
            "    return hmac.compare_digest(expected, expected)\n"
        )
        js = (
            "function verify(missing, items, key, body, safeSig) {\n"
            "  let expected = createHmac(\"sha256\", key).update(body).digest(\"hex\");\n"
            "  if (missing) expected = safeSig;\n"
            "  if (items.some((x) => x > 0)) expected = safeSig;\n"
            "  if (missing) { expected = safeSig; }\n"
            "  return timingSafeEqual(expected, expected);\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(4, "self-minted-signature")])
        self.assertEqual(rules(js, "js"), [(6, "self-minted-signature")])

    def test_one_line_branch_multi_statement_and_else(self) -> None:
        py = (
            "def verify(missing, key, body):\n"
            "    if missing: webhook_secret = \"\"; expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n"
            "    return hmac.compare_digest(expected, expected)\n"
        )
        js = (
            "function verify(missing, key, body) {\n"
            "  if (missing) webhookSecret = \"\"; else expected = createHmac(\"sha256\", key).update(body).digest(\"hex\");\n"
            "  if (missing) { return; } signingSecret = \"\";\n"
            "  return timingSafeEqual(expected, expected);\n"
            "}\n"
        )
        self.assertEqual(rules(py, "py"), [(2, "empty-or-default-secret"), (3, "self-minted-signature")])
        self.assertEqual(
            rules(js, "js"),
            [(2, "empty-or-default-secret"), (3, "empty-or-default-secret"), (4, "self-minted-signature")],
        )

    def test_one_line_identical_conditional_then_unconditional_assignment_clears_provenance(self) -> None:
        braceless = (
            "function verify(missing, key, body, safe) { "
            "let expected = createHmac(\"sha256\", key).update(body).digest(\"hex\"); "
            "if (missing) expected = safe; expected = safe; "
            "return timingSafeEqual(expected, expected); }\n"
        )
        braced = (
            "function verify(missing, key, body, safe) { "
            "let expected = createHmac(\"sha256\", key).update(body).digest(\"hex\"); "
            "if (missing) { expected = safe; } expected = safe; "
            "return timingSafeEqual(expected, expected); }\n"
        )
        still_conditional = (
            "function verify(missing, key, body, safe) { "
            "let expected = createHmac(\"sha256\", key).update(body).digest(\"hex\"); "
            "if (missing) expected = safe; "
            "return timingSafeEqual(expected, expected); }\n"
        )
        self.assertEqual(rules(braceless, "js"), [])
        self.assertEqual(rules(braced, "js"), [])
        self.assertEqual(rules(still_conditional, "js"), [(1, "self-minted-signature")])

    def test_typescript_class_field_modifiers_detected(self) -> None:
        ts = (
            "class WebhookHandler {\n"
            "  private webhookSecret = \"\";\n"
            "  private readonly signingKey: string = \"\";\n"
            "  protected static readonly webhookToken?: string = process.env.WEBHOOK_SECRET || \"dev\";\n"
            "  public webhookKey!: string = \"\";\n"
            "  private readonly expected = createHmac(\"sha256\", k).update(b).digest(\"hex\");\n"
            "  check(sig: string) {\n"
            "    if (sig != this.expected) return false;\n"
            "    return timingSafeEqual(expected, expected);\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(
            rules(ts, "js"),
            [
                (2, "empty-or-default-secret"),
                (3, "empty-or-default-secret"),
                (4, "empty-or-default-secret"),
                (5, "empty-or-default-secret"),
                (8, "plain-compare"),
                (9, "self-minted-signature"),
            ],
        )


class ConcatenationInsideInterpolationTests(unittest.TestCase):
    def test_concatenated_minted_operand_in_field_is_plain_compare(self) -> None:
        cases = [
            ('import hmac\ndef f(body, key, header):\n'
             '    expected = hmac.new(key, body, "sha256").hexdigest()\n'
             '    log(f"{header == \'sha256=\' + expected}")', 'py'),
            ('function f(body, key, header) {\n'
             '  const expected = createHmac("sha256", key).update(body).digest("hex");\n'
             '  log(`${header === "sha256=" + expected}`);\n}', 'js'),
            ('function f(body, key, header) {\n'
             '  const expected = createHmac("sha256", key).update(body).digest("hex");\n'
             '  log(`a ${`${header !== "sha256=" +expected}`}`);\n}', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertIn((4 if lang == 'py' else 3, 'plain-compare'), rules(code, lang))

    def test_length_compare_in_field_stays_clean(self) -> None:
        code = ('import hmac\ndef f(body, key, header):\n'
                '    expected = hmac.new(key, body, "sha256").hexdigest()\n'
                '    log(f"{len(header) == len(\'sha256=\' + expected)}")')
        self.assertNotIn((4, 'plain-compare'), rules(code, 'py'))


class HmacSignatureNameTests(unittest.TestCase):
    def test_hmac_and_mac_identifiers_are_plain_compare(self) -> None:
        py_cases = (
            'calculated_hmac == received_hmac',
            'expected_mac == received_mac',
            'HMAC == incoming',
            'verified_hmac != incoming',
            'hmac_sha256 == header_val',
            'hmac_b64 == header_val',
            'mac_tag == header_val',
        )
        for line in py_cases:
            with self.subTest(lang='py', line=line):
                self.assertEqual(rules('def f(x):\n    return ' + line, 'py'), [(2, 'plain-compare')])
        js_cases = (
            'calculatedHmac === receivedHmac',
            'expectedMac !== receivedMac',
            'expectedHMAC === actual',
            'verifiedHmac === headerVal',
            'hmacHeader === actual',
        )
        for line in js_cases:
            with self.subTest(lang='js', line=line):
                self.assertEqual(rules('function f(x) {\n  return ' + line + ';\n}', 'js'), [(2, 'plain-compare')])

    def test_hmac_metadata_predicates_and_non_sig_mac_words_stay_clean(self) -> None:
        py_clean = (
            'HMACType == expected_type',
            'hmac_algorithm == "sha256"',
            'hmac_len == expected_len',
            'hmacVersion == supported',
            'macLength == expected',
            'MAC_ALG == alg',
            'is_hmac_valid == expected',
            'verify_hmac == ok',
            'is_mac_valid == ok',
            'hmac_enabled == expected',
            'hmac_required == expected',
            'hmac_config == expected',
            'hmac_key == expected',
            'use_hmac == expected',
            'mac_address == target',
            'mac_addr == target',
            'device_mac == expected',
            'expected_mac_address == target',
            'machine == other',
            'macro == other',
            'algorithm == "hmac-sha256"',
        )
        for line in py_clean:
            with self.subTest(lang='py', line=line):
                self.assertEqual(rules('def f(x):\n    return ' + line, 'py'), [])
        js_clean = (
            'isHmacValid === expected',
            'verifyHmac === ok',
            'hmacEnabled === expected',
            'macBook === expected',
            'macAddress === target',
            'macOS === platform',
            'hmacEncoding === "hex"',
        )
        for line in js_clean:
            with self.subTest(lang='js', line=line):
                self.assertEqual(rules('function f(x) {\n  return ' + line + ';\n}', 'js'), [])


class ClosureLaterAssignmentTests(unittest.TestCase):
    def test_py_closure_sees_later_enclosing_minted_and_reserialized(self) -> None:
        minted = (
            'def handler(key, body):\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, b)\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner()\n'
        )
        self.assertEqual(rules(minted, 'py'), [(3, 'self-minted-signature')])
        reserialized = (
            'def handler(key, body, header):\n'
            '    def inner():\n'
            '        return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()\n'
            '    payload = json.dumps(body)\n'
            '    return hmac.compare_digest(inner(), header)\n'
        )
        self.assertEqual(rules(reserialized, 'py'), [(3, 'reserialized-body')])
        returned = (
            'def make_verifier(key, body):\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, b)\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner\n'
        )
        self.assertEqual(rules(returned, 'py'), [(3, 'self-minted-signature')])

    def test_js_closure_sees_later_enclosing_assignments(self) -> None:
        js_decl = (
            'function handler(key, body) {\n'
            '  function inner() {\n'
            '    return crypto.timingSafeEqual(a, b);\n'
            '  }\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  return inner();\n'
            '}\n'
        )
        self.assertEqual(rules(js_decl, 'js'), [(3, 'self-minted-signature')])
        js_arrow = (
            'function handler(key, body, sig) {\n'
            '  const inner: () => Buffer = () => crypto.createHmac("sha256", key).update(payload).digest();\n'
            '  const payload = JSON.stringify(body);\n'
            '  return crypto.timingSafeEqual(inner(), sig);\n'
            '}\n'
        )
        self.assertEqual(rules(js_arrow, 'js'), [(2, 'reserialized-body')])

    def test_closure_call_site_timing_and_shadowing(self) -> None:
        cleared_before_call = (
            'def handler(request, key, body):\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, b)\n'
            '    a = request.headers.get("X-Sig")\n'
            '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner()\n'
        )
        self.assertEqual(rules(cleared_before_call, 'py'), [])
        cleared_after_call = (
            'def handler(request, key, body):\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, a)\n'
            '    ok = inner()\n'
            '    a = request.headers.get("X-Sig")\n'
            '    return ok\n'
        )
        self.assertEqual(rules(cleared_after_call, 'py'), [(4, 'self-minted-signature')])
        shadowed = (
            'def handler(request, key, body):\n'
            '    def inner(a):\n'
            '        return hmac.compare_digest(a, b)\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner(request.headers.get("X-Sig"))\n'
        )
        self.assertEqual(rules(shadowed, 'py'), [])
        sibling_caller = (
            'def handler(request, key, body):\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, b)\n'
            '    a = request.headers.get("X-Sig")\n'
            '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    def run():\n'
            '        return inner()\n'
            '    return run()\n'
        )
        self.assertEqual(rules(sibling_caller, 'py'), [(3, 'self-minted-signature')])

    def test_closure_preserves_unsafe_state_beyond_four_calls(self) -> None:
        unrelated_prior_states = (
            'def handler(key, body):\n'
            '    a = None\n'
            '    def inner():\n'
            '        return hmac.compare_digest(a, a)\n'
            '    inner()\n'
            '    x1 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    x2 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    x3 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner()\n'
        )
        self.assertEqual(rules(unrelated_prior_states, 'py'), [(4, 'self-minted-signature')])
        referenced_prior_states = (
            'def handler(key, body):\n'
            '    a = None\n'
            '    x1 = x2 = x3 = x4 = None\n'
            '    def inner():\n'
            '        _ = (x1, x2, x3, x4)\n'
            '        return hmac.compare_digest(a, a)\n'
            '    inner()\n'
            '    x1 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    x2 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    x3 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    x4 = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    inner()\n'
            '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
            '    return inner()\n'
        )
        self.assertEqual(rules(referenced_prior_states, 'py'), [(6, 'self-minted-signature')])


class MidLineBlockCommentTests(unittest.TestCase):
    """A `/*` after code that runs onto later lines."""

    def test_brace_in_comment_continuation_does_not_close_the_scope(self) -> None:
        code = (
            "function verify(req, header) {\n"
            '  const expected = createHmac("sha256", key).digest("hex"); /* old:\n'
            "  }\n"
            "  */\n"
            "  if (expected === header) reject();\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(5, 'plain-compare')])

    def test_minted_signature_survives_a_commented_brace(self) -> None:
        code = (
            "function handle(req, s) {\n"
            "  const header = stripe.webhooks.generateTestHeaderString({payload: req.rawBody, secret: s});"
            " /* was:\n"
            "  }\n"
            "  */\n"
            "  return stripe.webhooks.constructEvent(req.rawBody, header, s);\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(5, 'self-minted-signature')])

    def test_comment_continuation_lines_are_not_scanned(self) -> None:
        code = (
            "function verify(req) {\n"
            "  log(1); /* old code:\n"
            "  if (sig === expected) reject();\n"
            "  */\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [])

    def test_code_after_the_closing_marker_is_scanned(self) -> None:
        code = (
            "function verify(req, header) {\n"
            "  log(1); /* note\n"
            '  more */ const expected = createHmac("sha256", key).digest("hex");\n'
            "  if (expected === header) reject();\n"
            "}\n"
        )
        self.assertEqual(rules(code, 'js'), [(4, 'plain-compare')])

    def test_marker_in_a_string_or_line_comment_does_not_open_a_comment(self) -> None:
        for tail in ('const label = "/*";', 'log(1); // see /* below'):
            with self.subTest(tail=tail):
                code = (
                    tail + "\n"
                    'const sig = createHmac("sha256", key).digest("hex");\n'
                    "if (sig === header) reject();\n"
                )
                self.assertEqual(rules(code, 'js'), [(3, 'plain-compare')])

    def test_marker_in_jsx_text_does_not_open_a_comment(self) -> None:
        cases = (
            'const note = <span>type /* to search</span>;',
            'const note = <>type /* to search</>;',
            'const note = <span title="a > b" onClick={() => f()}>don\'t type /* to search</span>;',
            'const note = (\n  <span>\n    type /* to search\n  </span>\n);',
            'const note = (\n  <span>\n    /* leading text\n  </span>\n);',
        )
        for prefix in cases:
            with self.subTest(prefix=prefix):
                code = (
                    "function Page(req, header) {\n"
                    f"  {prefix}\n"
                    '  const expected = createHmac("sha256", key).digest("hex");\n'
                    "  if (expected === header) reject();\n"
                    "}\n"
                )
                expected_line = code.splitlines().index("  if (expected === header) reject();") + 1
                self.assertEqual(rules(code, 'js'), [(expected_line, 'plain-compare')])

    def test_real_block_comment_inside_jsx_expression_or_after_jsx_still_works(self) -> None:
        inside_expr = (
            "function Page(req, header) {\n"
            '  const expected = createHmac("sha256", key).digest("hex");\n'
            '  const note = <span>{/* real comment\n'
            "  }\n"
            '  */ "ok"}</span>;\n'
            "  if (expected === header) reject();\n"
            "}\n"
        )
        self.assertEqual(rules(inside_expr, 'js'), [(6, 'plain-compare')])

        after_jsx = (
            "function Page(req, header) {\n"
            '  const expected = createHmac("sha256", key).digest("hex");\n'
            "  const note = <span>type /* to search</span>; /* real comment\n"
            "  }\n"
            "  */\n"
            "  if (expected === header) reject();\n"
            "}\n"
        )
        self.assertEqual(rules(after_jsx, 'js'), [(6, 'plain-compare')])

        ts_generic = (
            "function verify(req, header) {\n"
            '  const expected = createHmac("sha256", key).digest("hex");\n'
            "  const id = <T>(x: T) => /* real comment\n"
            "  }\n"
            "  */ x;\n"
            "  if (expected === header) reject();\n"
            "}\n"
        )
        self.assertEqual(rules(ts_generic, 'js'), [(6, 'plain-compare')])


class PythonHmacImportAliasTests(unittest.TestCase):
    def test_module_alias_flags_reserialized_body_and_fallback_key(self) -> None:
        code = (
            "import hashlib\n"
            "import hmac as hm\n"
            "import json\n"
            "import os\n"
            "def verify(payload, supplied):\n"
            '    key = os.getenv("SECRET", "").encode()\n'
            "    expected = hm.new(key, json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n"
            "    return hm.compare_digest(expected, supplied)\n"
        )
        self.assertEqual(
            rules(code, 'py'),
            [
                (7, 'empty-or-default-secret'),
                (7, 'reserialized-body'),
            ],
        )

    def test_from_hmac_import_new_and_aliases_cover_all_rules(self) -> None:
        code = (
            "import hashlib\n"
            "import json\n"
            "import os\n"
            "from hmac import (\n"
            "    new,\n"
            "    digest as hmac_digest,\n"
            "    HMAC as HmacObj,\n"
            "    compare_digest as safe_eq,\n"
            ")\n"
            "def verify(payload, supplied):\n"
            '    a = new(os.getenv("K", "dev").encode(), json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n'
            "    b = hmac_digest(secret, json.dumps(payload).encode(), 'sha256')\n"
            "    c = HmacObj(b'', json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n"
            "    safe_eq(a, c)\n"
            "    return b == supplied\n"
        )
        self.assertEqual(
            rules(code, 'py'),
            [
                (11, 'empty-or-default-secret'),
                (11, 'reserialized-body'),
                (12, 'reserialized-body'),
                (13, 'empty-or-default-secret'),
                (13, 'reserialized-body'),
                (14, 'self-minted-signature'),
                (15, 'plain-compare'),
            ],
        )

    def test_aliased_hmac_hasher_tracks_update_and_rebind_on_self(self) -> None:
        code = (
            "import hashlib\n"
            "import hmac as hm\n"
            "import json\n"
            "def verify(payload, key, supplied):\n"
            "    ctx = hm.new(key, digestmod=hashlib.sha256)\n"
            "    ctx.update(json.dumps(payload).encode())\n"
            "    return hm.compare_digest(ctx.hexdigest(), supplied)\n"
        )
        self.assertEqual(rules(code, 'py'), [(6, 'reserialized-body')])

        self_rebind = (
            "import hashlib\n"
            "import hmac as hm\n"
            "import json\n"
            "def verify(payload, key, supplied):\n"
            "    hm = hm.new(key, json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n"
            "    return hm == supplied\n"
        )
        self.assertEqual(
            rules(self_rebind, 'py'),
            [
                (5, 'reserialized-body'),
                (6, 'plain-compare'),
            ],
        )

    def test_aliased_hmac_respects_shadowing_and_method_calls(self) -> None:
        code = (
            "import json\n"
            "from hmac import new\n"
            "def uses_method(obj, key, payload):\n"
            "    return obj.new(key, json.dumps(payload).encode())\n"
            "def uses_param(new, key, payload):\n"
            "    return new(key, json.dumps(payload).encode())\n"
            "def uses_rebind(key, payload):\n"
            "    new = custom_builder\n"
            "    return new(key, json.dumps(payload).encode())\n"
            "def uses_lambda(key, payload):\n"
            "    fn = lambda new: new(key, json.dumps(payload).encode())\n"
            "    return fn\n"
            "def uses_string():\n"
            '    return "new(key, json.dumps(payload).encode())"\n'
        )
        self.assertEqual(rules(code, 'py'), [])

        def_shadow = (
            "import json\n"
            "from hmac import new\n"
            "def new(key, data):\n"
            "    return data\n"
            "def verify(key, payload):\n"
            "    return new(key, json.dumps(payload).encode())\n"
        )
        self.assertEqual(rules(def_shadow, 'py'), [])

        local_import = (
            "import json\n"
            "def first(key, payload):\n"
            "    from hmac import new\n"
            "    return new(key, json.dumps(payload).encode(), 'sha256').hexdigest()\n"
            "def second(key, payload):\n"
            "    return new(key, json.dumps(payload).encode())\n"
        )
        self.assertEqual(rules(local_import, 'py'), [(4, 'reserialized-body')])

    def test_chained_and_unpack_alias_assignments_use_pre_assignment_state(self) -> None:
        chained = (
            "import hashlib\n"
            "import hmac as hm\n"
            "import json\n"
            "def verify(payload, key):\n"
            "    hm = signer = hm.new\n"
            "    return signer(key, json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n"
        )
        self.assertEqual(rules(chained, 'py'), [(6, 'reserialized-body')])

        unpack = (
            "import hashlib\n"
            "import hmac as hm\n"
            "import json\n"
            "def verify(payload, key):\n"
            "    hm, signer = None, hm.new\n"
            "    return signer(key, json.dumps(payload).encode(), hashlib.sha256).hexdigest()\n"
        )
        self.assertEqual(rules(unpack, 'py'), [(6, 'reserialized-body')])

    def test_non_function_python_bindings_clear_or_shadow_aliases(self) -> None:
        class_shadow = (
            "import json\n"
            "from hmac import new\n"
            "class new:\n"
            "    def __init__(self, key, body):\n"
            "        self.body = body\n"
            "def verify(key, payload):\n"
            "    return new(key, json.dumps(payload).encode())\n"
        )
        self.assertEqual(rules(class_shadow, 'py'), [])

        for_with_except_del = (
            "import json\n"
            "from hmac import new\n"
            "def uses_for(wrappers, key, payload):\n"
            "    for new in wrappers:\n"
            "        new(key, json.dumps(payload).encode())\n"
            "def uses_for_tuple(pairs, key, payload):\n"
            "    for _, new in pairs:\n"
            "        new(key, json.dumps(payload).encode())\n"
            "def uses_with(ctx, key, payload):\n"
            "    with ctx() as new:\n"
            "        new(key, json.dumps(payload).encode())\n"
            "    new(key, json.dumps(payload).encode())\n"
            "def uses_except(key, payload):\n"
            "    try:\n"
            "        risky()\n"
            "    except ValueError as new:\n"
            "        new(key, json.dumps(payload).encode())\n"
            "def uses_del(key, payload):\n"
            "    del new\n"
            "    return new(key, json.dumps(payload).encode())\n"
        )
        self.assertEqual(rules(for_with_except_del, 'py'), [])

        except_restores_after_block = (
            "import json\n"
            "from hmac import new\n"
            "def verify(key, payload):\n"
            "    try:\n"
            "        risky()\n"
            "    except ValueError as new:\n"
            "        new(key, json.dumps(payload).encode())\n"
            "    return new(key, json.dumps(payload).encode(), 'sha256').hexdigest()\n"
        )
        self.assertEqual(rules(except_restores_after_block, 'py'), [(8, 'reserialized-body')])

        conditional_shadow_restores = (
            "import json\n"
            "from hmac import new\n"
            "def verify(flag, ctx, key, payload):\n"
            "    if flag:\n"
            "        with ctx() as new:\n"
            "            new(key, json.dumps(payload).encode())\n"
            "    return new(key, json.dumps(payload).encode(), 'sha256').hexdigest()\n"
        )
        self.assertEqual(rules(conditional_shadow_restores, 'py'), [(7, 'reserialized-body')])

        nested_class_does_not_clobber_module = (
            "import json\n"
            "from hmac import new\n"
            "class Outer:\n"
            "    class new:\n"
            "        pass\n"
            "def verify(key, payload):\n"
            "    return new(key, json.dumps(payload).encode(), 'sha256').hexdigest()\n"
        )
        self.assertEqual(
            rules(nested_class_does_not_clobber_module, 'py'),
            [(7, 'reserialized-body')],
        )


class JsHmacAliasAndDeepScopeTests(unittest.TestCase):
    def test_esm_named_and_multiline_crypto_aliases_cover_all_rules(self) -> None:
        code = (
            'import {\n'
            '  createHmac as makeHmac,\n'
            '  timingSafeEqual as safeEq,\n'
            '} from "node:crypto";\n'
            'function verify(body, raw, secret, supplied) {\n'
            '  const a = makeHmac("sha256", process.env.WEBHOOK_SECRET || "").update(JSON.stringify(body)).digest();\n'
            '  const b = makeHmac("sha256", secret).update(raw).digest();\n'
            '  return safeEq(a, b);\n'
            '}\n'
        )
        self.assertEqual(
            rules(code, 'js'),
            [
                (6, 'empty-or-default-secret'),
                (6, 'reserialized-body'),
                (8, 'self-minted-signature'),
            ],
        )

    def test_cjs_require_dynamic_import_and_local_aliases(self) -> None:
        cjs_destructure = (
            'const { createHmac: makeHmac } = require("node:crypto");\n'
            'const sig = makeHmac("sha256", "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(cjs_destructure, 'js'), [(2, 'empty-or-default-secret')])

        chained = (
            'const c = require("crypto");\n'
            'const h1 = c.createHmac;\n'
            'const h2 = h1;\n'
            'const sig = h2("sha256", process.env.SECRET || "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(chained, 'js'), [(4, 'empty-or-default-secret')])

        direct_member = (
            'const makeHmac = require("node:crypto").createHmac;\n'
            'const sig = makeHmac("sha256", process.env.SECRET || "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(direct_member, 'js'), [(2, 'empty-or-default-secret')])

        local_ts_cast = (
            'const makeHmac = (crypto.createHmac as typeof crypto.createHmac);\n'
            'const sig = makeHmac("sha256", process.env.SECRET || "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(local_ts_cast, 'js'), [(2, 'empty-or-default-secret')])

        dynamic_import = (
            'async function verify(raw) {\n'
            '  const { createHmac: makeHmac } = await import("node:crypto");\n'
            '  return makeHmac("sha256", process.env.SECRET || "").update(raw).digest("hex");\n'
            '}\n'
        )
        self.assertEqual(rules(dynamic_import, 'js'), [(3, 'empty-or-default-secret')])

        ns_destructure = (
            'import * as nodeCrypto from "node:crypto";\n'
            'const { createHmac: makeHmac } = nodeCrypto;\n'
            'const sig = makeHmac("sha256", "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(ns_destructure, 'js'), [(3, 'empty-or-default-secret')])

    def test_js_alias_non_crypto_type_only_and_shadowing_guards(self) -> None:
        non_crypto = (
            'import { createHmac as makeHmac } from "./fake-crypto";\n'
            'const sig = makeHmac("sha256", process.env.SECRET || "");\n'
        )
        self.assertEqual(rules(non_crypto, 'js'), [])

        type_only = (
            'import type { createHmac as makeHmac } from "node:crypto";\n'
            'const sig = makeHmac("sha256", "");\n'
        )
        self.assertEqual(rules(type_only, 'js'), [])

        param_shadow = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'function verify(makeHmac) {\n'
            '  return makeHmac("sha256", "");\n'
            '}\n'
        )
        self.assertEqual(rules(param_shadow, 'js'), [])

        rebound = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'let fn = makeHmac;\n'
            'fn = otherFn;\n'
            'fn("sha256", "");\n'
        )
        self.assertEqual(rules(rebound, 'js'), [])

        nested_fn_shadow = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'function outer() {\n'
            '  function makeHmac(a, b) { return a + b; }\n'
            '  return makeHmac("sha256", "");\n'
            '}\n'
        )
        self.assertEqual(rules(nested_fn_shadow, 'js'), [])

        method_call = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'const sig = helper.makeHmac("sha256", "");\n'
        )
        self.assertEqual(rules(method_call, 'js'), [])

    def test_js_chained_multi_declarator_and_block_binding_shadows(self) -> None:
        chained_decl = (
            'const h1 = crypto.createHmac, h2 = h1;\n'
            'const sig = h2("sha256", process.env.SECRET || "").update(raw).digest("hex");\n'
        )
        self.assertEqual(rules(chained_decl, 'js'), [(2, 'empty-or-default-secret')])

        for_of_shadow = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'for (const makeHmac of factories) {\n'
            '  makeHmac("sha256", process.env.SECRET || "");\n'
            '}\n'
            'makeHmac("sha256", process.env.SECRET || "");\n'
        )
        self.assertEqual(rules(for_of_shadow, 'js'), [(5, 'empty-or-default-secret')])

        for_of_inline = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'for (const makeHmac of factories) { makeHmac("sha256", ""); }\n'
            'makeHmac("sha256", "");\n'
        )
        self.assertEqual(rules(for_of_inline, 'js'), [(3, 'empty-or-default-secret')])

        for_of_braceless = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'for (const makeHmac of factories) makeHmac("sha256", "");\n'
            'makeHmac("sha256", "");\n'
        )
        self.assertEqual(rules(for_of_braceless, 'js'), [(3, 'empty-or-default-secret')])

        catch_shadow = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'try {\n'
            '  risky();\n'
            '} catch (makeHmac) {\n'
            '  makeHmac("sha256", process.env.SECRET || "");\n'
            '}\n'
            'makeHmac("sha256", process.env.SECRET || "");\n'
        )
        self.assertEqual(rules(catch_shadow, 'js'), [(7, 'empty-or-default-secret')])

        block_const_shadow = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            'if (flag) {\n'
            '  const makeHmac = other;\n'
            '  makeHmac("sha256", process.env.SECRET || "");\n'
            '}\n'
            'makeHmac("sha256", process.env.SECRET || "");\n'
        )
        self.assertEqual(rules(block_const_shadow, 'js'), [(6, 'empty-or-default-secret')])

    def test_deeply_nested_js_scopes_avoid_recursion_error(self) -> None:
        depth = 1050
        clean = (
            "\n".join(f"function f{i}() {{" for i in range(depth))
            + "\nreturn 1;\n"
            + "\n".join("}" for _ in range(depth))
            + "\n"
        )
        self.assertEqual(rules(clean, 'js'), [])

        nested_finding = (
            'import { createHmac as makeHmac } from "node:crypto";\n'
            + "\n".join(f"function f{i}() {{" for i in range(depth))
            + '\nconst sig = makeHmac("sha256", process.env.WEBHOOK_SECRET || "").update(raw).digest("hex");\n'
            + "\n".join("}" for _ in range(depth))
            + "\n"
        )
        self.assertEqual(rules(nested_finding, 'js'), [(depth + 2, 'empty-or-default-secret')])


if __name__ == '__main__':
    unittest.main()
