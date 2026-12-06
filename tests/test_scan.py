import contextlib
import io
import unittest

from webhook_verify_scan.scan import _hide_py_lambda_bindings, scan


class ScanTests(unittest.TestCase):
    def test_same_line_reassignment_does_not_clear_provenance_early(self) -> None:
        code = ('def f(k, b, supplied):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    expected = expected == supplied; result = expected; expected = False')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'plain-compare')])

    def test_fstring_reassignment_preserves_provenance(self) -> None:
        code = ('def f(k, b, supplied):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    expected = f"{expected}"\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(4, 'plain-compare')])

    def test_multiline_reassignment_does_not_clear_provenance(self) -> None:
        code = ('def f(k, b, supplied):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    expected = (\n        expected.lower()\n    )\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(6, 'plain-compare')])

    def test_python_unconditional_reassignment_clears_provenance(self) -> None:
        code = ('def f(k, b, req):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    supplied = hmac.new(k, b).hexdigest()\n'
                '    supplied = req.headers["X"]\n'
                '    body = json.dumps(b)\n'
                '    body = req.get_data()\n'
                '    hmac.compare_digest(expected, supplied)\n'
                '    hmac.new(k, body)')
        self.assertEqual(scan(code, 'py'), [])

    def test_conditional_python_assignment_does_not_clear_provenance(self) -> None:
        code = ('def f(k, b, supplied, flag):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    if flag:\n        expected = supplied\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(5, 'plain-compare')])

    def test_reassignment_reading_previous_value_keeps_provenance(self) -> None:
        code = ('def f(k, b, supplied):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    expected = expected.lower()\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(4, 'plain-compare')])

    def test_invalid_python_does_not_clear_provenance(self) -> None:
        code = ('def f(k, b, supplied):\n'
                '    expected = hmac.new(k, b).hexdigest()\n'
                '    expected = supplied\n'
                '    return expected == supplied\ninvalid :=')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(4, 'plain-compare')])

    def test_js_hmac_positional_assignment_expression(self) -> None:
        code = 'HMAC(key, body = JSON.stringify(payload));'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'reserialized-body')])

    def test_nested_function_keeps_outer_and_separates_inner_scope(self) -> None:
        code = ('def outer(k, body, supplied):\n'
                '    expected = hmac.new(k, body).hexdigest()\n'
                '    def helper():\n'
                '        expected = supplied\n'
                '        return expected == supplied\n'
                '    return expected == supplied\n'
                'def other(expected, supplied):\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(6, 'plain-compare')])

    def test_multiline_expression_and_escaped_quote_keep_scopes(self) -> None:
        code = ('def f(\n    k, body, supplied\n):\n'
                '    expected = hmac.new(k, body).hexdigest()\n'
                '    log(\n        "escaped \\\" ("\n)\n'
                '    return expected == supplied\n'
                'def other(expected, supplied):\n'
                '    return expected == supplied')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(8, 'plain-compare')])

    def test_hmac_msg_keyword_any_order(self) -> None:
        code = ('hmac.new(key=k, digestmod="sha256", msg=json.dumps(p).encode())\n'
                'hmac.HMAC(digestmod="sha256", msg=json.dumps(p).encode(), key=k)\n'
                'hmac.new(k, raw, digestmod="sha256")')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')],
                         [(1, 'reserialized-body'), (2, 'reserialized-body')])

    def test_scan_ts_generated_header_passed_to_construct_event(self) -> None:
        code = 'function f(req) {\n  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  return stripe.webhooks.constructEvent(p, h, s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'self-minted-signature')])

    def test_scan_ts_header_from_request_not_flagged(self) -> None:
        code = 'function f(req) {\n  const h = req.headers["stripe-signature"];\n  return stripe.webhooks.constructEvent(p, h, s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_py_two_minted_values_in_compare_digest(self) -> None:
        code = 'def f(body, key):\n    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(a, b)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(4, 'self-minted-signature')])

    def test_scan_py_minted_vs_header_not_flagged(self) -> None:
        code = 'def f(request, key, body):\n    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n    b = request.headers.get("X-Sig")\n    return hmac.compare_digest(a, b)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_js_two_minted_values_in_timing_safe_equal(self) -> None:
        code = 'function f(body, key) {\n  const a = crypto.createHmac("sha256", key).update(body).digest("hex");\n  const b = crypto.createHmac("sha256", key).update(body).digest("hex");\n  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(4, 'self-minted-signature')])

    def test_scan_js_typed_array_from_keeps_minted_signature(self) -> None:
        # Uint8Array.from copies the bytes. Both sides are still the local HMAC.
        code = (
            'function f(body, key) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  return crypto.timingSafeEqual(Uint8Array.from(a), Uint8Array.from(b));\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(4, 'self-minted-signature')])
        one_side = (
            'function f(body, key, header) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  return crypto.timingSafeEqual(Uint8Array.from(a), Uint8Array.from(header));\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(one_side, 'js')], [])
        other = (
            'function f(body, key) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  return crypto.timingSafeEqual(Int16Array.from(a), Float64Array.from(b));\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(other, 'js')], [(4, 'self-minted-signature')])

    def test_typed_array_local_keeps_reserialized_body(self) -> None:
        # Codex r4808460367: a local named Uint8Array is a value. Ignoring
        # that name in every rule hides a re-serialized body.
        js = (
            'function f(payload, key) {\n'
            '  const Uint8Array = JSON.stringify(payload);\n'
            '  return crypto.createHmac("sha256", key).update(Uint8Array).digest("hex");\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(3, 'reserialized-body')])
        py = (
            'def f(payload, key):\n'
            '    Uint8Array = json.dumps(payload)\n'
            '    return hmac.new(key, Uint8Array, hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(py, 'py')], [(3, 'reserialized-body')])
        # The constructor receiver of .from( is still not a second value.
        kept = (
            'function f(payload, key) {\n'
            '  const made = crypto.createHmac("sha256", key).update(payload).digest();\n'
            '  const Uint8Array = JSON.stringify(payload);\n'
            '  crypto.createHmac("sha256", key).update(Uint8Array);\n'
            '  return crypto.timingSafeEqual(Uint8Array.from(made), made);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(kept, 'js')],
                         [(4, 'reserialized-body'), (5, 'self-minted-signature')])

    def test_typed_array_from_assignment_keeps_minted_signature(self) -> None:
        # A typed-array copy assigned to a name is still the local digest.
        code = (
            'function f(body, key) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const left = Uint8Array.from(a);\n'
            '  const right = Uint8Array.from(b);\n'
            '  return crypto.timingSafeEqual(left, right);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(6, 'self-minted-signature')])
        one_side = (
            'function f(body, key, header) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const left = Uint8Array.from(a);\n'
            '  const right = Uint8Array.from(header);\n'
            '  return crypto.timingSafeEqual(left, right);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(one_side, 'js')], [])
        other = (
            'function f(body, key) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const left = Int16Array.from(a);\n'
            '  const right = Float64Array.from(b);\n'
            '  return crypto.timingSafeEqual(left, right);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(other, 'js')], [(6, 'self-minted-signature')])
        chained = (
            'function f(body, key) {\n'
            '  const made = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
            '  const supplied = Uint8Array.from(made);\n'
            '  return crypto.timingSafeEqual(Buffer.from(made), Buffer.from(supplied));\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(chained, 'js')], [(4, 'self-minted-signature')])
        # other.from is not a typed-array copy.
        plain = (
            'function f(body, key) {\n'
            '  const a = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const b = crypto.createHmac("sha256", key).update(body).digest();\n'
            '  const left = other.from(a);\n'
            '  const right = other.from(b);\n'
            '  return crypto.timingSafeEqual(left, right);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(plain, 'js')], [])

    def test_unpack_assignment_keeps_minted_signature(self) -> None:
        # An unpacking target keeps the expression that initializes it.
        # Generic names still compare when that expression is the digest.
        code = (
            'def f(body, key, header):\n'
            '    expected, unused = hmac.new(key, body).hexdigest(), None\n'
            '    return expected == header\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'plain-compare')])
        wrapped = (
            'def f(body, key, header):\n'
            '    (expected, unused) = (hmac.new(key, body).hexdigest(), None)\n'
            '    return expected == header\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(wrapped, 'py')], [(3, 'plain-compare')])
        other_slot = (
            'def f(body, key, header):\n'
            '    expected, unused = "safe", hmac.new(key, body).hexdigest()\n'
            '    return expected == header\n'
        )
        self.assertEqual(scan(other_slot, 'py'), [])
        js_array = (
            'function f(body, key, header) {\n'
            '  const [expected, unused] = [crypto.createHmac("sha256", key).update(body).digest("hex"), null];\n'
            '  return expected === header;\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(js_array, 'js')], [(3, 'plain-compare')])
        js_object = (
            'function f(body, key, header) {\n'
            '  const {digest: expected} = {digest: crypto.createHmac("sha256", key).digest("hex")};\n'
            '  return expected === header;\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(js_object, 'js')], [(3, 'plain-compare')])
        # The star keeps the middle. The digest belongs to the target after it.
        reserved = (
            'def f(body, key, header):\n'
            '    unused, *expected, made = None, None, hmac.new(key, body).hexdigest()\n'
            '    return expected == header\n'
        )
        self.assertEqual(scan(reserved, 'py'), [])
        suffix = (
            'def f(body, key, header):\n'
            '    unused, *expected, made = None, None, hmac.new(key, body).hexdigest()\n'
            '    return made == header\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(suffix, 'py')], [(3, 'plain-compare')])
        tail_only = (
            'def f(body, key, header):\n'
            '    *expected, made = None, hmac.new(key, body).hexdigest()\n'
            '    return expected == header\n'
        )
        self.assertEqual(scan(tail_only, 'py'), [])

    def test_validity_predicate_is_not_signature_data(self) -> None:
        # A predicate name is a boolean, not the signature bytes.
        predicate = (
            'function f(request, cachedValid) {\n'
            '  return request.isSignatureValid() === cachedValid;\n'
            '}'
        )
        self.assertEqual(scan(predicate, 'js'), [])
        verify = (
            'function f(body, expectedResult) {\n'
            '  return verifySignature(body) === expectedResult;\n'
            '}'
        )
        self.assertEqual(scan(verify, 'js'), [])
        still = (
            'function f(body, signature) {\n'
            '  return verifySignature(body) === signature;\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(still, 'js')], [(2, 'plain-compare')])
        snake = (
            'def f(body, expected_result):\n'
            '    return verify_signature(body) == expected_result\n'
        )
        self.assertEqual(scan(snake, 'py'), [])
        # verifiedSignature is the header bytes, not a boolean check.
        data = (
            'function f(request, candidate) {\n'
            '  const verifiedSignature = request.headers.get("x-signature");\n'
            '  return verifiedSignature === candidate;\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(data, 'js')], [(3, 'plain-compare')])
        validated = (
            'function f(request, candidate) {\n'
            '  const validatedDigest = request.headers.get("x-signature");\n'
            '  return validatedDigest === candidate;\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(validated, 'js')], [(3, 'plain-compare')])

    def test_invalid_escape_does_not_write_parser_warning(self) -> None:
        code = 'def f(body):\n    pattern = "\\d"\n    return body\n'
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            found = [(f.line, f.rule) for f in scan(code, 'py')]
        self.assertEqual(found, [])
        self.assertNotIn('SyntaxWarning', err.getvalue())
        self.assertNotIn('DeprecationWarning', err.getvalue())
        self.assertEqual(err.getvalue(), '')

    def test_scan_js_each_declarator_on_one_line_is_minted(self) -> None:
        # Each name in one declaration has its own initializer.
        code = (
            'function f(body, key) {\n'
            '  const made = crypto.createHmac("sha256", key).digest(), '
            'expected = crypto.createHmac("sha256", key).digest();\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'self-minted-signature')])
        typed = (
            'function f(body, key) {\n'
            '  let made: Buffer = crypto.createHmac("sha256", key).digest(), '
            'expected: Buffer = crypto.createHmac("sha256", key).digest();\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(typed, 'js')], [(3, 'self-minted-signature')])
        # The second name is the request header, so only one side is minted.
        mixed = (
            'function f(body, key, header) {\n'
            '  var made = crypto.createHmac("sha256", key).digest(), expected = header;\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(mixed, 'js')], [])
        # A bare sibling has no initializer. It must not steal the next one.
        trailing = (
            'function f(body, key, header) {\n'
            '  let made = header, expected = crypto.createHmac("sha256", key).digest(), spare;\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(trailing, 'js')], [])
        both = (
            'function f(body, key) {\n'
            '  const made = crypto.createHmac("sha256", key).digest(), '
            'expected = crypto.createHmac("sha256", key).digest(), spare;\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(both, 'js')], [(3, 'self-minted-signature')])
        middle = (
            'function f(body, key) {\n'
            '  let spare: Buffer, made = crypto.createHmac("sha256", key).digest(), '
            'expected = crypto.createHmac("sha256", key).digest();\n'
            '  return crypto.timingSafeEqual(made, expected);\n'
            '}'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(middle, 'js')], [(3, 'self-minted-signature')])

    def test_scan_secret_parameter_defaults(self) -> None:
        # A default parameter supplies the secret when the caller omits it.
        py_empty = 'def verify(body, webhook_secret=""):\n    return body'
        self.assertEqual([(f.line, f.rule) for f in scan(py_empty, 'py')], [(1, 'empty-or-default-secret')])
        py_text = 'async def verify(body, signing_key="dev"):\n    return body'
        self.assertEqual([(f.line, f.rule) for f in scan(py_text, 'py')], [(1, 'empty-or-default-secret')])
        js_text = 'function verify(body, webhookSecret = "dev") { return body; }'
        self.assertEqual([(f.line, f.rule) for f in scan(js_text, 'js')], [(1, 'empty-or-default-secret')])
        arrow = 'const verify = (body, webhookSecret = "") => body;'
        self.assertEqual([(f.line, f.rule) for f in scan(arrow, 'js')], [(1, 'empty-or-default-secret')])
        method = 'verify(body, webhookSecret = "dev") { return body; }'
        self.assertEqual([(f.line, f.rule) for f in scan(method, 'js')], [(1, 'empty-or-default-secret')])
        # A call argument is not a parameter default.
        self.assertEqual(scan('verify(body, webhook_secret="")', 'py'), [])
        self.assertEqual(scan('verify(body, webhookSecret = "dev")', 'js'), [])
        # A Python suite colon does not turn that call into a method.
        self.assertEqual(scan('if verify(body, webhook_secret=""):\n    return body', 'py'), [])
        self.assertEqual(scan('while verify(body, webhook_secret="dev"):\n    return body', 'py'), [])
        self.assertEqual(scan('if ok and verify(body, webhook_secret=""):\n    return body', 'py'), [])
        typed_method = 'verify(body, webhookSecret = "dev"): string { return body; }'
        self.assertEqual([(f.line, f.rule) for f in scan(typed_method, 'js')], [(1, 'empty-or-default-secret')])
        # Other names, missing defaults and variable defaults stay clean.
        self.assertEqual(scan('def verify(body, region=""):\n    return body', 'py'), [])
        self.assertEqual(scan('def verify(body, webhook_secret):\n    return body', 'py'), [])
        self.assertEqual(scan('def verify(body, webhook_secret=DEFAULT):\n    return body', 'py'), [])
        self.assertEqual(scan('function verify(body, region = "dev") { return body; }', 'js'), [])
        # A TypeScript parameter property keeps the real parameter name.
        for code in (
            'constructor(private readonly webhookSecret: string = "") { return body; }',
            'constructor(public webhookSecret = "dev") { return body; }',
            'constructor(protected override signingKey: string = "dev") { return body; }',
            'constructor(readonly private webhookSecret = "") { return body; }',
        ):
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'empty-or-default-secret')])
        self.assertEqual(scan('constructor(private region: string = "") { return body; }', 'js'), [])
        # `||=` and `??=` assign a literal fallback. A plain hard-coded secret does not.
        for code in (
            'webhookSecret ||= "dev";',
            'webhookSecret ??= "";',
            'this.webhookSecret ||= "dev";',
            'signingKey ??= process.env.WEBHOOK_SECRET || "dev";',
        ):
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'empty-or-default-secret')], code)
        self.assertEqual(scan('webhookSecret ||= load();', 'js'), [])
        self.assertEqual(scan('webhookSecret = "dev";', 'js'), [])
        self.assertEqual(scan('region ||= "dev";', 'js'), [])

    def test_multiline_parameter_default_is_one_header(self) -> None:
        # A trailing comma keeps one physical line from matching. The joined
        # parameter list is the header.
        cases = (
            (
                'def verify(\n'
                '    body,\n'
                '    webhook_secret="",\n'
                '):\n'
                '    return body\n',
                'py',
                [(3, 'empty-or-default-secret', 'webhook_secret is set to an empty string')],
            ),
            (
                'async def verify(\n'
                '    body,\n'
                '    signing_key="dev",\n'
                '):\n'
                '    return body\n',
                'py',
                [(3, 'empty-or-default-secret',
                  'signing_key falls back to a literal value when no secret is configured')],
            ),
            (
                'def verify(\n'
                '    webhook_secret="",\n'
                '    signing_key="dev",\n'
                '):\n'
                '    return body\n',
                'py',
                [
                    (2, 'empty-or-default-secret', 'webhook_secret is set to an empty string'),
                    (3, 'empty-or-default-secret',
                     'signing_key falls back to a literal value when no secret is configured'),
                ],
            ),
            (
                'function verify(\n'
                '  body,\n'
                '  webhookSecret = "",\n'
                ') {\n'
                '  return body;\n'
                '}\n',
                'js',
                [(3, 'empty-or-default-secret', 'webhookSecret is set to an empty string')],
            ),
            (
                'const verify = (\n'
                '  body,\n'
                '  webhookSecret = "dev",\n'
                ') => body;\n',
                'js',
                [(3, 'empty-or-default-secret',
                  'webhookSecret falls back to a literal value when no secret is configured')],
            ),
            (
                'const api = {\n'
                '  verify(\n'
                '    body,\n'
                '    webhookSecret = "",\n'
                '  ) {\n'
                '    return body;\n'
                '  },\n'
                '};\n',
                'js',
                [(4, 'empty-or-default-secret', 'webhookSecret is set to an empty string')],
            ),
            (
                'constructor(\n'
                '  private readonly webhookSecret = "",\n'
                ') {\n'
                '  return body;\n'
                '}\n',
                'js',
                [(2, 'empty-or-default-secret', 'webhookSecret is set to an empty string')],
            ),
        )
        for code, lang, expect in cases:
            with self.subTest(code=code):
                found = scan(code, lang)
                self.assertEqual([(f.line, f.rule, f.detail) for f in found], expect)
        # A call argument and a suite header are not parameter defaults.
        self.assertEqual(scan('verify(\n    body,\n    webhook_secret="",\n)\n', 'py'), [])
        self.assertEqual(scan('if verify(\n    body,\n    webhook_secret="",\n):\n    return body\n', 'py'), [])
        self.assertEqual(scan('def verify(\n    body,\n    region="",\n):\n    return body\n', 'py'), [])
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        generic = (
            'function verify(\n'
            '  body,\n'
            '  key = process.env.WEBHOOK_SECRET || "",\n'
            ') {\n'
            '  return createHmac("sha256", key);\n'
            '}\n'
        )
        found = scan(generic, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(5, 'empty-or-default-secret', fallback)])

    def test_nested_same_default_keeps_each_parameter(self) -> None:
        # The same detail text is two parameters. The inner callback does
        # not hide the outer default, and the outer default does not hide
        # the callback.
        empty = 'webhookSecret is set to an empty string'
        inner_first = (
            'function outer(\n'
            '  cb = (\n'
            '    webhookSecret = "",\n'
            '  ) => true,\n'
            '  webhookSecret = "",\n'
            ') {\n'
            '  return cb;\n'
            '}\n'
        )
        found = scan(inner_first, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(3, 'empty-or-default-secret', empty),
                          (5, 'empty-or-default-secret', empty)])
        returned = (
            'const make = (\n'
            '  webhookSecret = "",\n'
            ') => (\n'
            '  webhookSecret = "",\n'
            ') => true;\n'
        )
        found = scan(returned, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(2, 'empty-or-default-secret', empty),
                          (4, 'empty-or-default-secret', empty)])

    def test_return_typed_arrow_keeps_multiline_default(self) -> None:
        # `): boolean =>` is still the arrow header. A return annotation
        # is not a different kind of closer.
        empty = 'webhookSecret is set to an empty string'
        cases = (
            (
                'const verify = (\n'
                '  body,\n'
                '  webhookSecret = "",\n'
                '): boolean => true;\n',
                [(3, 'empty-or-default-secret', empty)],
            ),
            (
                'const verify = (\n'
                '  webhookSecret = "",\n'
                '): Promise<string> => body;\n',
                [(2, 'empty-or-default-secret', empty)],
            ),
            (
                'const verify = (\n'
                '  body,\n'
                '  webhookSecret = "",\n'
                '): string | undefined => body;\n',
                [(3, 'empty-or-default-secret', empty)],
            ),
            (
                'const verify = (\n'
                '  webhookSecret = "",\n'
                '): { ok: boolean } => body;\n',
                [(2, 'empty-or-default-secret', empty)],
            ),
        )
        for code, expect in cases:
            with self.subTest(code=code):
                found = scan(code, 'js')
                self.assertEqual([(f.line, f.rule, f.detail) for f in found], expect)
        single = 'const verify = (body, webhookSecret = ""): boolean => body;'
        self.assertEqual([(f.line, f.rule, f.detail) for f in scan(single, 'js')],
                         [(1, 'empty-or-default-secret', empty)])
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        generic = (
            'const verify = (body, key = process.env.WEBHOOK_SECRET || ""): '
            'boolean => createHmac("sha256", key);'
        )
        found = scan(generic, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(1, 'empty-or-default-secret', fallback)])
        multiline_generic = (
            'const verify = (\n'
            '  body,\n'
            '  key = process.env.WEBHOOK_SECRET || "",\n'
            '): boolean => {\n'
            '  return createHmac("sha256", key);\n'
            '};\n'
        )
        found = scan(multiline_generic, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(5, 'empty-or-default-secret', fallback)])
        self.assertEqual(scan(
            'const verify = (\n  body,\n  region = "",\n): boolean => body;\n',
            'js'), [])

    def test_scan_ts_assertion_stays_on_compare_operand(self) -> None:
        # An unparenthesized assertion is still the signature compare.
        for code in (
            'signature as string === candidate',
            'signature satisfies string === candidate',
            'candidate === signature as string',
            'signature as string as const === candidate',
            'signature! as string === candidate',
            'header == "sha256=" + signature as string',
            'signature as string | undefined === candidate',
            'signature satisfies string & Brand === candidate',
            'signature as Promise<string> === candidate',
            'signature as Array<string | undefined> === candidate',
            'signature! as Promise<string> === candidate',
            'header == "sha256=" + signature as string | undefined',
            'candidate === signature as Promise<string>',
            'candidate === signature as string | undefined',
        ):
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'plain-compare')], code)
        self.assertEqual(scan('status as string === candidate', 'js'), [])
        self.assertEqual(scan('status as string | undefined === candidate', 'js'), [])
        self.assertEqual(scan('status as Promise<string> === candidate', 'js'), [])
        self.assertEqual(scan('signature | other === candidate', 'js'), [])
        self.assertEqual(scan('signature as string || other === candidate', 'js'), [])
        self.assertEqual(scan('status as string == candidate', 'py'), [])
        self.assertEqual(scan('signature as string | undefined == candidate', 'py'), [])

    def test_scan_py_value_minted_in_another_function_not_flagged(self) -> None:
        code = 'def make(key, body):\n    sig = hmac.new(key, body, hashlib.sha256).hexdigest()\n    return sig\n\n\ndef check(request, key):\n    sig = request.headers.get("X-Sig")\n    return hmac.compare_digest(sig, sig)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_ts_construct_event_async_flagged(self) -> None:
        code = 'async function f(p, s) {\n  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  return await stripe.webhooks.constructEventAsync(p, h, s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'self-minted-signature')])

    def test_scan_js_value_minted_after_the_call_not_flagged(self) -> None:
        code = 'function f(p, s, h) {\n  stripe.webhooks.constructEvent(p, h, s);\n  h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_js_call_split_over_lines_not_flagged(self) -> None:
        code = 'function f(p, s) {\n  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  return stripe.webhooks.constructEvent(\n    p, h, s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_js_arrow_function_starts_a_new_scope(self) -> None:
        code = 'const a = (p, s) => {\n  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n};\nconst b = (p, h, s) => {\n  return stripe.webhooks.constructEvent(p, h, s);\n};'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_py_module_level_code_is_one_scope(self) -> None:
        code = 'a = hmac.new(k, m, hashlib.sha256).hexdigest()\nb = hmac.new(k, m, hashlib.sha256).hexdigest()\nok = hmac.compare_digest(a, b)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'self-minted-signature')])

    def test_scan_js_wrapped_minted_values_are_still_minted(self) -> None:
        code = 'function f(k, m) {\n  const a = crypto.createHmac("sha256", k).update(m).digest("hex");\n  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(a, "hex"));\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'self-minted-signature')])

    def test_scan_py_getenv_keyword_default(self) -> None:
        for code in ('WEBHOOK_SECRET = os.getenv("X", default="")', "WEBHOOK_SECRET = os.environ.get('X', default = 'dev')"):
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])
        self.assertEqual(scan('WEBHOOK_SECRET = os.getenv("X", default=DEFAULT)', 'py'), [])

    def test_scan_py_getenv_empty_default(self) -> None:
        code = 'WEBHOOK_SECRET = os.getenv("X", "")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_py_environ_get_literal_default(self) -> None:
        code = 'signing_key = os.environ.get("X", "default_secret")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_js_or_empty_string(self) -> None:
        code = "const webhookSecret = process.env.X || '';"
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'empty-or-default-secret')])

    def test_scan_js_nullish_literal(self) -> None:
        code = 'const secret = process.env.X ?? "changeme";'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'empty-or-default-secret')])

    def test_scan_py_or_empty_string(self) -> None:
        code = 'secret = str(os.getenv("X") or "")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_py_empty_literal(self) -> None:
        code = 'secret = ""'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_py_triple_quoted_empty_literals(self) -> None:
        for rhs in ('""""""', "''''''", "b''''''", 'r""""""'):
            code = 'secret = ' + rhs
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')], rhs)

    def test_scan_py_bare_prefix_name_not_empty_secret(self) -> None:
        for name in ('r', 'b', 'f', 'u', 'rb', 'br', 'fr', 'rf', 'R', 'Rb'):
            code = 'secret = ' + name
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [], name)

    def test_scan_js_bare_prefix_name_not_empty_secret(self) -> None:
        for name in ('r', 'b', 'f', 'u', 'rb'):
            code = f'const secret = {name};'
            self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [], name)

    def test_scan_js_empty_literal(self) -> None:
        code = "let secret = '';"
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(1, 'empty-or-default-secret')])

    def test_scan_py_other_name_not_flagged(self) -> None:
        code = 'region = os.getenv("REGION", "eu")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_no_fallback_not_flagged(self) -> None:
        code = 'secret = os.getenv("X")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_js_no_fallback_not_flagged(self) -> None:
        code = 'const secret = process.env.X;'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_py_dotted_name_and_mixed_case(self) -> None:
        code = 'self.Signing_Key = os.getenv("X", "k")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_py_commented_out_not_flagged(self) -> None:
        code = '# secret = ""'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_js_commented_out_not_flagged(self) -> None:
        code = "// const secret = '';\n/* const webhookSecret = process.env.X || ''; */\n * secret = '';"
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_py_webhook_url_default_is_flagged_known_noise(self) -> None:
        code = 'WEBHOOK_URL = os.getenv("U", "http://localhost")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_scan_py_hardcoded_nonempty_secret_not_covered(self) -> None:
        code = 'secret = "abc"'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_variable_default_not_flagged(self) -> None:
        code = 'secret = os.getenv("X", DEFAULT)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_signature_name_with_double_equals(self) -> None:
        code = 'def f(signature, other):\n    return signature == other'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'plain-compare')])

    def test_scan_js_sig_header_with_triple_equals(self) -> None:
        code = 'function f(sigHeader, x) {\n  return sigHeader === x;\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(2, 'plain-compare')])

    def test_scan_py_hexdigest_call_with_not_equals(self) -> None:
        code = 'def f(mac, header):\n    if mac.hexdigest() != header:\n        return False'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'plain-compare')])

    def test_scan_js_sig_with_strict_not_equals(self) -> None:
        code = 'function f(sig, x) {\n  if (sig !== x) {\n    return false;\n  }\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(2, 'plain-compare')])

    def test_scan_py_minted_value_compared_with_header(self) -> None:
        code = 'def f(key, body, header):\n    expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n    return expected == header'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'plain-compare')])

    def test_scan_py_header_get_call_compared(self) -> None:
        code = 'def f(request, expected):\n    return request.headers.get("X-Signature") == expected'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'plain-compare')])

    def test_scan_py_prefixed_minted_digest_compared(self) -> None:
        for expr in ('header == "sha256=" + expected', '"sha256=" + expected == header',
                     'header != "v1=" + expected + ""', "header == 'sha256=' + expected",
                     'header == "sha256=" +expected', 'header == "sha256="+ expected',
                     '"sha256=" +expected == header', '"sha256="+ expected == header',
                     'header == "v1=" +  \texpected', 'header == "sha256="+expected'):
            with self.subTest(expr=expr):
                code = 'def f(key, body, header):\n    expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n    return ' + expr
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'plain-compare')])

    def test_scan_js_prefixed_minted_digest_compared(self) -> None:
        code = ('function f(key, body, header) {\n'
                '  const expected = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
                '  return header === "sha256=" + expected;\n}')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'plain-compare')])

    def test_scan_js_prefixed_minted_digest_mixed_spacing(self) -> None:
        for expr in ('header === "sha256=" +expected', 'header === "sha256="+ expected',
                     '"sha256=" +expected === header'):
            with self.subTest(expr=expr):
                code = ('function f(key, body, header) {\n'
                        '  const expected = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
                        '  return ' + expr + ';\n}')
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'plain-compare')])

    def test_scan_py_plus_assign_not_a_join(self) -> None:
        code = 'def f(header, version):\n    total += 1\n    return header == "v=" + version'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_concatenation_without_minted_part_not_flagged(self) -> None:
        for code in ('ok = header == "v=" + version', 'ok = "a=" + name == label and total == 1',
                     'ok = header == "v=" +version', 'ok = "a="+ name == label'):
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_design_and_signal_not_signatures(self) -> None:
        code = 'ok = design == signal'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_none_check_not_flagged(self) -> None:
        code = 'ok = signature == None'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_js_undefined_check_not_flagged(self) -> None:
        code = 'if (signature === undefined) {'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_js_typeof_check_not_flagged(self) -> None:
        code = 'if (typeof signature !== "string") {'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_py_length_compare_not_flagged(self) -> None:
        code = 'ok = len(sig) == 64\nbad = len(sig) != len(other)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_js_length_compare_not_flagged(self) -> None:
        code = 'const ok = sigBuf.length === expectedBuf.length;'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [])

    def test_scan_nested_length_argument_still_flagged(self) -> None:
        # A length call inside a call argument is not the compared value.
        for code, lang in (('ok = compute(len(payload), payload) == signature', 'py'),
                           ('const ok = compute(body.length, body) === signature;', 'js'),
                           ('ok = signature == digest(payload)[len(prefix):]', 'py')):
            with self.subTest(code=code):
                self.assertEqual([f.rule for f in scan(code, lang)], ['plain-compare'])

    def test_scan_top_level_length_compare_not_flagged(self) -> None:
        for code, lang in (('ok = (len(signature)) == 64', 'py'),
                           ('const ok = Buffer.from(signature, "hex").length === 32;', 'js'),
                           ('const ok = signature.slice(0, 4).length === 4;', 'js')):
            with self.subTest(code=code):
                self.assertEqual([f.rule for f in scan(code, lang)], [])

    def test_top_level_drops_nested_contents(self) -> None:
        from webhook_verify_scan.scan import top_level
        self.assertEqual(top_level(' compute(len(payload), payload) '), 'compute()')
        self.assertEqual(top_level('(len(sig))'), 'len()')
        self.assertEqual(top_level('sig.slice(0).length'), 'sig.slice().length')
        self.assertEqual(top_level('f(")")'), 'f()')

    def test_scan_py_algorithm_compare_not_flagged(self) -> None:
        code = 'ok = algo == "sha256"'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_comment_compare_ignored(self) -> None:
        code = '# signature == other'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_one_finding_per_line_and_rule(self) -> None:
        code = 'ok = signature == a or signature == b'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'plain-compare')])

    def test_scan_ts_json_stringify_in_construct_event(self) -> None:
        code = 'function f(req, s) {\n  return stripe.webhooks.constructEvent(JSON.stringify(req.body), req.headers["stripe-signature"], s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(2, 'reserialized-body')])

    def test_scan_js_json_stringify_in_update(self) -> None:
        code = 'function f(req, s) {\n  const x = crypto.createHmac("sha256", s).update(JSON.stringify(req.body)).digest("hex");\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(2, 'reserialized-body')])

    def test_scan_py_json_dumps_variable_in_hmac_new(self) -> None:
        code = 'def f(payload, key):\n    text = json.dumps(payload)\n    return hmac.new(key, text.encode(), hashlib.sha256).hexdigest()'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(3, 'reserialized-body')])

    def test_scan_py_json_dumps_in_msg_keyword(self) -> None:
        code = 'mac = hmac.new(key, msg=json.dumps(p).encode(), digestmod=hashlib.sha256)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'reserialized-body')])

    def test_scan_py_hmac_class_with_json_dumps(self) -> None:
        code = 'mac = hmac.HMAC(key, json.dumps(p).encode(), "sha256")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'reserialized-body')])

    def test_scan_py_update_with_json_dumps(self) -> None:
        code = 'h.update(json.dumps(p).encode())'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'reserialized-body')])

    def test_unrelated_update_calls_not_flagged(self) -> None:
        for code in ('function f(payload, serializedBody) {\n  analytics.update(JSON.stringify(payload));\n  client.update(serializedBody);\n}',
                     'function f(p) {\n  const serializedBody = JSON.stringify(p);\n  client.update(serializedBody);\n}',
                     'function f(p) {\n  store.get(1).update(JSON.stringify(p));\n}'):
            with self.subTest(code=code):
                self.assertEqual(scan(code, 'js'), [])
        self.assertEqual(scan('def f(p):\n    record.update(json.dumps(p))', 'py'), [])

    def test_update_on_known_hash_objects_flagged(self) -> None:
        cases = [
            ('function f(p, s) {\n  const signer = crypto.createHmac("sha256", s);\n  signer.update(JSON.stringify(p));\n}', 'js', 3),
            ('function f(p, s) {\n  const m = crypto.createHmac("sha256", s);\n  m.update(JSON.stringify(p));\n}', 'js', 3),
            ('function f(p, s) {\n  crypto.createHmac("sha256", s).update("v1:").update(JSON.stringify(p));\n}', 'js', 2),
            ('def f(p, k):\n    m = hmac.new(k, digestmod=hashlib.sha256)\n    m.update(json.dumps(p).encode())', 'py', 3),
            ('def f(p):\n    m = hashlib.sha256()\n    m.update(json.dumps(p).encode())', 'py', 3),
        ]
        for code, lang, line in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, lang)], [(line, 'reserialized-body')])

    def test_js_class_methods_are_separate_scopes(self) -> None:
        code = ('class Handler {\n'
                '  first(p, s) {\n'
                '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  }\n'
                '  async second(p, h, s) {\n'
                '    return stripe.webhooks.constructEvent(p, h, s);\n'
                '  }\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])
        code = ('const handlers = {\n'
                '  first(p, s) {\n'
                '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  },\n'
                '  second(p, h, s) {\n'
                '    return stripe.webhooks.constructEvent(p, h, s);\n'
                '  },\n'
                '};')
        self.assertEqual(scan(code, 'js'), [])

    def test_js_method_keeps_its_own_minted_value(self) -> None:
        code = ('class Handler {\n'
                '  handle(p, s) {\n'
                '    if (p) {\n'
                '      log(p);\n'
                '    }\n'
                '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '    return stripe.webhooks.constructEvent(p, h, s);\n'
                '  }\n'
                '}')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(7, 'self-minted-signature')])

    def test_js_unconditional_reassignment_clears_provenance(self) -> None:
        code = ('function f(req, p, s) {\n'
                '  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  h = req.headers["stripe-signature"];\n'
                '  let body = JSON.stringify(req.body);\n'
                '  body = req.rawBody;\n'
                '  stripe.webhooks.constructEvent(body, h, s);\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])

    def test_js_allman_brace_reassignment_clears_provenance(self) -> None:
        code = ('function f(req, p, s)\n'
                '{\n'
                '  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  h = req.headers["stripe-signature"];\n'
                '  stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])

    def test_js_method_with_nested_call_parameters_is_new_scope(self) -> None:
        code = ('class Handler {\n'
                '  first(p, s) {\n'
                '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  }\n'
                '  second(req = getRequest(), h, s = load(cfg("k"))) {\n'
                '    return stripe.webhooks.constructEvent(req.body, h, s);\n'
                '  }\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])

    def test_js_conditional_or_self_reading_reassignment_keeps_provenance(self) -> None:
        cases = [
            'function f(req, p, s) {\n  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  if (req.live) {\n    h = req.headers["stripe-signature"];\n  }\n  stripe.webhooks.constructEvent(p, h, s);\n}',
            'function f(req, p, s) {\n  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  if (req.live)\n    h = req.headers["stripe-signature"];\n  stripe.webhooks.constructEvent(p, h, s);\n}',
            'function f(req, p, s) {\n  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n  h = h.trim();\n  stripe.webhooks.constructEvent(p, h, s);\n}',
        ]
        # The first statement replaces h. The later `h = h + ""` reads that
        # new value, not the minted header, so the mint does not survive.
        replaced = (
            'function f(req, p, s) {\n'
            '  let h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
            '  h = req.headers["x"]; h = h + "";\n'
            '  stripe.webhooks.constructEvent(p, h, s);\n'
            '}'
        )
        self.assertEqual(scan(replaced, 'js'), [])
        for code in cases:
            with self.subTest(code=code):
                rules = [f.rule for f in scan(code, 'js')]
                self.assertIn('self-minted-signature', rules)

    def test_scan_py_raw_body_not_flagged(self) -> None:
        code = 'mac = hmac.new(key, raw, hashlib.sha256)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_json_dumps_elsewhere_not_flagged(self) -> None:
        code = 'log(json.dumps(payload))'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_py_json_loads_not_flagged(self) -> None:
        code = 'data = json.loads(body)\nmac = hmac.new(key, body, hashlib.sha256)'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_two_rules_on_one_line_in_rule_order(self) -> None:
        code = 'function f(b, s) {\n  const h = stripe.webhooks.generateTestHeaderString({ payload: b, secret: s });\n  return stripe.webhooks.constructEvent(JSON.stringify(b), h, s);\n}'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(3, 'self-minted-signature'), (3, 'reserialized-body')])

    def test_scan_findings_sorted_by_line(self) -> None:
        code = 'secret = ""\n\n\ndef f(signature, other):\n    return signature == other\n\n\ntoken_secret = os.getenv("X", "y")'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret'), (5, 'plain-compare'), (8, 'empty-or-default-secret')])

    def test_scan_line_numbers_count_blank_and_comment_lines(self) -> None:
        code = "\n\n# note\n\nsecret = ''"
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(5, 'empty-or-default-secret')])

    def test_scan_crlf_lines_same_result(self) -> None:
        code = 'x = 1\r\nsecret = ""\r\n'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'empty-or-default-secret')])

    def test_scan_overlong_line_not_examined(self) -> None:
        code = 'secret = ""' + " " * 1990
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [])

    def test_scan_line_of_exactly_2000_characters_examined(self) -> None:
        code = 'secret = ""' + " " * 1989
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(1, 'empty-or-default-secret')])

    def test_inline_signing_in_verifier_call_is_self_minted(self) -> None:
        cases = [
            ('function f(p, s) {\n  return stripe.webhooks.constructEvent(p, stripe.webhooks.generateTestHeaderString({ payload: p, secret: s }), s);\n}', 'js', 2),
            ('def f(k, b):\n    return hmac.compare_digest(hmac.new(k, b, hashlib.sha256).digest(), hmac.new(k, b, hashlib.sha256).digest())', 'py', 2),
            ('def f(k, b):\n    expected = hmac.new(k, b, hashlib.sha256).hexdigest()\n    return hmac.compare_digest(expected, hmac.new(k, b, hashlib.sha256).hexdigest())', 'py', 3),
        ]
        for code, lang, line in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, lang)], [(line, 'self-minted-signature')])

    def test_inline_signing_against_request_header_not_flagged(self) -> None:
        code = 'def f(request, k, b):\n    return hmac.compare_digest(hmac.new(k, b, hashlib.sha256).hexdigest(), request.headers["X-Sig"])'
        self.assertEqual(scan(code, 'py'), [])
        code = 'function f(req, s) {\n  return stripe.webhooks.constructEvent(req.rawBody, req.headers["stripe-signature"], s);\n}'
        self.assertEqual(scan(code, 'js'), [])

    def test_js_outer_scope_resumes_after_nested_callback(self) -> None:
        code = ('function handle(p, s, items) {\n'
                '  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  items.forEach((item) => {\n'
                '    log(item);\n'
                '  });\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(6, 'self-minted-signature')])
        code = ('function handle(p, s, items) {\n'
                '  const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  items.forEach(function (item) { log(item); });\n'
                '  const ids = items.map(item => item.id);\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(5, 'self-minted-signature')])

    def test_js_nested_callback_keeps_its_own_scope(self) -> None:
        code = ('function handle(p, s, run) {\n'
                '  run(() => {\n'
                '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  }, function (err) {\n'
                '    log(err);\n'
                '  });\n'
                '  const h = getHeader();\n'
                '  return stripe.webhooks.constructEvent(p, h, s);\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])

    def test_compare_operators_inside_strings_not_flagged(self) -> None:
        cases = [
            ('def f():\n    message = "signature == expected"\n    return message', 'py'),
            ('function f() {\n  throw new Error("signature !== expected");\n}', 'js'),
            ("function f() {\n  log('sig == digest');\n}", 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])
        code = 'def f(sig):\n    return sig == "abc"'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'plain-compare')])

    def test_compare_inside_interpolation_flagged(self) -> None:
        cases = [
            ('def f(signature, expected):\n    log(f"{signature == expected}")', 'py'),
            ('def f(signature, expected):\n    log(rf"ok {signature != expected}")', 'py'),
            ('function f(signature, expected) {\n  log(`${signature === expected}`);\n}', 'js'),
            ('function f(signature, expected) {\n  log(`a ${foo(signature) !== expected} b`);\n}', 'js'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, lang)], [(2, 'plain-compare')])

    def test_compare_in_literal_text_of_interpolated_string_not_flagged(self) -> None:
        cases = [
            ('def f():\n    log(f"{{signature == expected}}")', 'py'),
            ('def f(x):\n    log(f"{x} signature == expected")', 'py'),
            ('function f(x) {\n  log(`${x} signature === expected`);\n}', 'js'),
            ('def f():\n    log(xf"signature == expected")', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_reserialized_body_through_intermediate_assignment(self) -> None:
        cases = [
            ('def f(k, payload):\n    text = json.dumps(payload)\n    encoded = text.encode()\n    return hmac.new(k, encoded, hashlib.sha256)', 'py', 4),
            ('function f(s, p) {\n  const text = JSON.stringify(p);\n  const buf = Buffer.from(text);\n  return crypto.createHmac("sha256", s).update(buf);\n}', 'js', 4),
        ]
        for code, lang, line in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, lang)], [(line, 'reserialized-body')])


    def test_empty_template_and_prefixed_string_secrets_flagged(self) -> None:
        cases = [
            ('const webhookSecret = ``;', 'js'),
            ('WEBHOOK_SECRET = b""', 'py'),
            ("WEBHOOK_SECRET = rb''", 'py'),
            ('WEBHOOK_SECRET = U""', 'py'),
            ('WEBHOOK_SECRET = """"""', 'py'),
        ]
        for code, lang in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, lang)], [(1, 'empty-or-default-secret')])
        for code, lang in (('const webhookSecret = `${x}`;', 'js'), ('WEBHOOK_SECRET = b"k"', 'py')):
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_hashlib_constructor_with_reserialized_body_flagged(self) -> None:
        cases = [
            ('def f(secret, payload, sig):\n'
             '    digest = hashlib.sha256(secret + json.dumps(payload).encode()).hexdigest()\n'
             '    return hmac.compare_digest(digest, sig)', 2),
            ('def f(payload):\n    text = json.dumps(payload)\n'
             '    return hashlib.new("sha256", text.encode()).hexdigest()', 3),
        ]
        for code, line in cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(line, 'reserialized-body')])
        self.assertEqual(scan('def f(raw):\n    return hashlib.sha256(raw).hexdigest()', 'py'), [])

    def test_minted_provenance_follows_simple_aliases(self) -> None:
        js = ('function f(s, b) {\n'
              '  const made = crypto.createHmac("sha256", s).update(b).digest("hex");\n'
              '  const supplied = made;\n'
              '  return crypto.timingSafeEqual(Buffer.from(made), Buffer.from(supplied));\n}')
        py = ('def f(k, b):\n    made = hmac.new(k, b).hexdigest()\n    supplied = made.lower()\n'
              '    return hmac.compare_digest(made, supplied)')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(4, 'self-minted-signature')])
        self.assertEqual([(f.line, f.rule) for f in scan(py, 'py')], [(4, 'self-minted-signature')])
        # A value read from the request is not an alias of a minted one.
        clean = ('def f(k, b, req):\n    made = hmac.new(k, b).hexdigest()\n'
                 '    supplied = req.headers["X"]\n    return hmac.compare_digest(made, supplied)')
        self.assertEqual(scan(clean, 'py'), [])

    def test_minted_value_under_inline_method_call_is_plain_compare(self) -> None:
        py = ('def f(req, key, body):\n'
              '    expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
              '    header = req.headers["X-Hub"]\n'
              '    if expected.lower() == header.lower():\n'
              '        return True')
        self.assertEqual([(f.line, f.rule) for f in scan(py, 'py')], [(4, 'plain-compare')])
        js = ('function f(req, key, body) {\n'
              '  const expected = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
              '  const header = req.headers["x-hub"];\n'
              '  return expected.toLowerCase() === header.toLowerCase();\n'
              '}')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(4, 'plain-compare')])
        # A boolean or metadata method on a minted value is not a signature.
        boolean = ('def f(req, key, body):\n'
                   '    expected = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                   '    header = req.headers["X-Hub"]\n'
                   '    if expected.isascii() == header.isascii():\n'
                   '        return True')
        self.assertEqual(scan(boolean, 'py'), [])
        includes = ('function f(req, key, body) {\n'
                    '  const expected = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
                    '  const header = req.headers["x-hub"];\n'
                    '  return expected.includes(":") === header.includes(":");\n'
                    '}')
        self.assertEqual(scan(includes, 'js'), [])
        # A boolean method does not mint the assigned name.
        assigned = ('def f(k, b, header):\n    made = hmac.new(k, b).hexdigest()\n'
                     '    supplied = made.isascii()\n    return supplied == header')
        self.assertEqual(scan(assigned, 'py'), [])
        # A length check on a minted value is not a signature compare.
        length = ('def f(k, b):\n    expected = hmac.new(k, b).hexdigest()\n'
                  '    return len(expected) == 64')
        self.assertEqual(scan(length, 'py'), [])
        # A non-minted name under a method call is not a signature.
        clean = ('def f(req):\n    kind = req.headers["X-Kind"]\n'
                 '    return kind.lower() == other.lower()')
        self.assertEqual(scan(clean, 'py'), [])

    def test_codex_boolean_method_on_signature_name_is_not_plain_compare(self) -> None:
        # Codex r4800015332: a signature name used only to compute a boolean
        # is not signature bytes.
        py = ('def f(header):\n'
              '    if signature.isascii() == header.isascii():\n'
              '        return True')
        self.assertEqual(scan(py, 'py'), [])
        js = ('function f(header) {\n'
              '  return signature.includes(":") === header.includes(":");\n'
              '}')
        self.assertEqual(scan(js, 'js'), [])
        kept = ('def f(header):\n'
                '    return signature.lower() == header.lower()')
        self.assertEqual([(f.line, f.rule) for f in scan(kept, 'py')], [(2, 'plain-compare')])
        chained = ('def f(header):\n'
                   '    return signature.lower().isascii() == header.isascii()')
        self.assertEqual(scan(chained, 'py'), [])
        still = ('def f(header):\n'
                 '    return signature.isascii() == signature')
        self.assertEqual([(f.line, f.rule) for f in scan(still, 'py')], [(2, 'plain-compare')])
        header_name = 'def f(req, expected):\n    return req.headers.get("X-Signature") == expected'
        self.assertEqual([(f.line, f.rule) for f in scan(header_name, 'py')], [(2, 'plain-compare')])

    def test_codex_text_method_on_signature_stays_plain_compare(self) -> None:
        # Codex r4800460787: replace, removeprefix and slice still return
        # signature text. Only a known boolean or metadata method is suppressed.
        py = ('def f(expected):\n'
              '    return signature.replace("sha256=", "") == expected')
        self.assertEqual([(f.line, f.rule) for f in scan(py, 'py')], [(2, 'plain-compare')])
        prefix = ('def f(expected):\n'
                  '    return signature.removeprefix("sha256=") == expected')
        self.assertEqual([(f.line, f.rule) for f in scan(prefix, 'py')], [(2, 'plain-compare')])
        js = ('function f(expected) {\n'
              '  return signature.slice(7) === expected;\n'
              '}')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(2, 'plain-compare')])
        chained = ('def f(header):\n'
                   '    return signature.lower().isascii() == header.isascii()')
        self.assertEqual(scan(chained, 'py'), [])

    def test_codex_localecompare_equality_stays_plain_compare(self) -> None:
        # Codex r4800603575: localeCompare(...) === 0 compares the signature.
        js = ('function f(expected) {\n'
              '  return signature.localeCompare(expected) === 0;\n'
              '}')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(2, 'plain-compare')])
        chained = ('function f(expected) {\n'
                   '  return signature.toLowerCase().localeCompare(expected) === 0;\n'
                   '}')
        self.assertEqual([(f.line, f.rule) for f in scan(chained, 'js')], [(2, 'plain-compare')])
        flipped = ('function f(expected) {\n'
                   '  return 0 !== signature.localeCompare(expected);\n'
                   '}')
        self.assertEqual([(f.line, f.rule) for f in scan(flipped, 'js')], [(2, 'plain-compare')])
        other = ('function f(header) {\n'
                 '  return signature.localeCompare(header) === header.localeCompare(signature);\n'
                 '}')
        self.assertEqual([(f.line, f.rule) for f in scan(other, 'js')], [(2, 'plain-compare')])
        # Codex r4800908801: a call inside localeCompare is still === 0.
        nested = ('function f(expected) {\n'
                  '  return signature.localeCompare(expected.trim()) === 0;\n'
                  '}')
        self.assertEqual([(f.line, f.rule) for f in scan(nested, 'js')], [(2, 'plain-compare')])
        helper = ('function f(expected) {\n'
                  '  return signature.localeCompare(normalize(expected)) === 0;\n'
                  '}')
        self.assertEqual([(f.line, f.rule) for f in scan(helper, 'js')], [(2, 'plain-compare')])
        quoted = ('function f() {\n'
                  '  return signature.localeCompare("a(b)") === 0;\n'
                  '}')
        self.assertEqual([(f.line, f.rule) for f in scan(quoted, 'js')], [(2, 'plain-compare')])
        # A number compared with the signature itself is not this idiom.
        numeric = ('function f() {\n'
                   '  return signature === 0;\n'
                   '}')
        self.assertEqual(scan(numeric, 'js'), [])
        # A real boolean method on a signature name stays suppressed.
        boolean = ('function f(header) {\n'
                   '  return signature.includes(":") === header.includes(":");\n'
                   '}')
        self.assertEqual(scan(boolean, 'js'), [])

    def test_codex_char_code_compare_stays_plain_compare(self) -> None:
        # Codex r4800770839: charCodeAt and codePointAt expose signature bytes.
        js = ('function f(expected, i) {\n'
              '  return signature.charCodeAt(i) !== expected.charCodeAt(i);\n'
              '}')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(2, 'plain-compare')])
        point = ('function f(expected, i) {\n'
                 '  return signature.codePointAt(i) !== expected.codePointAt(i);\n'
                 '}')
        self.assertEqual([(f.line, f.rule) for f in scan(point, 'js')], [(2, 'plain-compare')])
        chained = ('function f(expected, i) {\n'
                   '  return signature.toLowerCase().charCodeAt(i) !== expected.charCodeAt(i);\n'
                   '}')
        self.assertEqual([(f.line, f.rule) for f in scan(chained, 'js')], [(2, 'plain-compare')])
        # An index method does not return signature bytes, so it stays suppressed.
        index = ('function f(header) {\n'
                 '  return signature.indexOf(":") === header.indexOf(":");\n'
                 '}')
        self.assertEqual(scan(index, 'js'), [])
        boolean = ('function f(header) {\n'
                   '  return signature.includes(":") === header.includes(":");\n'
                   '}')
        self.assertEqual(scan(boolean, 'js'), [])

    def test_codex_preserving_method_in_verifier_stays_self_minted(self) -> None:
        # Codex r4800015342: compare_digest(a.lower(), b.lower()) compares two
        # signatures made in this function.
        py = ('def f(key, body):\n'
              '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
              '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
              '    return hmac.compare_digest(a.lower(), b.lower())')
        self.assertEqual([(f.line, f.rule) for f in scan(py, 'py')], [(4, 'self-minted-signature')])
        js = ('function f(key, body) {\n'
              '  const a = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
              '  const b = crypto.createHmac("sha256", key).update(body).digest("hex");\n'
              '  return crypto.timingSafeEqual(a.toLowerCase(), b.toLowerCase());\n'
              '}')
        self.assertEqual([(f.line, f.rule) for f in scan(js, 'js')], [(4, 'self-minted-signature')])
        boolean = ('def f(key, body):\n'
                   '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                   '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                   '    return hmac.compare_digest(a.isascii(), b.isascii())')
        self.assertEqual(scan(boolean, 'py'), [])
        one_header = ('def f(key, body, header):\n'
                      '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                      '    return hmac.compare_digest(a.lower(), header.lower())')
        self.assertEqual(scan(one_header, 'py'), [])

    def test_codex_method_name_does_not_hide_same_variable(self) -> None:
        # Codex r4800460797: the variable hex is not the method in a.hex().
        py = ('def f(key, body):\n'
              '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
              '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
              '    return hmac.compare_digest(a.hex() + hex, b.hex())')
        self.assertEqual(scan(py, 'py'), [])
        still = ('def f(key, body):\n'
                 '    a = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                 '    b = hmac.new(key, body, hashlib.sha256).hexdigest()\n'
                 '    return hmac.compare_digest(a.hex(), b.hex())')
        self.assertEqual([(f.line, f.rule) for f in scan(still, 'py')], [(4, 'self-minted-signature')])

    def test_js_destructured_secret_default(self) -> None:
        cases = [
            ('const { WEBHOOK_SECRET = "" } = process.env;', 'WEBHOOK_SECRET'),
            ("let { PORT = '3000', STRIPE_WEBHOOK_SECRET = 'dev' } = process.env;", 'STRIPE_WEBHOOK_SECRET'),
            ('const { WEBHOOK_SECRET: secret = `` } = process.env;', 'secret'),
            ('export const { SIGNING_KEY = "x" } = config;', 'SIGNING_KEY'),
            ('const { webhook: { secret = "dev" } } = config;', 'secret'),
            ('const { WEBHOOK_SECRET = `dev` } = config;', 'WEBHOOK_SECRET'),
        ]
        for code, name in cases:
            with self.subTest(code=code):
                found = scan(code, 'js')
                self.assertEqual([(f.line, f.rule) for f in found], [(1, 'empty-or-default-secret')])
                self.assertIn(name, found[0].detail)
        for code in ['const { WEBHOOK_SECRET } = process.env;',
                     'const { PORT = "3000", HOST = "localhost" } = process.env;',
                     'const { WEBHOOK_SECRET = load() } = process.env;',
                     'const { WEBHOOK_SECRET = `${loadSecret()}` } = config;',
                     'const { webhook: { secret = `${loadSecret()}` } } = config;']:
            with self.subTest(code=code):
                self.assertEqual(scan(code, 'js'), [])

    def test_js_private_methods_are_separate_scopes(self) -> None:
        code = ('class Handler {\n'
                '  #build(p, s) {\n'
                '    const header = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                '  }\n'
                '  #verify(req, p, s) {\n'
                '    const header = req.headers["stripe-signature"];\n'
                '    return stripe.webhooks.constructEvent(p, header, s);\n'
                '  }\n'
                '}')
        self.assertEqual(scan(code, 'js'), [])
        minted = ('class Handler {\n'
                  '  static async #verify(p, s) {\n'
                  '    const h = stripe.webhooks.generateTestHeaderString({ payload: p, secret: s });\n'
                  '    return stripe.webhooks.constructEvent(p, h, s);\n'
                  '  }\n'
                  '}')
        self.assertEqual([(f.line, f.rule) for f in scan(minted, 'js')], [(4, 'self-minted-signature')])

    def test_hmac_key_fallback_ignores_assignment_name(self) -> None:
        # The key fallback runs even when the left-hand name is not a secret.
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        empty = 'HMAC key is set to an empty string'
        hits = (
            ('js', 'const expected = createHmac("sha256", process.env.WEBHOOK_SECRET || "").update(body).digest("hex");', fallback),
            ('js', 'const expected = crypto.createHmac("sha256", process.env.WEBHOOK_SECRET ?? "").update(body).digest("hex");', fallback),
            ('js', 'const digest = createHmac("sha256", (process.env.WEBHOOK_SECRET || "")).update(body).digest("hex");', fallback),
            ('js', 'const expected = createHmac("sha256", process.env["WEBHOOK_SECRET"] || "").update(body).digest("hex");', fallback),
            ('js', 'createHmac("sha256", process.env.WEBHOOK_SECRET || "dev").update(body).digest("hex");', fallback),
            ('js', 'const expected = createHmac("sha256", "").update(body).digest("hex");', empty),
            ('py', 'expected = hmac.new(os.getenv("WEBHOOK_SECRET", ""), body, hashlib.sha256).hexdigest()', fallback),
            ('py', 'expected = hmac.new(os.environ.get("WEBHOOK_SECRET", ""), body).hexdigest()', fallback),
            ('py', 'expected = hmac.new(os.getenv("WEBHOOK_SECRET") or b"", body).digest()', fallback),
            ('py', 'expected = hmac.HMAC(os.getenv("WEBHOOK_SECRET", ""), body).digest()', fallback),
            ('py', 'expected = hmac.digest(os.getenv("WEBHOOK_SECRET", ""), body, "sha256")', fallback),
            ('py', 'expected = hmac.new(msg=body, key=os.getenv("WEBHOOK_SECRET", ""))', fallback),
            ('py', 'expected = hmac.new(b"", body, hashlib.sha256).hexdigest()', empty),
        )
        for lang, code, detail in hits:
            with self.subTest(code=code):
                found = scan(code, lang)
                self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                                 [(1, 'empty-or-default-secret', detail)])
        named = 'const webhookSecret = createHmac("sha256", process.env.WEBHOOK_SECRET || "").update(body).digest("hex");'
        found = scan(named, 'js')
        self.assertEqual([(f.line, f.rule) for f in found], [(1, 'empty-or-default-secret')])
        self.assertEqual(found[0].detail, 'webhookSecret falls back to a literal value when no secret is configured')
        misses = (
            ('js', 'const expected = createHmac("sha256", key).update(body).digest("hex");'),
            ('js', 'const expected = createHmac("sha256", process.env.WEBHOOK_SECRET).update(body).digest("hex");'),
            ('js', 'const expected = createHmac(process.env.ALGO || "sha256", key).update(body).digest("hex");'),
            ('js', 'const expected = createHmac("sha256", key).update(process.env.BODY || "").digest("hex");'),
            ('js', 'const expected = createHmac("sha256", "dev-secret").update(body).digest("hex");'),
            ('js', 'const note = "createHmac(\\"sha256\\", process.env.WEBHOOK_SECRET || \\"\\")";'),
            ('js', 'const expected = createHash("sha256").update(process.env.BODY || "").digest("hex");'),
            ('py', 'expected = hmac.new(key, os.getenv("BODY", ""), hashlib.sha256).hexdigest()'),
            ('py', 'expected = hmac.new(key or other, body, hashlib.sha256).hexdigest()'),
            ('py', 'expected = hmac.new("dev-secret", body, hashlib.sha256).hexdigest()'),
        )
        for lang, code in misses:
            with self.subTest(code=code):
                self.assertEqual(scan(code, lang), [])

    def test_generic_name_keeps_hmac_key_fallback(self) -> None:
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        empty = 'HMAC key is set to an empty string'
        hits = (
            ('py', 'key = os.getenv("WEBHOOK_SECRET", "")\nexpected = hmac.new(key, body, hashlib.sha256).hexdigest()', 2, fallback),
            ('py', 'key = os.environ.get("WEBHOOK_SECRET", "")\nhmac.HMAC(key, body).digest()', 2, fallback),
            ('py', 'key = ""\nexpected = hmac.new(key, body).digest()', 2, empty),
            ('js', 'const key = process.env.WEBHOOK_SECRET || "";\ncreateHmac("sha256", key).update(body).digest("hex");', 2, fallback),
            ('js', 'let key = process.env.WEBHOOK_SECRET ?? "";\nconst expected = createHmac("sha256", key).digest("hex");', 2, fallback),
            ('js', 'const key = "";\ncreateHmac("sha256", key).update(body).digest("hex");', 2, empty),
        )
        for lang, code, line, detail in hits:
            with self.subTest(code=code):
                found = scan(code, lang)
                self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                                 [(line, 'empty-or-default-secret', detail)])
        alias = 'key = os.getenv("WEBHOOK_SECRET", "")\nother = key\nhmac.new(other, body)'
        found = scan(alias, 'py')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(3, 'empty-or-default-secret', fallback)])
        cleared = 'key = os.getenv("WEBHOOK_SECRET", "")\nkey = load_secret()\nhmac.new(key, body)'
        self.assertEqual(scan(cleared, 'py'), [])
        quiet = 'key = load_secret()\nhmac.new(key, body)'
        self.assertEqual(scan(quiet, 'py'), [])
        kept = 'key = os.getenv("WEBHOOK_SECRET", "")\nif missing:\n    key = load_secret()\nhmac.new(key, body)'
        found = scan(kept, 'py')
        self.assertEqual([(f.line, f.rule) for f in found], [(4, 'empty-or-default-secret')])
        # A conversion at the call still carries the stored fallback.
        for code in (
            'key = os.getenv("WEBHOOK_SECRET", "")\nhmac.new(key.encode(), body)',
            'key = os.getenv("WEBHOOK_SECRET", "")\nhmac.new(key.encode("utf-8"), body)',
            'key = os.getenv("WEBHOOK_SECRET", "")\nhmac.new(bytes(key, "utf-8"), body)',
            'key = os.getenv("WEBHOOK_SECRET", "")\nhmac.new(bytes(key), body)',
        ):
            with self.subTest(code=code):
                found = scan(code, 'py')
                self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                                 [(2, 'empty-or-default-secret', fallback)])
        js_bytes = 'const key = process.env.WEBHOOK_SECRET || "";\ncreateHmac("sha256", Buffer.from(key)).update(body);'
        found = scan(js_bytes, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(2, 'empty-or-default-secret', fallback)])
        # A generic parameter default is the same stored fallback.
        js_param = 'function verify(body, key = process.env.WEBHOOK_SECRET || "") { return createHmac("sha256", key); }'
        found = scan(js_param, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(1, 'empty-or-default-secret', fallback)])
        py_param = 'def verify(body, key=os.getenv("WEBHOOK_SECRET", "")):\n    return hmac.new(key.encode(), body)'
        found = scan(py_param, 'py')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(2, 'empty-or-default-secret', fallback)])
        self.assertEqual(scan('function verify(body, key) { return createHmac("sha256", key); }', 'js'), [])
        # `||=` and `??=` do not match ASSIGN. A generic name still keeps the fallback.
        logical = (
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ||= "";\n'
                'createHmac("sha256", key);',
                3,
                empty,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ??= "";\n'
                'createHmac("sha256", key);',
                3,
                empty,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ||= "dev";\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ??= "dev";\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ||= `dev`;\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ??= ("dev");\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
            (
                'let key = process.env.WEBHOOK_SECRET;\n'
                'key ||= process.env.WEBHOOK_SECRET || "";\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
            (
                'const key = process.env.WEBHOOK_SECRET || "";\n'
                'if (missing) key ||= load();\n'
                'createHmac("sha256", key);',
                3,
                fallback,
            ),
        )
        for code, line, detail in logical:
            with self.subTest(code=code):
                found = scan(code, 'js')
                self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                                 [(line, 'empty-or-default-secret', detail)])
        for clean in (
            'let key = process.env.WEBHOOK_SECRET;\nkey ||= load();\ncreateHmac("sha256", key);',
            'let key = process.env.WEBHOOK_SECRET;\nkey ??= `${load()}`;\ncreateHmac("sha256", key);',
            'let key = "dev";\ncreateHmac("sha256", key);',
            'let key = process.env.WEBHOOK_SECRET;\nkey ||= "dev";\nkey = load();\ncreateHmac("sha256", key);',
        ):
            with self.subTest(clean=clean):
                self.assertEqual(scan(clean, 'js'), [])

    def test_optional_chained_env_fallback(self) -> None:
        # process.env?.NAME is the same fallback as process.env.NAME.
        hits = (
            'const webhookSecret = process.env?.WEBHOOK_SECRET ?? "";',
            'const webhookSecret = process.env?.WEBHOOK_SECRET || "";',
            'const webhookSecret = process.env?.["WEBHOOK_SECRET"] ?? "";',
        )
        for code in hits:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')],
                                 [(1, 'empty-or-default-secret')])
        self.assertEqual(scan('const webhookSecret = process.env?.WEBHOOK_SECRET;', 'js'), [])
        # Bracket forms are property reads. A "?" with no dot is a ternary.
        for code in (
            'const webhookSecret = process.env["WEBHOOK_SECRET"] || "";',
            'const webhookSecret = process.env.["WEBHOOK_SECRET"] ?? "";',
            'const webhookSecret = process.env?.["WEBHOOK_SECRET"] || "";',
        ):
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')],
                                 [(1, 'empty-or-default-secret')])
        self.assertEqual(
            scan('const webhookSecret = process.env?["WEBHOOK_SECRET"] || "" : loadSecret();', 'js'),
            [])

    def test_nested_scope_keeps_enclosing_provenance(self) -> None:
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        js = (
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'function verify(body) {\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n'
        )
        found = scan(js, 'js')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(3, 'empty-or-default-secret', fallback)])
        nested = (
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'function outer(body) {\n'
            '  return function (buf) {\n'
            '    return createHmac("sha256", key).update(buf).digest("hex");\n'
            '  };\n'
            '}\n'
        )
        found = scan(nested, 'js')
        self.assertEqual([(f.line, f.rule) for f in found], [(4, 'empty-or-default-secret')])
        # A name assigned later in the enclosing module scope is still resolved
        # when the function executes.
        later = (
            'function verify(body) {\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n'
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(later, 'js')],
                         [(2, 'empty-or-default-secret')])
        # An outer minted value stays minted inside a nested compare.
        minted = (
            'const expected = createHmac("sha256", secret).update(body).digest("hex");\n'
            'function check(header) {\n'
            '  return header === expected;\n'
            '}\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(minted, 'js')], [(3, 'plain-compare')])
        # A nested callback keeps an outer self-minted signature. A parameter
        # of the same name would hide it; this arrow has no such parameter.
        callback = (
            'function h(b, s) {\n'
            '  const made = crypto.createHmac("sha256", s).update(b).digest("hex");\n'
            '  const g = () => crypto.timingSafeEqual(made, made);\n'
            '}\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(callback, 'js')],
                         [(3, 'self-minted-signature')])
        py = (
            'key = os.environ.get("SHOP_WEBHOOK_SECRET", "")\n'
            'def verify(body):\n'
            '    return hmac.new(key, body).digest()\n'
        )
        found = scan(py, 'py')
        self.assertEqual([(f.line, f.rule, f.detail) for f in found],
                         [(3, 'empty-or-default-secret', fallback)])
        py_later = (
            'def verify(body):\n'
            '    return hmac.new(key, body).digest()\n'
            'key = os.environ.get("SHOP_WEBHOOK_SECRET", "")\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(py_later, 'py')],
                         [(2, 'empty-or-default-secret')])
        # A parameter of the nested function hides the outer name. The use
        # resolves to that parameter, not to the fallback.
        shadows = (
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'const verify = key => createHmac("sha256", key).update(body).digest("hex");\n',
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'function verify({key}) {\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n',
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'function verify(\n'
            '  key\n'
            ') {\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n',
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'const verify = (\n'
            '  key\n'
            ') => createHmac("sha256", key).update(body).digest("hex");\n',
            'key = os.environ.get("SHOP_WEBHOOK_SECRET", "")\n'
            'def verify(\n'
            '    key\n'
            '):\n'
            '    return hmac.new(key, body).digest()\n',
        )
        for code in shadows:
            with self.subTest(code=code):
                self.assertEqual(scan(code, 'py' if code.lstrip().startswith('key =') else 'js'), [])
        # A different binding does not hide the outer name.
        kept = (
            'const key = process.env.SHOP_WEBHOOK_SECRET || "";\n'
            'function verify({other}) {\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n'
        )
        self.assertEqual([(f.line, f.rule) for f in scan(kept, 'js')],
                         [(3, 'empty-or-default-secret')])

    def test_uppercase_short_signature_names(self) -> None:
        for name in ('SIG', 'Sig', 'SIG_HEADER'):
            code = 'function f(%s, expected) {\n  return %s === expected;\n}' % (name, name)
            with self.subTest(name=name):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')], [(2, 'plain-compare')])
        for name in ('design', 'signal', 'SIGNAL', 'SIG_ALG'):
            code = 'function f(%s, expected) {\n  return %s === expected;\n}' % (name, name)
            with self.subTest(name=name):
                self.assertEqual(scan(code, 'js'), [])
        code = 'def f(SIG, expected):\n    return SIG == expected'
        self.assertEqual([(f.line, f.rule) for f in scan(code, 'py')], [(2, 'plain-compare')])

    def test_codex_same_line_handler_statements(self) -> None:
        # Codex r4807135340: assignments after a same-line function header,
        # and after an earlier statement on that line, still run.
        js = (
            'function verify(body) { const key = process.env.WEBHOOK_SECRET || ""; '
            'const made = createHmac("sha256", key).update(body).digest(); '
            'return timingSafeEqual(made, made); }'
        )
        py = (
            'def verify(body): key = os.environ.get("WEBHOOK_SECRET") or ""; '
            'made = hmac.new(key, body, hashlib.sha256).digest(); '
            'return hmac.compare_digest(made, made)'
        )
        for lang, code in (("js", js), ("py", py)):
            with self.subTest(lang=lang):
                self.assertEqual(
                    [(f.line, f.rule) for f in scan(code, lang)],
                    [(1, "self-minted-signature"), (1, "empty-or-default-secret")],
                )
        # A semicolon inside a string is not a statement break.
        quoted = 'function verify(body) { const note = "a; b"; return timingSafeEqual(body, body); }'
        self.assertEqual(scan(quoted, "js"), [])
        # A return type between the parameter list and the body stays a header.
        typed = 'function verify(body): string { const key = process.env.WEBHOOK_SECRET || ""; return createHmac("sha256", key); }'
        self.assertEqual(
            [(f.line, f.rule) for f in scan(typed, "js")],
            [(1, "empty-or-default-secret")],
        )
        # Codex r4807489286: braces in the return type are not the body.
        structural = (
            'function verify(body): { valid: boolean } { '
            'const key = process.env.WEBHOOK_SECRET || ""; '
            'return createHmac("sha256", key); }'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(structural, "js")],
            [(1, "empty-or-default-secret")],
        )
        nested = (
            'function verify(body): { valid: { ok: boolean } } { '
            'const key = process.env.WEBHOOK_SECRET || ""; '
            'return createHmac("sha256", key); }'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(nested, "js")],
            [(1, "empty-or-default-secret")],
        )
        # Codex r4807489292: a later assignment on the same handler line
        # replaces the minted value and the fallback key.
        overwritten = (
            'def verify(req, header): '
            'made = hmac.new(b"k", b"b").digest(); '
            'made = req.get_data(); '
            'return hmac.compare_digest(made, header)'
        )
        self.assertEqual(scan(overwritten, "py"), [])
        cleared = (
            'def verify(body): '
            'key = os.environ.get("WEBHOOK_SECRET") or ""; '
            'key = os.environ["WEBHOOK_SECRET"]; '
            'return hmac.new(key, body).digest()'
        )
        self.assertEqual(scan(cleared, "py"), [])

    def test_semicolon_body_statements_are_separate(self) -> None:
        # Two digest assignments on one body line both mint. The compare
        # on the next line is a self-minted signature.
        js = (
            'function verify(body) {\n'
            '  const made = createHmac("sha256", key).update(body).digest(); '
            'const expected = createHmac("sha256", key).update(body).digest();\n'
            '  return timingSafeEqual(made, expected);\n'
            '}\n'
        )
        py = (
            'def verify(body):\n'
            '    made = hmac.new(b"k", body, hashlib.sha256).digest(); '
            'expected = hmac.new(b"k", body, hashlib.sha256).digest()\n'
            '    return hmac.compare_digest(made, expected)\n'
        )
        for lang, code in (("js", js), ("py", py)):
            with self.subTest(lang=lang):
                self.assertEqual(
                    [(f.line, f.rule) for f in scan(code, lang)],
                    [(3, "self-minted-signature")],
                )
        # A later statement on that line is scanned too.
        fallback = (
            'function verify(body) {\n'
            '  const note = 1; const key = process.env.WEBHOOK_SECRET || "";\n'
            '  return createHmac("sha256", key).update(body).digest("hex");\n'
            '}\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(fallback, "js")],
            [(3, "empty-or-default-secret")],
        )
        reserialized = (
            'function verify(payload, header, secret) {\n'
            '  const note = 1; const body = JSON.stringify(payload);\n'
            '  return constructEvent(body, header, secret);\n'
            '}\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(reserialized, "js")],
            [(3, "reserialized-body")],
        )
        # A later assignment on the same body line replaces the minted name.
        replaced = (
            'def verify(req, header):\n'
            '    made = hmac.new(b"k", b"b").digest(); made = req.get_data()\n'
            '    return hmac.compare_digest(made, header)\n'
        )
        self.assertEqual(scan(replaced, "py"), [])
        # A compound suite stays whole. Splitting it would treat
        # `made = header` as unconditional and clear the minted name.
        compound = (
            'def verify(header):\n'
            '    made = hmac.new(b"k", b"b").digest()\n'
            '    if False: x = 1; made = header\n'
            '    return hmac.compare_digest(made, made)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(compound, "py")],
            [(4, "self-minted-signature")],
        )
        # A semicolon inside a string is not a statement break, and a
        # for-header semicolon stays inside the parentheses.
        quoted = (
            'function verify(body) {\n'
            '  const note = "a; b"; const key = process.env.WEBHOOK_SECRET || "";\n'
            '  return createHmac("sha256", key);\n'
            '}\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(quoted, "js")],
            [(3, "empty-or-default-secret")],
        )
        loop = (
            'function verify(body) {\n'
            '  for (let i = 0; i < 1; i++) { const ignored = 1; }\n'
            '  const key = process.env.WEBHOOK_SECRET || "";\n'
            '  return createHmac("sha256", key);\n'
            '}\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(loop, "js")],
            [(4, "empty-or-default-secret")],
        )

    def test_split_assignment_inside_if_keeps_provenance(self) -> None:
        # A semicolon split inside an if suite is conditional. It must not
        # clear a mint, a re-serialized body, or a fallback secret.
        minted = (
            'def verify(req):\n'
            '    made = hmac.new(b"k", b"b").digest()\n'
            '    if req.live:\n'
            '        note = 1; made = req.headers["X-Sig"]\n'
            '    return hmac.compare_digest(made, made)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(minted, "py")],
            [(5, "self-minted-signature")],
        )
        body = (
            'def verify(payload, header, secret):\n'
            '    encoded = json.dumps(payload)\n'
            '    if header is None:\n'
            '        note = 1; encoded = payload\n'
            '    return construct_event(encoded, header, secret)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(body, "py")],
            [(5, "reserialized-body")],
        )
        fallback = (
            'def verify(body):\n'
            '    key = os.environ.get("WEBHOOK_SECRET") or ""\n'
            '    if body is None:\n'
            '        note = 1; key = os.environ["WEBHOOK_SECRET"]\n'
            '    return hmac.new(key, body).digest()\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(fallback, "py")],
            [(5, "empty-or-default-secret")],
        )

    def test_lambda_parameter_hides_minted_name(self) -> None:
        # A lambda parameter is a new binding. It hides a minted name the
        # way a def parameter does. The same name outside the body does not.
        hidden = (
            'def verify(k, b):\n'
            '    made = hmac.new(k, b).digest()\n'
            '    return (lambda made: hmac.compare_digest(made, made))(made)\n'
        )
        self.assertEqual(scan(hidden, "py"), [])
        same_line = (
            'made = hmac.new(k, b).digest(); '
            'f = lambda made: hmac.compare_digest(made, made)'
        )
        self.assertEqual(scan(same_line, "py"), [])
        nested = (
            'def verify(k, b):\n'
            '    made = hmac.new(k, b).digest()\n'
            '    return (lambda made: (lambda made: hmac.compare_digest(made, made))(made))(made)\n'
        )
        self.assertEqual(scan(nested, "py"), [])
        # The parameter's default is still the enclosing minted name.
        # The body below uses that name, not the parameter.
        outer = (
            'def verify(k, b, supplied):\n'
            '    made = hmac.new(k, b).digest()\n'
            '    return (lambda other=made: hmac.compare_digest(made, made))(supplied)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(outer, "py")],
            [(3, "self-minted-signature")],
        )
        compared = (
            'def verify(k, b, supplied):\n'
            '    made = hmac.new(k, b).digest()\n'
            '    return (lambda other: made == supplied)(supplied)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(compared, "py")],
            [(3, "plain-compare")],
        )

    def test_lambda_parameter_keeps_attribute_and_keyword_names(self) -> None:
        # A parameter shadows a bare name. self.expected is still the minted
        # attribute. A keyword of the same spelling is not that parameter.
        compared = (
            'def verify(self, header):\n'
            '    self.expected = hmac.new(self.key, b"body", "sha256").hexdigest()\n'
            '    return (lambda expected: self.expected == header)(header)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(compared, "py")],
            [(3, "plain-compare")],
        )
        minted = (
            'def verify(self, header):\n'
            '    self.expected = hmac.new(self.key, b"body", "sha256").hexdigest()\n'
            '    return (lambda expected: compare_digest(self.expected, self.expected))(header)\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(minted, "py")],
            [(3, "self-minted-signature")],
        )
        masked = _hide_py_lambda_bindings(
            "(lambda expected: compare_digest(expected=self.expected, other=expected))"
        )
        self.assertIn("expected=self.expected", masked)
        self.assertIn("other=" + (" " * len("expected")), masked)
        self.assertNotIn("other=expected", masked)
        spaced = _hide_py_lambda_bindings(
            "(lambda expected: self . expected == header)"
        )
        self.assertIn("self . expected", spaced)
        hidden = (
            'def verify(k, b):\n'
            '    made = hmac.new(k, b).digest()\n'
            '    return (lambda made: hmac.compare_digest(digest=made, other=made))(made)\n'
        )
        self.assertEqual(scan(hidden, "py"), [])

    def test_reserialize_names_in_literals_are_ignored(self) -> None:
        # Serialization names inside literal strings or JS regexes do not run.
        js_clean = (
            'function verify(key, raw) {\n'
            '  const a = crypto.createHmac("sha256", key).update("JSON.stringify(payload)").digest("hex");\n'
            '  const text = "JSON.stringify(payload)";\n'
            '  const b = crypto.createHmac("sha256", key).update(text).digest("hex");\n'
            '  const c = crypto.createHmac("sha256", key).update(raw.replace(/JSON.stringify()/, "")).digest("hex");\n'
            '  return a || b || c;\n'
            '}\n'
        )
        self.assertEqual(scan(js_clean, "js"), [])
        py_clean = (
            'def verify(key, raw):\n'
            '    a = hmac.new(key, b"json.dumps(payload)", hashlib.sha256).hexdigest()\n'
            '    b = hashlib.sha256(b"json.dumps(payload)").hexdigest()\n'
            '    msg = "json.dumps(payload)"\n'
            '    c = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()\n'
            '    return a, b, c\n'
        )
        self.assertEqual(scan(py_clean, "py"), [])
        # Calls inside template / f-string interpolations still execute.
        js_interp = (
            'function verify(key, payload) {\n'
            '  return crypto.createHmac("sha256", key).update(`v0:${JSON.stringify(payload)}`).digest("hex");\n'
            '}\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(js_interp, "js")],
            [(2, "reserialized-body")],
        )
        py_interp = (
            'def verify(key, payload):\n'
            '    msg = f"v0:{json.dumps(payload)}"\n'
            '    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(py_interp, "py")],
            [(3, "reserialized-body")],
        )

    def test_triple_quoted_fstring_interpolations_and_literals(self) -> None:
        # Triple-quoted f-string interpolations still execute in direct HMAC
        # arguments and assignment provenance.
        py_direct_double = (
            'def verify(key, payload):\n'
            '    return hmac.new(key, f"""{json.dumps(payload)}""".encode(), hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(py_direct_double, "py")],
            [(2, "reserialized-body")],
        )
        py_assign_single = (
            "def verify(key, payload):\n"
            "    msg = rf'''prefix \"quoted\" {json.dumps(payload)}'''\n"
            "    return hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()\n"
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(py_assign_single, "py")],
            [(3, "reserialized-body")],
        )
        py_nested_quote = (
            'def verify(key, payload):\n'
            '    return hmac.new(key, f"""{json.dumps("a}b")}""".encode(), hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(
            [(f.line, f.rule) for f in scan(py_nested_quote, "py")],
            [(2, "reserialized-body")],
        )
        # Plain triple-quoted strings and escaped braces in triple-quoted
        # f-strings are literal text, not executable serialization calls.
        py_clean_triple = (
            'def verify(key, raw):\n'
            '    a = hmac.new(key, """json.dumps(payload)""".encode(), hashlib.sha256).hexdigest()\n'
            "    b = hmac.new(key, b'''json.dumps(payload)''', hashlib.sha256).hexdigest()\n"
            '    msg = f"""{{json.dumps(payload)}}"""\n'
            '    c = hmac.new(key, msg.encode(), hashlib.sha256).hexdigest()\n'
            '    return a, b, c\n'
        )
        self.assertEqual(scan(py_clean_triple, "py"), [])

    def test_general_js_literal_fallbacks_outside_process_env(self) -> None:
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        secret_cases = (
            'const webhookSecret = config.secret || "";',
            'const signingKey = config?.secret ?? "dev";',
            'const webhookSecret = config["secret"] || \'\';',
            'const webhookSecret = getSecret() ?? `dev`;',
            'const webhookSecret = config.secret || ("dev");',
            'const webhookSecret = Buffer.from(config.secret || "", "utf8");',
            'const webhookSecret = String(config.secret ?? "dev");',
            'const webhookSecret = `${config.secret || "dev"}`;',
            'const webhookSecret = getSecret(env || "prod") || "dev";',
            'const webhookSecret = getSecret<string>(env || "prod") || "dev";',
            'const webhookSecret = "" || "dev";',
            'const webhookSecret = 0 || "dev";',
            'const webhookSecret = false || "dev";',
            'const webhookSecret = a && "fixed" || "dev";',
            'const webhookSecret = a && {b: 1} || "dev";',
            'const webhookSecret = (() => config.secret)() || "dev";',
            'const webhookSecret = () => config.secret || "dev";',
            'function verify(body, webhookSecret = getSecret() ?? "dev") { return body; }',
        )
        for code in secret_cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')],
                                 [(1, 'empty-or-default-secret')])
        hmac_cases = (
            'const expected = createHmac("sha256", config.key || "").update(body).digest("hex");',
            'const expected = createHmac("sha256", getKey() ?? "dev").update(body).digest("hex");',
            'function verify(body, key = getSecret() ?? "dev") { return createHmac("sha256", key).update(body).digest("hex"); }',
        )
        for code in hmac_cases:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule, f.detail) for f in scan(code, 'js')],
                                 [(1, 'empty-or-default-secret', fallback)])
        stored = (
            'const key = config.key ?? "dev";\n'
            'createHmac("sha256", key).update(body).digest("hex");\n'
        )
        self.assertEqual([(f.line, f.rule, f.detail) for f in scan(stored, 'js')],
                         [(2, 'empty-or-default-secret', fallback)])
        clean_cases = (
            'const webhookSecret = config.secret || loadFallback();',
            'const webhookSecret = getSecret() ?? `${loadFallback()}`;',
            'const webhookSecret = process.env[envName || "WEBHOOK_SECRET"];',
            'const webhookSecret = config[keyName ?? "secret"];',
            'const webhookSecret = readFileSync(secretPath || "/run/secrets/webhook", "utf8");',
            'const webhookSecret = getSecret(env || "prod");',
            'const webhookSecret = getSecret<string>(env || "prod");',
            'const webhookSecret = client.getSecret<Record<string, string>>(env || "prod");',
            'const webhookSecret = getSecret<{ env: string; region: string }>(env || "prod");',
            'const webhookSecret = getSecret<(x: string) => string>(env || "prod");',
            'const webhookSecret = getSecret?.<string>(env || "prod");',
            'const webhookSecret = "config.secret || \'dev\'";',
            'const webhookSecret = `config.secret || "dev"`;',
            'const webhookSecret = {a: 1} || "";',
            'const webhookSecret = [1] || "dev";',
            'const webhookSecret = "fixed" || "dev";',
            'const webhookSecret = ("fixed") || "dev";',
            'const webhookSecret = `fixed` || "dev";',
            'const webhookSecret = 1 || "dev";',
            'const webhookSecret = 1n || "dev";',
            'const webhookSecret = true || "dev";',
            'const webhookSecret = false ?? "dev";',
            'const webhookSecret = 0 ?? "dev";',
            'const webhookSecret = NaN ?? "dev";',
            'const webhookSecret = /secret/i || "dev";',
            'const webhookSecret = /foo||"bar"/;',
            'const webhookSecret = function() { return "x"; } || "dev";',
            'const webhookSecret = function({a}) { return a; } || "dev";',
            'const webhookSecret = (() => "x") || "dev";',
            'const expected = createHmac("sha256", true || "dev").update(body).digest("hex");',
            'const expected = createHmac("sha256", "fixed" || "dev").update(body).digest("hex");',
        )
        for code in clean_cases:
            with self.subTest(clean=code):
                self.assertEqual(scan(code, 'js'), [])

    def test_typescript_assertions_on_minted_operands(self) -> None:
        self_minted = 'self-minted-signature'
        hits = (
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'const right = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left as Buffer, right as Buffer);\n',
                3,
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'const right = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left satisfies Uint8Array, right as unknown as Uint8Array);\n',
                3,
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'const right = left as Buffer | Uint8Array;\n'
                'crypto.timingSafeEqual(Buffer.from(left as string, "hex"), Buffer.from(right satisfies string, "hex"));\n',
                3,
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'const right = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left as Uint8Array<ArrayBuffer>, right as { byteLength: number });\n',
                3,
            ),
            (
                'this.left = createHmac("sha256", secret).update(body).digest();\n'
                'this.right = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(this.left! as Buffer, this.right satisfies Buffer);\n',
                3,
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest("hex");\n'
                'const right = (left as string).toLowerCase();\n'
                'crypto.timingSafeEqual(Buffer.from(left as string), Buffer.from(right as string));\n',
                3,
            ),
        )
        for code, line in hits:
            with self.subTest(code=code):
                self.assertEqual([(f.line, f.rule) for f in scan(code, 'js')],
                                 [(line, self_minted)])
        clean = (
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left as Buffer, sig as Buffer);\n'
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left as Buffer, (left as Buffer) || sig);\n'
            ),
            (
                'const left = createHmac("sha256", secret).update(body).digest();\n'
                'crypto.timingSafeEqual(left as Buffer, satisfies);\n'
            ),
            (
                'const expected = createHmac("sha256", secret).update(body).digest("hex");\n'
                'const copy = expected as unknown as string in cache;\n'
                'crypto.timingSafeEqual(copy, expected);\n'
            ),
            (
                'const expected = createHmac("sha256", secret).update(body).digest();\n'
                'const ok = expected as unknown instanceof Buffer;\n'
                'crypto.timingSafeEqual(ok, expected);\n'
            ),
        )
        for code in clean:
            with self.subTest(clean=code):
                self.assertEqual(scan(code, 'js'), [])

    def test_dotted_property_fallback_provenance(self) -> None:
        fallback = 'HMAC key falls back to a literal value when no secret is configured'
        empty = 'HMAC key is set to an empty string'
        js_hits = (
            (
                'this.key = process.env.WEBHOOK_SECRET || "";\n'
                'createHmac("sha256", this.key).update(body).digest("hex");\n',
                2,
                fallback,
            ),
            (
                'this.key = "";\n'
                'createHmac("sha256", Buffer.from(this.key, "utf8")).update(body).digest("hex");\n',
                2,
                empty,
            ),
            (
                'this.key = process.env.WEBHOOK_SECRET;\n'
                'this.key ||= "dev";\n'
                'createHmac("sha256", this.key as string).update(body).digest("hex");\n',
                3,
                fallback,
            ),
            (
                'this.key = process.env.WEBHOOK_SECRET || "";\n'
                'if (prod) {\n'
                '  this.key = strictKey;\n'
                '}\n'
                'createHmac("sha256", this.key).update(body).digest("hex");\n',
                5,
                fallback,
            ),
            (
                'this.key = process.env.WEBHOOK_SECRET || "";\n'
                'const copy = this.key;\n'
                'createHmac("sha256", copy).update(body).digest("hex");\n',
                3,
                fallback,
            ),
            (
                'this.key = process.env.WEBHOOK_SECRET || "";\n'
                'this.key = this.key.trim();\n'
                'createHmac("sha256", this.key).update(body).digest("hex");\n',
                3,
                fallback,
            ),
        )
        for code, line, detail in js_hits:
            with self.subTest(js=code):
                self.assertEqual([(f.line, f.rule, f.detail) for f in scan(code, 'js')],
                                 [(line, 'empty-or-default-secret', detail)])
        py_hits = (
            (
                'def verify(self, body):\n'
                '    self.key = os.getenv("WEBHOOK_SECRET", "")\n'
                '    return hmac.new(self.key.encode("utf-8"), body, hashlib.sha256).hexdigest()\n',
                3,
                fallback,
            ),
            (
                'def verify(self, body):\n'
                '    self.key = os.getenv("WEBHOOK_SECRET", "")\n'
                '    if prod:\n'
                '        self.key = load_secret()\n'
                '    return hmac.new(bytes(self.key, "utf-8"), body, hashlib.sha256).hexdigest()\n',
                5,
                fallback,
            ),
            (
                'def verify(self, body):\n'
                '    self.key = os.getenv("WEBHOOK_SECRET", "")\n'
                '    self.key = self.key.strip()\n'
                '    return hmac.new(self.key.encode(), body, hashlib.sha256).hexdigest()\n',
                4,
                fallback,
            ),
        )
        for code, line, detail in py_hits:
            with self.subTest(py=code):
                self.assertEqual([(f.line, f.rule, f.detail) for f in scan(code, 'py')],
                                 [(line, 'empty-or-default-secret', detail)])
        js_cleared = (
            'this.key = process.env.WEBHOOK_SECRET || "";\n'
            'this.key = strictKey;\n'
            'createHmac("sha256", this.key).update(body).digest("hex");\n'
        )
        self.assertEqual(scan(js_cleared, 'js'), [])
        py_cleared = (
            'def verify(self, body):\n'
            '    self.key = os.getenv("WEBHOOK_SECRET", "")\n'
            '    self.key = load_secret()\n'
            '    return hmac.new(self.key.encode(), body, hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(scan(py_cleared, 'py'), [])
        py_ann_cleared = (
            'def verify(self, body):\n'
            '    self.key = os.getenv("WEBHOOK_SECRET", "")\n'
            '    self.key: str = load_secret()\n'
            '    return hmac.new(self.key.encode(), body, hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(scan(py_ann_cleared, 'py'), [])
        root_cleared = (
            'cfg.key = os.getenv("WEBHOOK_SECRET", "")\n'
            'cfg = load_config()\n'
            'hmac.new(cfg.key.encode(), body, hashlib.sha256)\n'
        )
        self.assertEqual(scan(root_cleared, 'py'), [])
        dotted_parent_cleared_js = (
            'this.cfg.key = process.env.WEBHOOK_SECRET || "";\n'
            'this.cfg = loadConfig();\n'
            'createHmac("sha256", this.cfg.key).update(body).digest("hex");\n'
        )
        self.assertEqual(scan(dotted_parent_cleared_js, 'js'), [])
        dotted_parent_cleared_py = (
            'def verify(self, body):\n'
            '    self.cfg.key = os.getenv("WEBHOOK_SECRET", "")\n'
            '    self.cfg = load_config()\n'
            '    return hmac.new(self.cfg.key.encode(), body, hashlib.sha256).hexdigest()\n'
        )
        self.assertEqual(scan(dotted_parent_cleared_py, 'py'), [])
