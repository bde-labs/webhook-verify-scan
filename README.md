# webhook-verify-scan

This offline pattern scanner flags four known webhook signature mistakes: a signature made by the handler itself, an empty or default secret, a plain `==` comparison of signatures, and a re-serialized body. It reads source as text and never runs it. Findings are not proof that a handler is secure.

From this directory, run:

```sh
python3 -B -m webhook_verify_scan.cli FILE
```

Exit code 0 means no findings, 1 means findings, and 2 means invalid arguments or input. Python, JavaScript and TypeScript files are supported. Ruby, Rust and other languages are not supported.

A handler with no verification at all is not detected from one file. Verification in another file or shared middleware is not resolved. Calls must fit on one line to be read. Lines over 2000 characters are skipped, and at most 8 calls per line are examined. Comments inside code lines, docstrings and multi-line strings are not understood. `verify(` calls and `request.body` after JSON parsing are not modeled. The name test includes `webhook`, so a non-secret such as a webhook URL with a literal default is flagged. A hard-coded non-empty secret is not covered.

An `update(...)` call counts for the re-serialized body rule only when its object is an HMAC or hash: a chained `createHmac(...)`, `createHash(...)`, `hmac.new(...)` or `hashlib.*(...)` call, a name assigned from one of these in the same function, or a hash-like name such as `h`, `mac`, `hmac` or `hasher`. JavaScript functions, arrow functions, and one-line class or object method headers such as `handle(req) {` each start a new scope; a body brace may also start the next line. A nested callback scope ends when its body braces close, and later lines return to the enclosing function. A signing call written directly inside a verifier call, such as `constructEvent(p, generateTestHeaderString(...), s)`, counts as a self-minted signature. A name assigned from a re-serialized body, such as `encoded = text.encode()`, is also a re-serialized body. A `hashlib.*(...)` constructor given a re-serialized body, such as `hashlib.sha256(secret + json.dumps(payload).encode())`, counts too. A name assigned only from a minted signature, such as `supplied = made`, is also minted. An empty secret may be a plain, prefixed (`b""`, `r''`) or triple-quoted Python string, or an empty JavaScript template literal. Comparison operators inside the literal text of quoted strings are ignored. Comparisons inside Python f-string `{...}` fields and JavaScript template `${...}` fields still run, so they are still checked; escaped `{{...}}` in an f-string is literal text. A simple one-statement reassignment directly in a function body clears earlier provenance in Python and JavaScript; assignments inside a branch, or that read the old value, do not.

The samples are synthetic only, using made-up `SHOP_*` names and placeholder secrets, with no real app, advisory or SDK code. The tool was written from the Goal's plain statement of the patterns, with no code copied from any advisory, SDK or app.
