# webhook-verify-scan

This offline pattern scanner flags four known webhook signature mistakes: a signature made by the handler itself, an empty or default secret, a plain `==` comparison of signatures, and a re-serialized body. It reads source as text and never runs it. Findings are not proof that a handler is secure.

From this directory, run:

```sh
python3 -B -m webhook_verify_scan.cli FILE
```

Exit code 0 means no findings, 1 means findings, and 2 means invalid arguments or input. Python, JavaScript and TypeScript files are supported. Ruby, Rust and other languages are not supported.

A handler with no verification at all is not detected from one file. Verification in another file or shared middleware is not resolved. Calls must fit on one line to be read. Lines over 2000 characters are skipped, and at most 8 calls per line are examined. Comments inside code lines, docstrings and multi-line strings are not understood. `verify(` calls and `request.body` after JSON parsing are not modeled. The name test includes `webhook`, so a non-secret such as a webhook URL with a literal default is flagged. A hard-coded non-empty secret is not covered.

The samples are synthetic only, using made-up `SHOP_*` names and placeholder secrets, with no real app, advisory or SDK code. The tool was written from the Goal's plain statement of the patterns, with no code copied from any advisory, SDK or app.
