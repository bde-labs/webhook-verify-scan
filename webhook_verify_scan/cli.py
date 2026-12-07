import sys
from typing import Callable, List, Optional, TextIO

from webhook_verify_scan.load import InputError, read_source
from webhook_verify_scan.report import render
from webhook_verify_scan.scan import language, scan


def main(
    argv: List[str],
    stdout: TextIO,
    stderr: TextIO,
    read_bytes: Optional[Callable[[str, int], bytes]] = None,
) -> int:
    for arg in argv:
        if arg.startswith("-"):
            stderr.write("error: unknown option\n")
            return 2
    if len(argv) != 1:
        stderr.write("error: expected one FILE argument\n")
        return 2
    path = argv[0]
    lang = language(path)
    if lang is None:
        stderr.write("error: unsupported file type\n")
        return 2
    try:
        text = read_source(path, read_bytes)
    except InputError as exc:
        stderr.write("error: %s\n" % exc)
        return 2
    out, code = render(path, scan(text, lang))
    stdout.write(out)
    return code


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
