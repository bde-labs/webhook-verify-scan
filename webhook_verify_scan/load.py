from typing import Callable, Optional

LIMIT = 1048576


class InputError(Exception):
    pass


def default_read(path: str, size: int) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(size)


def read_source(path: str, read_bytes: Optional[Callable[[str, int], bytes]] = None) -> str:
    reader = read_bytes if read_bytes is not None else default_read
    try:
        data = reader(path, LIMIT + 1)
    except OSError:
        raise InputError("cannot read input")
    if len(data) > LIMIT:
        raise InputError("input is too large")
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise InputError("input is not valid UTF-8")
    if text == "":
        raise InputError("input is empty")
    return text
