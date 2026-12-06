import ast
import itertools
import re
import warnings
from typing import Callable, Dict, List, NamedTuple, Optional, Set, Tuple

RULES = ["self-minted-signature", "empty-or-default-secret", "plain-compare", "reserialized-body"]
IDENT = r"[A-Za-z_$][A-Za-z0-9_$]*"
DOTTED_IDENT = r"(?:" + IDENT + r"\.)*" + IDENT
STRING = r"(?:\"[^\"]*\"|'[^']*'|`[^`]*`)"
QUOTED = re.compile(
    r'''"""(?:\\[\s\S]|""(?!")|"(?!")|[^"\\])*"""'''
    r"""|'''(?:\\[\s\S]|''(?!')|'(?!')|[^'\\])*'''"""
    r'''|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`'''
)


def _string_delim(lit: str) -> int:
    if len(lit) >= 6 and lit[:3] in ('"""', "'''") and lit.endswith(lit[:3]):
        return 3
    return 1


class Finding(NamedTuple):
    line: int
    rule: str
    detail: str


FUNC_PY = re.compile(r"\A\s*(?:async\s+)?def\s")
FUNC_JS = re.compile(r"\bfunction\b|=>")
# Class and object-literal methods: `name(...) {` on one line, or `name(...)`
# with the body `{` at the start of the next line. Control-flow keywords share
# this shape, so they are excluded.
METHOD_JS_HEAD = (
    r"\A\s*(?:(?:static|async|get|set|public|private|protected|override|readonly)\s+)*\*?\s*"
    r"(?:(?!(?:if|for|while|switch|catch|with|return|function)\b)" + IDENT
    # Private (#verify), quoted ("verify") and computed (["verify"], [KEY])
    # method names.
    + r"|#" + IDENT
    + r"|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\[[^\[\]]*\])"
    + r"\s*(?:<[^>]*>)?\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*(?::[^{=]*)?"
)
METHOD_JS = re.compile(METHOD_JS_HEAD + r"\{\s*\Z")
METHOD_JS_NEXT_BRACE = re.compile(METHOD_JS_HEAD + r"\Z")
# The code before a `{` that opens a class body or an object literal.
CLASS_HEAD = re.compile(r"\bclass\b[^{};]*\Z")
OBJECT_OPENER = re.compile(r"(?:[=(,:\[?]|&&|\|\||\?\?|\b(?:return|default|yield|await))\s*\Z")
JS_CONTROL = re.compile(r"\A\s*(?:\}\s*)?(?:if|else|for|while|do|switch|case|default|try|catch|finally|with)\b")
# Constructors whose result is an HMAC or hash object with an update() method.
HASHER = re.compile(r"(?:\bcreateHmac|\bcreateHash|\bhmac\.new|\bhmac\.HMAC|\bHMAC|\bhashlib\." + IDENT + r")\s*\(")
HASHER_NAME = re.compile(r"(?i)\A(?:h|mac|hasher|digest|signer|.*hmac.*|.*hash.*)\Z")
# "export" or TypeScript class-field modifiers may lead a declaration.
TS_FIELD_MOD = r"(?:(?:public|private|protected|static|readonly|override|accessor|declare)\s+)*"
DECL = r"(?:export\s+)?(?:(?:const|let|var)\s+|" + TS_FIELD_MOD + r")"
ASSIGN = re.compile(r"\A\s*" + DECL + r"(" + IDENT + r")\s*(?:[?!]?\s*:[^=]*)?=(?![=>])\s*(.*)\Z")
# `||=` and `??=` assign a fallback. A plain `=` stays the other alternative.
ASSIGN_DOTTED = re.compile(
    r"\A\s*" + DECL + r"((?:" + IDENT + r"\.)*" + IDENT + r")"
    r"(?:\s*(?:[?!]?\s*:[^=]*)?=(?![=>])|\s*(?:\|\||\?\?)=)\s*(.*)\Z"
)
# One bare or dotted target in `a = self.b = value`. `==` and `=>` are not assignments.
_CHAIN_ONE = re.compile(
    r"((?:" + IDENT + r"\.)*" + IDENT + r")\s*(?:[?!]?\s*:[^=]*)?=(?![=>])\s*"
)
SIGN = re.compile(
    r"(?:\bgenerateTestHeaderString|\bgenerate_test_header_string|\bcreateHmac|\bhmac\.new|\bhmac\.HMAC|\bHMAC|\.hexdigest|\.digest)\s*\("
)
RESERIALIZE = re.compile(r"\bJSON\.stringify\s*\(|\bjson\.dumps\s*\(")
# Typed-array constructors copy signature bytes. Uint8Array.from(made) is
# still made, the same way Buffer.from(made) is. Only that constructor
# receiver is ignored. A local binding of the same name stays a value.
TYPED_ARRAYS = {
    "Int8Array", "Uint8Array", "Uint8ClampedArray",
    "Int16Array", "Uint16Array",
    "Int32Array", "Uint32Array",
    "Float32Array", "Float64Array",
    "BigInt64Array", "BigUint64Array",
}
_TYPED_ARRAY_FROM = re.compile(
    r"(?<![\w$.])("
    + "|".join(sorted(TYPED_ARRAYS, key=len, reverse=True))
    + r")(\s*\.\s*from\s*(?=\())"
)
IGNORE = {"Buffer", "from", "str", "bytes", "bytearray", "encode", "decode", "utf8"}
VERIFY_CALL = re.compile(
    r"\b(constructEventAsync|constructEvent|construct_event|compare_digest|timingSafeEqual)\s*\("
)
BODY_CALL = re.compile(
    r"(?:\b(constructEventAsync|constructEvent|construct_event)\s*\(|\.(update)\s*\(|\b(hmac\.new|hmac\.digest|HMAC)\s*\(|\b(hashlib\." + IDENT + r")\s*\()"
)
SECRET_NAME = re.compile(r"secret|signing|webhook", re.IGNORECASE)
# A Python string literal with an optional prefix, such as b"", r'dev' or f"x".
# An f-string counts only when it has no interpolation: f"{load()}" is a
# computed value, while f"dev" and f"{{x}}" are constant text.
PY_LITERAL = (
    r"(?:(?i:[rub]|br|rb)?(?:\"[^\"]*\"|'[^']*')"
    r"|(?i:f|fr|rf)(?:\"(?:[^\"{]|\{\{)*\"|'(?:[^'{]|\{\{)*'))"
)
# A JavaScript literal. A template counts only with no ${...} interpolation:
# `dev` is constant text, while `${loadSecret()}` is a computed value.
JS_CONST_LITERAL = (
    r"(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\$]|\$(?!\{))*`)"
)
JS_FALLBACK = re.compile(
    r"(?:\|\||\?\?)(?!=)\s*(?:" + JS_CONST_LITERAL + r"|\(\s*" + JS_CONST_LITERAL + r"\s*\))"
)
FALLBACKS = [
    # The literal fallback may be positional or the default= keyword, and may
    # carry a string prefix (b"", r"dev", or an f-string with no {field}).
    re.compile(r"(?:\bgetenv|\benviron\.get)\s*\(\s*[^,()]*,\s*(?:default\s*=\s*)?" + PY_LITERAL + r"\s*\)"),
    JS_FALLBACK,
    re.compile(r"\bor\s+" + PY_LITERAL),
]
# Empty strings: plain, Python prefixed (b"", r'', f"") and triple-quoted, or a
# JavaScript empty template literal.
EMPTY_LITERAL = re.compile(
    r"\A(?:(?i:[rubf]|br|rb|fr|rf)?(?:\"\"\"\"\"\"|''''''|\"\"|'')|``)\s*;?\s*\Z"
)
# A one-line JavaScript destructuring declaration, such as
# `const { WEBHOOK_SECRET = "" } = process.env;`. Group 1 holds the bindings.
DESTRUCTURE = re.compile(r"\A\s*" + r"(?:export\s+)?(?:const|let|var)\s*\{(.*)\}\s*(?::[^=]*)?=(?![=>])")
# One binding: `KEY = default` or `KEY: alias = default`.
# A template default that contains ${...} is not a literal.
DESTRUCTURE_DEFAULT = re.compile(
    r"\A\s*(?:\.\.\.)?(" + IDENT + r"|" + STRING + r")\s*(?::\s*(" + IDENT + r"))?\s*=\s*("
    + JS_CONST_LITERAL + r")\s*\Z"
)
# Methods that return the signature text (case or surrounding space changed).
# Boolean and metadata methods, such as isascii() or includes(), do not.
VALUE_METHODS = frozenset({
    "lower", "upper", "casefold", "strip", "lstrip", "rstrip", "capitalize", "swapcase",
    "toLowerCase", "toUpperCase", "toLocaleLowerCase", "toLocaleUpperCase",
    "trim", "trimStart", "trimEnd", "trimLeft", "trimRight", "normalize",
    "encode", "decode", "hex",
})
# Methods that return a boolean or an index, not the signature text.
# replace, slice and removeprefix still return signature text, so they are absent.
# localeCompare returns the comparison itself, so it stays a plain compare.
# charCodeAt and codePointAt return character codes, so they stay signature data.
NON_DATA_METHODS = frozenset({
    "isascii", "isalnum", "isalpha", "isdecimal", "isdigit", "isidentifier",
    "islower", "isnumeric", "isprintable", "isspace", "istitle", "isupper",
    "startswith", "endswith",
    "includes", "startsWith", "endsWith", "indexOf", "lastIndexOf",
})
COMPARE = re.compile(r"===|!==|==|!=")
# Buffer.byteLength(signature) is the Node length guard used before
# timingSafeEqual. It is not a plain signature compare.
LENGTH = re.compile(r"\.length\b|\blen\(|\bbyteLength\s*\(")
# An empty string may carry a Python prefix (b"", rb'', f""); it is still a
# fixed empty value, not signature data.
PLAIN_LITERAL = re.compile(
    r"\A(?:None|null|undefined|true|false|True|False|[0-9]+"
    r"|(?:[rRbBuU]?[fF][rRbB]?|[rR][bB]?|[bB][rR]?|[uU])?(?:\"\"|''))\Z"
)
OPERAND_STOP = set(" \t\r\n\f\v=!<>&|,;{}")
MAX_LINE = 2000
MAX_CALLS = 8


def language(path: str) -> Optional[str]:
    lower = path.lower()
    if lower.endswith(".py"):
        return "py"
    # Longer suffixes come first. `.mts` and `.cts` also end in `.ts`, and
    # `.tsx` does not, so each TypeScript suffix is named on its own.
    for ext in (".tsx", ".mts", ".cts", ".mjs", ".cjs", ".js", ".ts"):
        if lower.endswith(ext):
            return "js"
    return None


def code_lines(text: str, lang: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    # A JavaScript block comment that begins a line can cover later lines
    # whose text does not start with "*".
    in_block = False
    jsx_stack: List[Tuple[str, object]] = []
    closing_tags = _jsx_closing_offsets(text) if lang == "js" else {}
    line_offset = 0
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw[:-1] if raw.endswith("\r") else raw
        col_offset = 0
        if len(line) > MAX_LINE:
            if lang == "js":
                if in_block:
                    close = line.find("*/")
                    if close >= 0:
                        in_block = False
                        col_offset = close + 2
                        _, in_block = _js_lex_line(
                            line[col_offset:], jsx_stack, closing_tags, line_offset + col_offset
                        )
                else:
                    _, in_block = _js_lex_line(line, jsx_stack, closing_tags, line_offset)
            line_offset += len(raw) + 1
            continue
        if lang == "js" and in_block:
            close = line.find("*/")
            if close < 0:
                line_offset += len(raw) + 1
                continue
            in_block = False
            col_offset += close + 2
            line = line[close + 2:]
        if lang == "js":
            # A block comment may open and close on one line. Code after `*/`
            # still runs, including `/* note */ const expected = ...`.
            # Inside JSX text, `/*` is ordinary text, not a comment opener.
            while not jsx_stack or jsx_stack[-1][0] != "jsx":
                stripped = line.strip()
                if not stripped.startswith("/*"):
                    break
                close = line.find("*/")
                if close < 0:
                    in_block = True
                    line = ""
                    break
                col_offset += close + 2
                line = line[close + 2:]
            # A block comment may also open after code and run onto later
            # lines. This line keeps its code; js_code_only drops the tail.
            if not in_block and (jsx_stack or not line.strip().startswith("*")):
                _, in_block = _js_lex_line(
                    line, jsx_stack, closing_tags, line_offset + col_offset
                )
        line_offset += len(raw) + 1
        stripped = line.strip()
        if stripped == "" or len(line) > MAX_LINE:
            continue
        if lang == "py" and stripped.startswith("#"):
            continue
        if lang == "js" and (stripped.startswith("//") or stripped.startswith("*")):
            continue
        out.append((number, line))
    return out


def split_scopes(lines: List[Tuple[int, str]], lang: str) -> List[List[Tuple[int, str]]]:
    return [scope for scope, _, _, _ in split_headed_scopes(lines, lang) if scope]


def split_headed_scopes(
        lines: List[Tuple[int, str]], lang: str
) -> List[Tuple[List[Tuple[int, str]], bool, Optional[int], int]]:
    """Scopes with a headed flag, the parent scope index, and the parent
    line count at the moment this scope starts.

    The parent count marks where the nested function starts in the enclosing
    scope, for multi-line header joining and declaration-time provenance.
    """
    if lang == 'py':
        scopes: List[List[Tuple[int, str]]] = [[]]
        # headed, parent index, parent line count at entry
        meta: List[Tuple[bool, Optional[int], int]] = [(False, None, 0)]
        stack: List[Tuple[int, int]] = [(-1, 0)]
        depth = 0
        continued = False
        for item in lines:
            line = item[1]
            indent = len(line.expandtabs(8)) - len(line.expandtabs(8).lstrip())
            in_continuation = depth > 0 or continued
            while not in_continuation and len(stack) > 1 and indent <= stack[-1][0]:
                stack.pop()
            if not in_continuation and FUNC_PY.search(line):
                parent = stack[-1][1]
                scopes.append([])
                meta.append((True, parent, len(scopes[parent])))
                stack.append((indent, len(scopes) - 1))
            scopes[stack[-1][1]].append(item)
            bare = QUOTED.sub('', line).split('#', 1)[0]
            for char in bare:
                if char in '([{':
                    depth += 1
                elif char in ')]}':
                    depth = max(0, depth - 1)
            continued = bare.rstrip().endswith('\\')
        return [(scopes[i], meta[i][0], meta[i][1], meta[i][2]) for i in range(len(scopes))]
    # JavaScript: a function starts a nested scope. The scope ends when its
    # body braces close, and later lines return to the enclosing scope.
    scopes = [[]]
    meta = [(False, None, 0)]
    open_stack: List[List] = [[-1, True, scopes[0], 0]]  # [entry depth, body opened, lines, index]
    depth = 0
    for index, item in enumerate(lines):
        line = item[1]
        delta = brace_delta(line)
        following_line = lines[index + 1][1] if index + 1 < len(lines) else None
        if js_scope_start(line, following_line, lambda: js_member_context(lines, index)):
            # Leading closes, as in `}, function (err) {`, end the scope before.
            lead = js_leading_closes(line)
            depth -= lead
            close_js_scopes(open_stack, depth)
            parent = open_stack[-1][3]
            scope = [item]
            scopes.append(scope)
            meta.append((True, parent, len(scopes[parent])))
            open_stack.append([depth, False, scope, len(scopes) - 1])
            depth += delta + lead
        else:
            open_stack[-1][2].append(item)
            depth += delta
        top = open_stack[-1]
        if depth > top[0]:
            top[1] = True
        elif not top[1] and len(open_stack) > 1 and top[2][0] is item:
            # A header with no body brace on this line: the body brace may
            # start the next line; otherwise it is a one-line callback.
            # An unclosed "(" is a parameter list that continues, so the
            # following lines stay in this function.
            following = lines[index + 1][1].lstrip() if index + 1 < len(lines) else ''
            if not following.startswith('{') and not _js_header_parens_open(line):
                open_stack.pop()
            continue
        close_js_scopes(open_stack, depth)
    return [(scopes[i], meta[i][0], meta[i][1], meta[i][2]) for i in range(len(scopes))]


REGEX_BEFORE = set("(,=:[!&|?{};+-*%~^<>")
REGEX_KEYWORDS = re.compile(
    r"(?:\b(?:return|typeof|case|do|else|in|of|new|delete|void|throw|yield|await))\Z"
)
# A slash after these headers starts a statement, so it can be a regex.
# `foo()` is a call, and the slash after it is division.
REGEX_CONTROL = re.compile(r"(?:^|[^A-Za-z0-9_$.])(?:if|while|for|with)\Z")


def js_regex_end(line: str, start: int) -> Optional[int]:
    """End index (after flags) of a regex literal starting at line[start] == '/'."""
    i = start + 1
    in_class = False
    while i < len(line):
        ch = line[i]
        if ch == "\\":
            i += 2
            continue
        if in_class:
            in_class = ch != "]"
        elif ch == "[":
            in_class = True
        elif ch == "/":
            if i == start + 1:
                return None  # "//" is a comment, not an empty regex.
            i += 1
            while i < len(line) and (line[i].isalpha()):
                i += 1
            return i
        i += 1
    return None


def _js_regex_can_start(before: str) -> bool:
    """True when a slash after `before` can open a regex literal.

    A keyword that is the last property of a member (`obj.in`) is not the
    `in` operator. A slash after `if (enabled)` starts a statement. A slash
    after `foo(enabled)` is division.
    """
    if not before:
        return True
    if before[-1] in REGEX_BEFORE:
        return True
    match = REGEX_KEYWORDS.search(before)
    if match and not before[:match.start()].rstrip().endswith("."):
        return True
    if before[-1] != ")":
        return False
    depth = 0
    for i in range(len(before) - 1, -1, -1):
        ch = before[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return REGEX_CONTROL.search(before[:i].rstrip()) is not None
    return False


def mask_js_regex(text: str) -> str:
    """Blank JavaScript regex literals. The result keeps the same length.

    `/signature==expected/` is data, not a comparison. Operators inside a
    template interpolation stay, because those expressions run.
    """
    out: List[str] = []
    i = 0
    while i < len(text):
        if text[i] == "/":
            before = "".join(out).rstrip()
            if _js_regex_can_start(before):
                end = js_regex_end(text, i)
                if end is not None:
                    out.append(" " * (end - i))
                    i = end
                    continue
        out.append(text[i])
        i += 1
    return "".join(out)


_JSX_TAG_NAME = re.compile(
    r"[A-Za-z_$][A-Za-z0-9_$-]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*(?::[A-Za-z_$][A-Za-z0-9_$-]*)?"
)
_JSX_CLOSE_TAG = re.compile(
    r"</\s*([A-Za-z_$][A-Za-z0-9_$-]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*(?::[A-Za-z_$][A-Za-z0-9_$-]*)?)?\s*>"
)
_JSX_DEFAULT = re.compile(r"\bdefault\Z")


def _jsx_closing_offsets(text: str) -> Dict[str, int]:
    """Last offset of each JSX closing tag `</Name>` or `</>` in `text`."""
    if "</" not in text:
        return {}
    offsets: Dict[str, int] = {}
    for match in _JSX_CLOSE_TAG.finditer(text):
        offsets[match.group(1) or ""] = match.start()
    return offsets


def _jsx_can_start(before: str) -> bool:
    if _js_regex_can_start(before):
        return True
    match = _JSX_DEFAULT.search(before)
    return bool(match and not before[:match.start()].rstrip().endswith("."))


def _skip_angle_group(line: str, start: int) -> int:
    """Advance past a balanced `<...>` TypeScript generic argument list on one line."""
    depth = 0
    i = start
    while i < len(line):
        ch = line[i]
        if ch in "\"'`":
            q = QUOTED.match(line, i)
            if not q:
                return start
            i = q.end()
            continue
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return start


def js_code_only(line: str) -> str:
    """Drop JavaScript strings, template literals, regex literals, JSX text and comments.

    Braces inside these are text, not blocks, so they must not change the
    scope depth.
    """
    return _js_lex(line)[0]


def js_opens_block_comment(line: str) -> bool:
    """True when a `/*` in code on this line has no `*/` on the same line.

    A `/*` inside a string, template literal, regex, JSX text or `//` comment
    does not count. The comment then covers the following lines until `*/`.
    """
    return _js_lex(line)[1]


def _js_lex(line: str) -> Tuple[str, bool]:
    return _js_lex_line(line, [], _jsx_closing_offsets(line), 0)


def _js_lex_line(
    line: str,
    jsx_stack: List[Tuple[str, object]],
    closing_tags: Dict[str, int],
    line_offset: int,
) -> Tuple[str, bool]:
    out: List[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        mode = jsx_stack[-1][0] if jsx_stack else "js"
        if mode == "jsx":
            expected = str(jsx_stack[-1][1])
            if line.startswith("</", i):
                close_tag = _JSX_CLOSE_TAG.match(line, i)
                if close_tag and (close_tag.group(1) or "") == expected:
                    jsx_stack.pop()
                    if not jsx_stack or jsx_stack[-1][0] == "expr":
                        out.append("0")
                    i = close_tag.end()
                    continue
            if line.startswith("<>", i) and closing_tags.get("", -1) > line_offset + i:
                jsx_stack.append(("jsx", ""))
                i += 2
                continue
            if ch == "<":
                tag = _JSX_TAG_NAME.match(line, i + 1)
                if tag:
                    after = tag.end()
                    if after < len(line) and line[after] == "<":
                        after = _skip_angle_group(line, after)
                    if after == len(line) or line[after] in " \t/>":
                        jsx_stack.append(("tag", tag.group(0)))
                        i = after
                        continue
            if ch == "{":
                jsx_stack.append(("expr", 1))
                out.append("{")
                i += 1
                continue
            i += 1
            continue
        if mode == "tag":
            tag_name = str(jsx_stack[-1][1])
            if ch in "\"'":
                end = line.find(ch, i + 1)
                if end < 0:
                    break
                i = end + 1
                continue
            if line.startswith("//", i):
                break
            if line.startswith("/*", i):
                close = line.find("*/", i + 2)
                if close < 0:
                    return "".join(out), True
                i = close + 2
                continue
            if ch == "{":
                jsx_stack.append(("expr", 1))
                out.append("{")
                i += 1
                continue
            if line.startswith("/>", i):
                jsx_stack.pop()
                if not jsx_stack or jsx_stack[-1][0] == "expr":
                    out.append("0")
                i += 2
                continue
            if ch == ">":
                jsx_stack.pop()
                if closing_tags.get(tag_name, -1) > line_offset + i:
                    jsx_stack.append(("jsx", tag_name))
                elif not jsx_stack or jsx_stack[-1][0] == "expr":
                    out.append("0")
                i += 1
                continue
            if ch == ";":
                jsx_stack.pop()
                continue
            i += 1
            continue
        if ch in "\"'`":
            q = QUOTED.match(line, i)
            if not q:
                break  # An unterminated string runs to the end of the line.
            out.append("0")  # A value, so a later "/" reads as division.
            i = q.end()
            continue
        if line.startswith("//", i):
            break
        if line.startswith("/*", i):
            close = line.find("*/", i + 2)
            if close < 0:
                return "".join(out), True
            i = close + 2
            continue
        if ch == "/":
            before = "".join(out).rstrip()
            if _js_regex_can_start(before):
                end = js_regex_end(line, i)
                if end is not None:
                    out.append("0")
                    i = end
                    continue
        if ch == "{" and jsx_stack:
            jsx_stack[-1] = ("expr", int(jsx_stack[-1][1]) + 1)
            out.append("{")
            i += 1
            continue
        if ch == "}" and jsx_stack:
            depth = int(jsx_stack[-1][1]) - 1
            if depth == 0:
                jsx_stack.pop()
            else:
                jsx_stack[-1] = ("expr", depth)
            out.append("}")
            i += 1
            continue
        if ch == "<" and closing_tags:
            before = "".join(out).rstrip()
            if _jsx_can_start(before):
                if line.startswith("<>", i) and closing_tags.get("", -1) > line_offset + i:
                    jsx_stack.append(("jsx", ""))
                    i += 2
                    continue
                tag = _JSX_TAG_NAME.match(line, i + 1)
                if tag and closing_tags.get(tag.group(0), -1) > line_offset + i:
                    after = tag.end()
                    if after < len(line) and line[after] == "<":
                        after = _skip_angle_group(line, after)
                    if after == len(line) or line[after] in " \t/>":
                        jsx_stack.append(("tag", tag.group(0)))
                        i = after
                        continue
        out.append(ch)
        i += 1
    return "".join(out), False


def js_leading_closes(line: str) -> int:
    bare = js_code_only(line)
    prefix = re.match(r"\A[\s)\],;}]*", bare)
    return prefix.group(0).count('}') if prefix else 0


def close_js_scopes(open_stack: List[List], depth: int) -> None:
    while len(open_stack) > 1 and open_stack[-1][1] and depth <= open_stack[-1][0]:
        open_stack.pop()


def js_scope_start(line: str, next_line: Optional[str] = None,
                   member_context: Callable[[], bool] = lambda: True) -> bool:
    """A function or method header. A method header without its body brace
    starts a scope only when the next line starts with `{` and the line sits
    directly in a class body or object literal. Elsewhere `name(...)` followed
    by a `{` line is a call statement and a plain block."""
    # `function` or `=>` inside a string, regex or comment is text, not a
    # function header.
    return bool(FUNC_JS.search(js_code_only(line)) or METHOD_JS.match(line) or (
        next_line is not None and next_line.lstrip().startswith('{')
        and METHOD_JS_NEXT_BRACE.match(line) and member_context()))


def js_member_context(lines: List[Tuple[int, str]], index: int) -> bool:
    """True when line `index` sits directly in a class body or object literal.

    Walk back to the innermost unclosed `{` and read the code before it: a
    class header opens a class body, and a value position (after `=`, `(`,
    `,`, `:`, `return` and similar) opens an object literal.
    """
    depth = 0
    for j in range(index - 1, -1, -1):
        bare = js_code_only(lines[j][1])
        for k in range(len(bare) - 1, -1, -1):
            if bare[k] == '}':
                depth += 1
            elif bare[k] == '{':
                if depth:
                    depth -= 1
                    continue
                before = bare[:k]
                m = j
                while not before.strip() and m > 0:
                    m -= 1
                    before = js_code_only(lines[m][1])
                before = before.rstrip()
                return bool(CLASS_HEAD.search(before) or OBJECT_OPENER.search(before))
    return False


def brace_delta(line: str) -> int:
    bare = js_code_only(line)
    return bare.count('{') - bare.count('}')


def _js_header_parens_open(line: str) -> bool:
    """True when this header still has an unclosed parameter list.

    `function verify(` continues on the next line. A finished list, as in
    `key => expr` or `function verify(body)`, does not.
    """
    bare = js_code_only(line)
    depth = 0
    saw = False
    for char in bare:
        if char == '(':
            depth += 1
            saw = True
        elif char == ')':
            depth -= 1
    return saw and depth > 0


def _paren_delta(text: str) -> int:
    """Net parenthesis change, with string literals ignored."""
    solid = solid_strings(text)
    delta = 0
    for char in solid:
        if char == '(':
            delta += 1
        elif char == ')':
            delta -= 1
    return delta


def matching_open(text: str, close_index: int) -> Optional[int]:
    depth = 0
    for i in range(close_index, -1, -1):
        if text[i] == ')':
            depth += 1
        elif text[i] == '(':
            depth -= 1
            if depth == 0:
                return i
    return None


def hash_receiver(prefix: str, hashers: Set[str]) -> bool:
    """Return True when the text before `.update(` is an HMAC or hash object."""
    for _ in range(MAX_CALLS):
        prefix = prefix.rstrip()
        if prefix.endswith(')'):
            # A chained call: createHmac(...).update(...) or x.update(a).update(b).
            start = matching_open(prefix, len(prefix) - 1)
            if start is None:
                return False
            callee = prefix[:start]
            if HASHER.search(callee[-80:] + '('):
                return True
            if callee.rstrip().endswith('.update'):
                prefix = callee.rstrip()[:-len('.update')]
                continue
            return False
        m = re.search(r"((?:" + IDENT + r"\.)*(" + IDENT + r"))\Z", prefix)
        if not m:
            return False
        name = m.group(2)
        return m.group(1) in hashers or name in hashers or bool(HASHER_NAME.match(name))
    return False


def unconditional_js_assignment(scope: List[Tuple[int, str]], index: int, base: int, depth: int) -> bool:
    """A one-statement assignment directly in the function body, not a branch."""
    line = scope[index][1]
    if depth != base or JS_CONTROL.match(line) or ';' in line.rstrip().rstrip(';'):
        return False
    if index > 0:
        previous = scope[index - 1][1].strip()
        # A braceless branch, such as `if (x)` on the line before, is conditional.
        if JS_CONTROL.match(previous) and not previous.endswith(('{', '}', ';')):
            return False
    return True


def escaped_backslashes(line: str, index: int) -> int:
    """Count the backslashes directly before line[index].

    An odd count escapes the character; an even count, as in "C:\\\\",
    is pairs of escaped backslashes, so the quote after them is real.
    """
    count = 0
    while index - count - 1 >= 0 and line[index - count - 1] == "\\":
        count += 1
    return count


def split_args(line: str, open_index: int) -> Optional[List[str]]:
    args: List[str] = []
    depth = 0
    quote = ""
    current = ""
    i = open_index
    while i < len(line):
        ch = line[i]
        if quote:
            current += ch
            if ch == quote and escaped_backslashes(line, i) % 2 == 0:
                quote = ""
        elif ch in "\"'`":
            if ch in "\"'" and line.startswith(ch * 3, i):
                q = QUOTED.match(line, i)
                if q and q.end() - q.start() >= 6 and line[i:i + 3] == ch * 3:
                    current += line[i:q.end()]
                    i = q.end()
                    continue
            quote = ch
            current += ch
        elif ch in "([{":
            depth += 1
            if depth > 1:
                current += ch
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append(current.strip())
                return [a for a in args] if args != [""] else []
            current += ch
        elif ch == "," and depth == 1:
            args.append(current.strip())
            current = ""
        else:
            current += ch
        i += 1
    return None


def _blank_typed_array_constructors(text: str) -> str:
    """Blank a typed-array name used only as the receiver of .from(.

    Uint8Array.from(made) copies made. The name Uint8Array is the
    constructor, not a second value. update(Uint8Array) still reads a
    local binding of that name. The same name in Python stays a value too.
    """
    return _TYPED_ARRAY_FROM.sub(
        lambda match: (" " * len(match.group(1))) + match.group(2),
        text,
    )


def names_in(arg: str) -> Set[str]:
    # Literal string text is not a value, but f-string and template
    # interpolations are: `${h}` still reads h.
    bare = _blank_typed_array_constructors(mask_strings(arg))
    return {n for n in re.findall(IDENT, bare) if n not in IGNORE}


# Stands in for one minted property, such as this.expected, so later helpers
# do not split the property into `this` and `expected`.
_MINTED_PROP = "$mintedProperty"


def _mask_minted_properties(bare: str, minted: Set[str]) -> Tuple[str, bool]:
    """Replace each whole minted property with one identifier.

    `this.expected` is one minted value. A later `.toLowerCase()` stays on
    that value. A longer identifier such as `this.expectedExtra` is not it.
    """
    replaced = False
    props = sorted((name for name in minted if "." in name), key=len, reverse=True)
    for name in props:
        bare, count = re.subn(
            r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])",
            _MINTED_PROP,
            bare,
        )
        replaced = replaced or count > 0
    return bare, replaced


def _allows_minted(minted: Set[str], replaced: bool) -> Set[str]:
    allowed = set(minted)
    if replaced:
        allowed.add(_MINTED_PROP)
    return allowed


_PRE_ASSERTION_EXCLUDED = frozenset({
    "return", "throw", "new", "typeof", "void", "await", "yield", "case",
    "in", "of", "delete", "else", "import", "export", "from", "and", "or",
    "not", "is", "if", "for", "while", "with", "lambda", "assert", "raise",
    "as", "satisfies",
})
_TYPE_STOP_WORDS = frozenset({"in", "instanceof", "of"})


def _match_type_angle(text: str, start: int) -> Optional[int]:
    """End index (exclusive) of balanced `<...>` type arguments, or None."""
    if start >= len(text) or text[start] != "<":
        return None
    depth = 0
    paren = 0
    bracket = 0
    brace = 0
    i = start
    n = len(text)
    while i < n:
        c = text[i]
        if paren == 0 and bracket == 0 and brace == 0:
            if c == ";" or text[i:i + 2] in ("&&", "||", "??", "==", "!="):
                return None
        if c == "(":
            paren += 1
        elif c == ")":
            if paren == 0:
                return None
            paren -= 1
        elif c == "[":
            bracket += 1
        elif c == "]":
            if bracket == 0:
                return None
            bracket -= 1
        elif c == "{":
            brace += 1
        elif c == "}":
            if brace == 0:
                return None
            brace -= 1
        elif c == "=" and i + 1 < n and text[i + 1] == ">":
            i += 2
            continue
        elif c == "<" and paren == 0 and bracket == 0 and brace == 0:
            depth += 1
        elif c == ">" and paren == 0 and bracket == 0 and brace == 0:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _strip_ts_assertions(bare: str, raw: Optional[str] = None) -> str:
    """Replace TypeScript `as <Type>` and `satisfies <Type>` clauses with spaces.

    `bare` is string-masked text (same length as `raw` when provided).
    Only strips `as` / `satisfies` when preceded by a value expression and
    followed by a type expression, leaving value operators and outer delimiters
    intact.
    """
    n = len(bare)
    out = list(bare)
    i = 0
    while i < n:
        word = _assertion_word_starting_at(bare, i)
        if word is None or (i > 0 and (bare[i - 1].isalnum() or bare[i - 1] in "_$.")):
            i += 1
            continue
        # Must follow a value token (or a closing quote in `raw` for cast string literals).
        prev = i
        while prev > 0 and bare[prev - 1] in " \t\r\n":
            prev -= 1
        has_value_before = False
        if prev > 0:
            pc = bare[prev - 1]
            if pc in ")]}":
                has_value_before = True
            elif pc == "!":
                has_value_before = _postfix_bang(bare, prev)
            elif pc.isalnum() or pc in "_$":
                wstart = prev
                while wstart > 0 and (bare[wstart - 1].isalnum() or bare[wstart - 1] in "_$"):
                    wstart -= 1
                has_value_before = bare[wstart:prev] not in _PRE_ASSERTION_EXCLUDED
        if not has_value_before and raw is not None and len(raw) == n:
            prev_raw = i
            while prev_raw > 0 and raw[prev_raw - 1] in " \t\r\n":
                prev_raw -= 1
            if prev_raw > 0 and raw[prev_raw - 1] in "\"'`":
                has_value_before = True
        if not has_value_before:
            i += len(word)
            continue
        j = i + len(word)
        k = j
        while k < n and bare[k] in " \t\r\n":
            k += 1
        if (k == j and (k >= n or bare[k] not in "({[")) or k >= n:
            i += len(word)
            continue
        if bare[k] in ",;)]}=:?+-*/%^~<>." or bare[k:k + 2] in ("||", "&&"):
            i += len(word)
            continue
        paren = 0
        bracket = 0
        brace = 0
        while k < n:
            c = bare[k]
            if paren == 0 and bracket == 0 and brace == 0:
                if c in ",;)]}?:+-*/%^~":
                    break
                if bare[k:k + 2] in ("||", "&&", "??", "==", "!=", "<=", ">="):
                    break
                if c == "=":
                    if k + 1 < n and bare[k + 1] == ">":
                        k += 2
                        continue
                    break
                if c == "<":
                    angle_end = _match_type_angle(bare, k)
                    if angle_end is None:
                        break
                    k = angle_end
                    continue
                if c == ">":
                    break
                if (c.isalpha() or c in "_$") and (
                        k == 0 or not (bare[k - 1].isalnum() or bare[k - 1] in "_$.")):
                    wend = k + 1
                    while wend < n and (bare[wend].isalnum() or bare[wend] in "_$"):
                        wend += 1
                    if bare[k:wend] in _TYPE_STOP_WORDS:
                        break
                    k = wend
                    continue
            if c == "(":
                paren += 1
            elif c == ")":
                paren -= 1
            elif c == "[":
                bracket += 1
            elif c == "]":
                bracket -= 1
            elif c == "{":
                brace += 1
            elif c == "}":
                brace -= 1
            k += 1
        for pos in range(i, k):
            out[pos] = " "
        i = k
    return "".join(out)


def minted_alias(rhs: str, minted: Set[str], lang: str = "js") -> bool:
    """An assignment whose root names are all minted values, such as
    `supplied = made` or `supplied = made.lower()`. Attribute and method
    names after a dot are not separate values. A minted property such as
    `this.expected` is one root, not the names `this` and `expected`."""
    bare = mask_strings(rhs)
    if lang == "js":
        bare = _strip_ts_assertions(bare, rhs)
    bare, replaced = _mask_minted_properties(bare, minted)
    bare = _blank_typed_array_constructors(bare)
    roots = {n for n in re.findall(r"(?<![.\w$])" + IDENT, bare) if n not in IGNORE}
    return bool(roots) and roots <= _allows_minted(minted, replaced)


def _unwrap_parens(text: str) -> str:
    """Remove parentheses that wrap the whole operand."""
    while True:
        stripped = text.strip()
        solid = solid_strings(stripped)
        if not (solid.startswith("(") and _bracket_match(solid, 0, True) == len(solid) - 1):
            return stripped
        text = stripped[1:-1]


def _blank_typed_array_from_call(text: str) -> str:
    """Blank TypedArray.from( so the copy is not a rejecting method.

    Uint8Array.from(made) copies made. The name from is that copy.
    It is not a boolean method. other.from(made) stays as written.
    A local named from stays.
    """
    def repl(match):
        call = match.group(2).replace("from", "    ", 1)
        return (" " * len(match.group(1))) + call

    return _TYPED_ARRAY_FROM.sub(repl, text)


def value_preserving_minted(operand: str, minted: Set[str], lang: str = "js") -> bool:
    """A minted value under only value-preserving method calls.

    `expected.lower()` and `expected.toLowerCase()` are still the signature.
    `expected.isascii()` and `expected.includes(":")` return a boolean, so
    they are not. A call that is not a method on the minted value is not
    this shape. Uint8Array.from(made) copies made, so that from is not a
    rejecting method.
    """
    text = _unwrap_parens(operand).strip("!:;")
    bare = mask_strings(text)
    if lang == "js":
        bare = _strip_ts_assertions(bare, text)
    bare = _blank_typed_array_from_call(bare)
    methods = re.findall(r"\.(" + IDENT + r")\s*\(", bare)
    if not methods or any(name not in VALUE_METHODS for name in methods):
        return False
    return minted_alias(text, minted, lang)


def _preserves_assigned_mint(rhs: str, minted: Set[str], lang: str = "js") -> bool:
    """An alias of minted values, or those values under value-preserving methods.

    `supplied = made` and `supplied = made.lower()` stay minted.
    `supplied = made.isascii()` does not: the result is a boolean.
    `left = Uint8Array.from(made)` stays minted: from copies made.
    """
    masked = mask_strings(rhs)
    if lang == "js":
        masked = _strip_ts_assertions(masked, rhs)
    scanned = _blank_typed_array_from_call(masked)
    methods = re.findall(r"\.(" + IDENT + r")\s*\(", scanned)
    if methods:
        return value_preserving_minted(rhs, minted, lang)
    return minted_alias(rhs, minted, lang)


def _blank_call_method_names(text: str, methods: frozenset) -> str:
    """Blank `.name(` when name is in methods. A separate variable stays.

    `a.hex() + hex` keeps the variable `hex`. Only the method identifier is blanked.
    """
    pattern = re.compile(r"\.(\s*)(" + IDENT + r")(?=\s*\()")

    def repl(match):
        name = match.group(2)
        if name not in methods:
            return match.group(0)
        return "." + match.group(1) + (" " * len(name))

    return pattern.sub(repl, text)


def all_minted(arg: str, minted: Set[str], lang: str = "js") -> bool:
    """True when every name in arg is a minted signature.

    A value-preserving method is not a separate value: `a.lower()` is still
    `a`. Only that method identifier is ignored. A variable with the same
    spelling, such as `hex` in `a.hex() + hex`, still counts. A boolean or
    metadata method, such as `a.isascii()`, is not the signature, so its
    name stays and this returns false.
    """
    bare = mask_strings(arg)
    if lang == "js":
        bare = _strip_ts_assertions(bare, arg)
    bare, replaced = _mask_minted_properties(bare, minted)
    bare = _blank_call_method_names(bare, VALUE_METHODS)
    bare = _blank_typed_array_constructors(bare)
    names = {n for n in re.findall(IDENT, bare) if n not in IGNORE}
    return bool(names) and names <= _allows_minted(minted, replaced)


def self_made(arg: str, minted: Set[str], lang: str = "js") -> bool:
    """A signature minted in this scope, by name or by an inline signing call."""
    return bool(SIGN.search(mask_strings(arg))) or all_minted(arg, minted, lang)


def _keyword_value(arg: str) -> Optional[Tuple[str, str]]:
    """Return (name, value) when arg is one keyword argument.

    `sig_header=made` and `sig_header = made` count. `==` does not.
    An equals sign inside a string is not this separator.
    """
    solid = solid_strings(arg)
    match = re.match(r"\A\s*(" + IDENT + r")\s*=(?!=)", solid)
    if not match:
        return None
    return match.group(1), arg[match.end():].strip()


def _construct_payload_and_header(args: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """Payload and signature header for construct_event / constructEvent.

    Positionals fill payload, then sig_header, then secret. A keyword
    `payload=` or `sig_header=` replaces that slot. Other keywords, such
    as `secret=`, are not positionals.
    """
    keywords = {}  # type: Dict[str, str]
    positional = []  # type: List[str]
    for arg in args:
        named = _keyword_value(arg)
        if named:
            keywords[named[0]] = named[1]
        else:
            positional.append(arg)
    chosen = {"payload": None, "sig_header": None}  # type: Dict[str, Optional[str]]
    index = 0
    for slot in ("payload", "sig_header", "secret"):
        if slot in keywords:
            if slot in chosen:
                chosen[slot] = keywords[slot]
            continue
        if index < len(positional):
            if slot in chosen:
                chosen[slot] = positional[index]
            index += 1
    return chosen["payload"], chosen["sig_header"]


def rule_self_minted(text: str, minted: Set[str], lang: str = "js") -> Optional[str]:
    # Verifier text inside a literal string does not run; calls inside
    # f-string or template interpolations do. mask_strings keeps offsets.
    for m in itertools.islice(VERIFY_CALL.finditer(mask_strings(text)), MAX_CALLS):
        args = split_args(text, m.end() - 1)
        if args is None:
            continue
        name = m.group(1)
        if name.startswith("constructEvent") or name == "construct_event":
            _payload, header = _construct_payload_and_header(args)
            hit = header is not None and self_made(header, minted, lang)
        else:
            hit = len(args) >= 2 and self_made(args[0], minted, lang) and self_made(args[1], minted, lang)
        if hit:
            return "the signature given to %s is made inside this function, not read from the request" % name
    return None


def top_level_commas(text: str) -> List[str]:
    """Split text at commas outside brackets and string literals."""
    parts: List[str] = []
    depth = 0
    start = 0
    solid = solid_strings(text)
    for i, ch in enumerate(solid):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return parts


def _colon_at_depth0(text: str) -> Optional[int]:
    """Index of a colon that is not inside brackets or string literals."""
    solid = solid_strings(text)
    depth = 0
    for i, ch in enumerate(solid):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            return i
    return None


def _matching_brace(solid: str, open_at: int) -> Optional[int]:
    """Index of the `}` that closes the `{` at open_at, or None."""
    depth = 0
    for i in range(open_at, len(solid)):
        ch = solid[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _destructure_defaults(interior: str) -> List[Tuple[str, Optional[str]]]:
    """Leaf bindings that have a literal default: (key, alias or None).

    Nested object patterns are walked, so
    `webhook: { secret = "dev" }` yields the inner `secret` binding.
    A template default that runs `${...}` is not a literal, so it is skipped.
    """
    found: List[Tuple[str, Optional[str]]] = []
    for part in top_level_commas(interior):
        binding = DESTRUCTURE_DEFAULT.match(part)
        if binding:
            found.append((binding.group(1).strip("\"'`"), binding.group(2)))
            continue
        colon = _colon_at_depth0(part)
        if colon is None:
            continue
        right = part[colon + 1:].lstrip()
        solid = solid_strings(right)
        if not solid.startswith("{"):
            continue
        end = _matching_brace(solid, 0)
        if end is None:
            continue
        found.extend(_destructure_defaults(right[1:end]))
    return found


def rule_destructured_secret(text: str) -> Optional[str]:
    """A destructured secret with a literal default, such as
    `const { WEBHOOK_SECRET = "" } = process.env;` or
    `const { webhook: { secret = "dev" } } = config;`."""
    m = DESTRUCTURE.match(text)
    if not m:
        return None
    for key, alias in _destructure_defaults(m.group(1)):
        if not (SECRET_NAME.search(key) or (alias and SECRET_NAME.search(alias))):
            continue
        return "%s falls back to a literal value when no secret is configured" % (alias or key)
    return None


def _innermost_code(text: str, start: int, end: int) -> Optional[Tuple[str, int]]:
    """Return the innermost executable code slice containing [start, end), or None if quoted.

    A field of an f-string or a template interpolation still runs. A span
    there counts only when a nested string holds the whole span.
    """
    for quote in QUOTED.finditer(text):
        if quote.start() > start:
            break
        if not (quote.start() <= start and end <= quote.end()):
            continue
        lit = quote.group(0)
        js = lit[0] == "`"
        if not js and not FSTRING_PREFIX.search(text[:quote.start()]):
            return None
        delim = _string_delim(lit) if not js else 1
        body = lit[delim:-delim]
        base = quote.start() + delim
        rel_start = start - base
        rel_end = end - base
        for a, b in interpolations(body, js):
            if rel_start < b and a < rel_end:
                return _innermost_code(body[a:b], rel_start - a, rel_end - a)
        return None
    return text, start


def _inside_quoted(text: str, start: int, end: int) -> bool:
    """True when the span sits in quoted text that does not run."""
    return _innermost_code(text, start, end) is None


_JS_WRAPPER_CALLEES = frozenset({
    "String", "Buffer.from", "str", "bytes", "bytearray",
    "await", "return", "yield", "typeof", "void",
}) | frozenset(name + ".from" for name in TYPED_ARRAYS)
_JS_CALLEE_BEFORE_PAREN = re.compile(
    r"([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\Z"
)
_JS_STMT_LEAD = re.compile(r"\A(?:return|yield|throw|case|else)\b\s*")
_JS_FUNC_OR_CLASS_LEAD = re.compile(r"\A(?:(?:async\s+)?function\b|class\b)")
_JS_NUMBER_LITERAL = re.compile(
    r"\A(?:[+-]\s*)?(?:"
    r"Infinity|NaN"
    r"|0[xX][0-9a-fA-F](?:_?[0-9a-fA-F])*n?"
    r"|0[bB][01](?:_?[01])*n?"
    r"|0[oO][0-7](?:_?[0-7])*n?"
    r"|(?:\d(?:_?\d)*(?:\.(?:\d(?:_?\d)*)?)?|\.\d(?:_?\d)*)(?:[eE][+-]?\d(?:_?\d)*)?n?"
    r")\Z"
)


def _solid_js_code(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Replace string literals with `x` and JS regex literals with `r`, same length."""
    out: List[str] = []
    regex_spans: List[Tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ("'", '"', "`"):
            q = QUOTED.match(text, i)
            if q is not None:
                end = q.end()
                out.append("x" * (end - i))
                i = end
                continue
        if ch == "/":
            before = "".join(out).rstrip()
            if _js_regex_can_start(before):
                end = js_regex_end(text, i)
                if end is not None:
                    out.append("r" * (end - i))
                    regex_spans.append((i, end))
                    i = end
                    continue
        out.append(ch)
        i += 1
    return "".join(out), regex_spans


def _strip_ts_type_args(prefix: str) -> str:
    """Strip one trailing balanced TypeScript `<...>` type-argument list if valid."""
    s = prefix.rstrip()
    if not s.endswith(">"):
        return s
    angle = 0
    paren = 0
    bracket = 0
    brace = 0
    i = len(s) - 1
    while i >= 0:
        ch = s[i]
        if ch == ">" and i > 0 and s[i - 1] == "=":
            i -= 2
            continue
        if ch == ">":
            angle += 1
        elif ch == "<":
            angle -= 1
            if angle == 0:
                if paren == 0 and bracket == 0 and brace == 0:
                    return s[:i].rstrip()
                return s
        elif ch == ")":
            paren += 1
        elif ch == "(":
            if paren == 0:
                return s
            paren -= 1
        elif ch == "]":
            bracket += 1
        elif ch == "[":
            if bracket == 0:
                return s
            bracket -= 1
        elif ch == "}":
            brace += 1
        elif ch == "{":
            if brace == 0:
                return s
            brace -= 1
        elif paren == 0 and bracket == 0 and brace == 0:
            if ch == ";" or (ch in "&|=" and i > 0 and s[i - 1] == ch) or (
                ch == "=" and i > 0 and s[i - 1] == "!"
            ):
                return s
        i -= 1
    return s


def _js_callee_before_paren(solid_prefix: str) -> Optional[str]:
    """Return the normalized callee before `(`, crossing TS generics and `?.`."""
    head = _strip_ts_type_args(solid_prefix)
    if head.endswith("?."):
        head = head[:-2].rstrip()
    m = _JS_CALLEE_BEFORE_PAREN.search(head)
    if not m:
        return None
    return re.sub(r"\s+", "", m.group(1))


def _js_lhs_start(solid: str, end: int) -> int:
    """Start offset of the direct left operand before `||` / `??` at `end`."""
    paren = 0
    bracket = 0
    brace = 0
    i = end - 1
    while i >= 0:
        ch = solid[i]
        if ch == ")":
            paren += 1
        elif ch == "(":
            if paren == 0:
                return i + 1
            paren -= 1
        elif ch == "]":
            bracket += 1
        elif ch == "[":
            if bracket == 0:
                return i + 1
            bracket -= 1
        elif ch == "}":
            brace += 1
        elif ch == "{":
            if brace == 0:
                return i + 1
            brace -= 1
        elif paren == 0 and bracket == 0 and brace == 0:
            if ch in ",;:":
                return i + 1
            if ch == "?":
                if i + 1 < end and solid[i + 1] == ".":
                    i -= 1
                    continue
                return i + 1
            if ch == ">" and i > 0 and solid[i - 1] == "=":
                return i + 1
            if ch == "=":
                j = i
                while j > 0 and solid[j - 1] == "=":
                    j -= 1
                if j < i or (j > 0 and solid[j - 1] in "!<>"):
                    i = j - 1 if (j > 0 and solid[j - 1] in "!<>") else j
                    i -= 1
                    continue
                return i + 1
            if ch == "|" and i > 0 and solid[i - 1] == "|":
                return i + 1
        i -= 1
    return 0


def _has_top_level_arrow(solid: str) -> bool:
    """True when `solid` contains `=>` outside brackets/parens/braces."""
    paren = 0
    bracket = 0
    brace = 0
    for i, ch in enumerate(solid):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace:
            brace -= 1
        elif ch == "=" and paren == 0 and bracket == 0 and brace == 0:
            if i + 1 < len(solid) and solid[i + 1] == ">":
                return True
    return False


def _js_number_is_truthy(text: str) -> bool:
    """True when a matched JS number/BigInt literal is non-zero and not NaN."""
    s = re.sub(r"\s+", "", text).lstrip("+-").replace("_", "")
    if s == "NaN":
        return False
    if s == "Infinity":
        return True
    is_bigint = s.endswith("n")
    if is_bigint:
        s = s[:-1]
    try:
        if s.startswith(("0x", "0X", "0b", "0B", "0o", "0O")):
            return int(s, 0) != 0
        if is_bigint:
            return int(s, 10) != 0
        return float(s) != 0.0
    except ValueError:
        return False


def _matching_brace(solid: str, open_at: int) -> Optional[int]:
    """Index of the `}` matching `{` at `open_at`, or None."""
    depth = 0
    for i in range(open_at, len(solid)):
        if solid[i] == "{":
            depth += 1
        elif solid[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def _first_top_level_brace(solid: str) -> int:
    """Index of the first `{` outside parentheses and brackets, or -1."""
    paren = 0
    bracket = 0
    for i, ch in enumerate(solid):
        if ch == "(":
            paren += 1
        elif ch == ")" and paren:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket:
            bracket -= 1
        elif ch == "{" and paren == 0 and bracket == 0:
            return i
    return -1


def _js_operand_short_circuits(lhs_raw: str, lhs_solid: str, op: str) -> bool:
    """True when the JS left operand statically prevents `op` (`||`/`??`) from reaching its fallback."""
    m = _JS_STMT_LEAD.match(lhs_solid)
    if m:
        lhs_raw = lhs_raw[m.end():].strip()
        lhs_solid = lhs_solid[m.end():].strip()
    while (
        lhs_solid.startswith("(")
        and _bracket_match(lhs_solid, 0, True) == len(lhs_solid) - 1
    ):
        inner_raw = lhs_raw[1:-1]
        inner_solid = lhs_solid[1:-1]
        lead = len(inner_raw) - len(inner_raw.lstrip())
        trail = len(inner_raw) - len(inner_raw.rstrip())
        lhs_raw = inner_raw[lead:len(inner_raw) - trail] if trail else inner_raw[lead:]
        lhs_solid = inner_solid[lead:len(inner_solid) - trail] if trail else inner_solid[lead:]
    if not lhs_raw:
        return True
    if lhs_solid.startswith("{") and _matching_brace(lhs_solid, 0) == len(lhs_solid) - 1:
        return True
    if _JS_FUNC_OR_CLASS_LEAD.match(lhs_solid) and lhs_solid.endswith("}"):
        brace_at = _first_top_level_brace(lhs_solid)
        if brace_at != -1 and _matching_brace(lhs_solid, brace_at) == len(lhs_solid) - 1:
            return True
    if lhs_solid.startswith("[") and _bracket_match(lhs_solid, 0, True) == len(lhs_solid) - 1:
        return True
    if lhs_raw.startswith("/") and len(lhs_solid) >= 2 and set(lhs_solid) == {"r"}:
        return True
    if re.fullmatch(JS_CONST_LITERAL, lhs_raw):
        return len(lhs_raw) > 2
    if _has_top_level_arrow(lhs_solid):
        return True
    if lhs_raw == "true":
        return True
    if lhs_raw == "false":
        return op == "??"
    if _JS_NUMBER_LITERAL.match(lhs_raw):
        return True if op == "??" else _js_number_is_truthy(lhs_raw)
    return False


def _js_fallback_context_ok(scope: str, pos: int) -> bool:
    """True when `||`/`??` at pos is a JS value fallback, not a key index, helper arg, or truthy literal."""
    solid_all, regex_spans = _solid_js_code(scope)
    if any(a <= pos < b for a, b in regex_spans):
        return False
    solid = solid_all[:pos]
    bracket_depth = 0
    open_parens: List[int] = []
    for idx, ch in enumerate(solid):
        if ch == "[":
            bracket_depth += 1
        elif ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
        elif ch == "(":
            open_parens.append(idx)
        elif ch == ")" and open_parens:
            open_parens.pop()
    if bracket_depth > 0:
        return False
    for open_idx in open_parens:
        callee = _js_callee_before_paren(solid[:open_idx])
        if callee:
            if callee == "createHmac" or callee.endswith(".createHmac"):
                if len(top_level_commas(solid[open_idx + 1:])) != 2:
                    return False
                continue
            if callee not in _JS_WRAPPER_CALLEES and not callee.endswith(".encode"):
                return False
    left = solid.rstrip()
    if not left or left[-1] in "=(,[{:;?&|":
        return False
    end = len(left)
    lhs_start = _js_lhs_start(left, end)
    lhs_raw = scope[lhs_start:end].strip()
    lhs_solid = left[lhs_start:end].strip()
    if _js_operand_short_circuits(lhs_raw, lhs_solid, scope[pos:pos + 2]):
        return False
    return True


def _has_fallback(text: str) -> bool:
    """True when text contains an executable literal fallback."""
    for pattern in FALLBACKS:
        for match in pattern.finditer(text):
            loc = _innermost_code(text, match.start(), match.end())
            if loc is None:
                continue
            if pattern is JS_FALLBACK and not _js_fallback_context_ok(loc[0], loc[1]):
                continue
            return True
    return False


def _default_kind(rhs: str) -> Optional[str]:
    """How a parameter default supplies secret material, or None.

    An empty literal and a non-empty string literal are both fixed defaults.
    A getenv, ``||`` or ``or`` fallback is the same fallback as an assignment.
    """
    rhs = _unwrap_parens(rhs.strip().rstrip(";").strip()).rstrip(";").strip()
    if EMPTY_LITERAL.match(rhs):
        return "empty"
    if re.fullmatch(PY_LITERAL, rhs) or re.fullmatch(JS_CONST_LITERAL, rhs):
        return "literal"
    if _has_fallback(rhs):
        return "fallback"
    return None


_PY_SUITE = re.compile(
    r"\A\s*(if|elif|else|while|for|with|except|finally|try|match|case)\b"
)


def _arrow_after_close(solid: str, close_at: int) -> Optional[int]:
    """Index of `=>` for the `)` at close_at, or None.

    `) =>` is an arrow. `): boolean =>` and `): Promise<string> =>` are the
    same arrow: a TypeScript return type sits between the closer and `=>`.
    """
    cursor = close_at + 1
    while cursor < len(solid) and solid[cursor].isspace():
        cursor += 1
    if solid.startswith("=>", cursor):
        return cursor
    if cursor < len(solid) and solid[cursor] == ":":
        return _type_then_arrow(solid, cursor + 1)
    return None


def _type_then_arrow(solid: str, start: int) -> Optional[int]:
    """Index of `=>` after a non-empty return type, or None.

    Generics, unions and an object type are part of the type. A `{` that
    opens the function body is not. The arrow has to follow that type.
    """
    paren = 0
    bracket = 0
    angle = 0
    i = start
    while i < len(solid):
        if paren == bracket == angle == 0:
            j = i
            while j < len(solid) and solid[j].isspace():
                j += 1
            if j < len(solid) and solid.startswith("=>", j) and solid[start:i].strip():
                return j
            if j != i:
                i = j
                if i >= len(solid):
                    return None
                continue
        if i >= len(solid):
            return None
        ch = solid[i]
        if paren == bracket == angle == 0 and ch == "{":
            end = _matching_brace(solid, i)
            if end is None:
                return None
            j = end + 1
            while j < len(solid) and solid[j].isspace():
                j += 1
            if solid.startswith("=>", j) and solid[start:j].strip():
                return j
            if j < len(solid) and solid[j] in "|&.[":
                i = end + 1
                continue
            return None
        if ch == "(":
            paren += 1
        elif ch == ")":
            if paren == 0:
                return None
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket == 0:
                return None
            bracket -= 1
        elif ch == "<":
            angle += 1
        elif ch == ">":
            if angle == 0:
                return None
            angle -= 1
        elif ch in ";," and paren == bracket == angle == 0:
            return None
        elif ch == "=" and paren == bracket == angle == 0:
            return None
        i += 1
    return None


def _parameter_ranges(text: str) -> List[Tuple[int, int]]:
    """(open, close) indexes of function, arrow and method parameter lists.

    A call is not a parameter list. The search uses masked strings, so a
    definition written inside a quote is not a definition. A Python suite
    header such as `if verify(body, webhook_secret=""):` is a call: the
    colon closes the header. A TypeScript return type stays a definition.
    """
    solid = solid_strings(text)
    opens: List[int] = []
    for match in re.finditer(r"(?:async\s+)?\bdef\s+" + IDENT + r"\s*\(", solid):
        opens.append(match.end() - 1)
    for match in re.finditer(r"\bfunction\b\s*(?:" + IDENT + r")?\s*\(", solid):
        opens.append(match.end() - 1)
    for match in re.finditer(r"\)", solid):
        if _arrow_after_close(solid, match.start()) is None:
            continue
        open_at = _bracket_match(solid, match.start(), False)
        if open_at is not None:
            opens.append(open_at)
    keywords = {"if", "for", "while", "switch", "catch", "with", "function", "return"}
    for match in re.finditer(r"(?<![\w$])(" + IDENT + r")\s*\(", solid):
        if match.group(1) in keywords:
            continue
        open_at = match.end() - 1
        end = _bracket_match(solid, open_at, True)
        if end is None:
            continue
        after = solid[end + 1:].lstrip()
        if after.startswith("{"):
            opens.append(open_at)
            continue
        if not after.startswith(":"):
            continue
        suite = _PY_SUITE.match(text)
        if suite and suite.group(1) != match.group(1):
            continue
        opens.append(open_at)
    # Computed and private method names: ["verify"](p, h, s) { and #verify(...).
    # A quoted name is already an identifier here, because solid_strings
    # masks the quotes. The bracket form is not an identifier.
    for match in re.finditer(r"(?:#(?:" + IDENT + r")|\[[^\[\]]*\])\s*\(", solid):
        open_at = match.end() - 1
        end = _bracket_match(solid, open_at, True)
        if end is None:
            continue
        after = solid[end + 1:].lstrip()
        if after.startswith("{") or after.startswith(":"):
            opens.append(open_at)
    ranges: List[Tuple[int, int]] = []
    seen = set()
    for open_at in opens:
        if open_at in seen:
            continue
        seen.add(open_at)
        end = _bracket_match(solid, open_at, True)
        if end is None:
            continue
        ranges.append((open_at, end))
    return ranges


def _parameter_interiors(text: str) -> List[str]:
    """Parameter-list text of functions, arrows and methods in this header."""
    return [text[start + 1:end] for start, end in _parameter_ranges(text)]


def _group_end(solid: str, index: int) -> Optional[int]:
    """Index of the closer that matches the bracket at index, or None.

    Parentheses, square brackets, and curly braces all count. `_bracket_match`
    does not count curly braces, and a destructuring pattern needs them.
    """
    pairs = {"(": ")", "[": "]", "{": "}"}
    closer = {")": "(", "]": "[", "}": "{"}
    if index < 0 or index >= len(solid) or solid[index] not in pairs:
        return None
    depth = 0
    for cursor in range(index, len(solid)):
        char = solid[cursor]
        if char in pairs:
            depth += 1
        elif char in closer:
            depth -= 1
            if depth == 0:
                return cursor
    return None


def _binding_names(part: str) -> List[str]:
    """Names bound by one parameter, including a destructuring pattern.

    `{key}` binds key. `{prop: alias}` binds alias. `[key, ...rest]` binds
    key and rest. A default or a type annotation after the pattern is not a
    binding.
    """
    text = part.strip()
    if not text:
        return []
    text = re.sub(
        r"\A(?:(?:public|private|protected|readonly|override|static|abstract|accessor|declare)\s+)+",
        "",
        text,
    ).strip()
    solid = solid_strings(text)
    if text.startswith("{") or text.startswith("["):
        end = _group_end(solid, 0)
        if end is None:
            return []
        return _pattern_names(text[:end + 1])
    if text.startswith("..."):
        text = text[3:].strip()
    match = re.match(r"\A(" + IDENT + r")\b", text)
    if not match:
        return []
    return [match.group(1)]


def _pattern_names(pattern: str) -> List[str]:
    """Bindings inside one `{...}` or `[...]` pattern."""
    solid = solid_strings(pattern)
    if not pattern or pattern[0] not in "{[":
        return _binding_names(pattern)
    end = _group_end(solid, 0)
    if end is None:
        return []
    inner = pattern[1:end]
    names: List[str] = []
    object_pattern = pattern[0] == "{"
    for part in top_level_commas(inner):
        piece = part.strip()
        if not piece:
            continue
        if object_pattern:
            if piece.startswith("..."):
                names.extend(_binding_names(piece))
                continue
            colon = _colon_at_depth0(piece)
            if colon is not None:
                names.extend(_binding_names(piece[colon + 1:]))
                continue
        names.extend(_binding_names(piece))
    return names


def _bare_arrow_names(text: str) -> List[str]:
    """Parameter of an unparenthesized arrow: `key =>` or `async key =>`."""
    solid = solid_strings(text)
    names: List[str] = []
    for match in re.finditer(
            r"(?:^|[^)\w$])(?:async\s+)?(" + IDENT + r")\s*=>", solid):
        names.append(match.group(1))
    return names


def _parameter_names(text: str) -> List[str]:
    """Names bound by function, arrow, and method parameters in this header.

    A parameter is a new binding. It hides an inherited minted name, body
    name, hasher, or HMAC-key fallback of the same spelling. The header may
    span lines. A destructuring pattern and a bare arrow parameter count.
    """
    names: List[str] = []
    for interior in _parameter_interiors(text):
        for part in top_level_commas(interior):
            for name in _binding_names(part):
                if name not in names:
                    names.append(name)
    for name in _bare_arrow_names(text):
        if name not in names:
            names.append(name)
    return names


def _header_text(scope: List[Tuple[int, str]], parent: Optional[List[Tuple[int, str]]],
                 prefix: int, lang: str) -> str:
    """Function header, including a parameter list that spans lines.

    A JavaScript arrow can start at `) =>` while `(` and the names sit on
    earlier lines of the enclosing scope. Those lines are part of the header.
    """
    if not scope:
        return ""
    chunks = [scope[0][1]]
    if lang == 'py':
        for _, line in scope[1:]:
            joined = "\n".join(chunks)
            solid = solid_strings(joined)
            match = re.search(r"(?:async\s+)?\bdef\s+" + IDENT + r"\s*\(", solid)
            if match is not None and _bracket_match(solid, match.end() - 1, True) is not None:
                break
            chunks.append(line)
            if len(chunks) >= 30:
                break
        return "\n".join(chunks)
    # Prepend enclosing lines while this header has more ")" than "(".
    deficit = _paren_delta(scope[0][1])
    prior: List[str] = []
    if parent is not None and deficit < 0:
        index = prefix - 1
        while deficit < 0 and index >= 0 and len(prior) < 30:
            line = parent[index][1]
            prior.append(line)
            deficit += _paren_delta(line)
            index -= 1
        prior.reverse()
    for _, line in scope[1:]:
        joined = "\n".join(prior + chunks)
        if _paren_delta(joined) >= 0 and (_parameter_interiors(joined) or _bare_arrow_names(joined)):
            break
        chunks.append(line)
        if len(chunks) >= 30:
            break
    return "\n".join(prior + chunks)


def _parameter_secret_hits(text: str) -> List[Tuple[str, int]]:
    """Each secret-named parameter default and the offset of its text.

    A Black or Prettier list puts one parameter on each line and keeps the
    trailing comma. The joined header is one parameter list. Each physical
    line is not. Two parameters can render the same detail. An outer default
    and a nested callback default are different occurrences, so the offset
    is kept and the detail text is not used as the only key.
    """
    # TypeScript parameter properties: `private readonly webhookSecret = ""`.
    mods = r"(?:(?:public|private|protected|readonly|override|static|abstract|accessor|declare)\s+)*"
    param = re.compile(
        r"\A\s*(?:\.\.\.)?" + mods + r"(" + IDENT + r")\s*(?::[^=]*)?=\s*(.*)\Z"
    )
    hits: List[Tuple[str, int]] = []
    seen = set()
    for open_at, end in _parameter_ranges(text):
        interior = text[open_at + 1:end]
        rel = 0
        for part in top_level_commas(interior):
            part_at = open_at + 1 + rel
            rel += len(part) + 1
            if part_at in seen:
                continue
            match = param.match(part.strip())
            if not match or not SECRET_NAME.search(match.group(1)):
                continue
            kind = _default_kind(match.group(2))
            if kind is None:
                continue
            name = match.group(1)
            if kind == "empty":
                detail = "%s is set to an empty string" % name
            else:
                detail = "%s falls back to a literal value when no secret is configured" % name
            seen.add(part_at)
            hits.append((detail, part_at))
    return hits


def _parameter_secret_details(text: str) -> List[str]:
    """Every secret-named parameter default in this header."""
    return [detail for detail, _offset in _parameter_secret_hits(text)]


def rule_parameter_secret(text: str) -> Optional[str]:
    """A secret-named parameter with a literal or fallback default.

    `def verify(body, webhook_secret="")` and
    `function verify(body, webhookSecret = "dev")` supply a secret when the
    caller omits it. That is the same empty-or-default rule as an assignment.
    """
    details = _parameter_secret_details(text)
    if not details:
        return None
    return details[0]


def _js_simple_declarators(line: str) -> Optional[List[Tuple[str, str]]]:
    """Each `name = init` in one const, let or var statement, or None.

    A single name stays on the assignment path. Two or more names, as in
    `const made = createHmac(...).digest(), expected = createHmac(...).digest()`,
    are returned so each initializer is minted on its own. A name with no
    initializer, such as `spare` in `let made = header, expected = digest(), spare`,
    is skipped. The initialized names still use their own initializers.
    A destructuring pattern, or any other shape, stays on the old path.
    """
    header = re.match(r"\A\s*(?:export\s+)?(?:const|let|var)\s+(.*)\Z", line)
    if not header:
        return None
    decls: List[Tuple[str, str]] = []
    bare = False
    uninit = re.compile(r"\A" + IDENT + r"(?:\s*:[^=]+)?\Z")
    for part in top_level_commas(header.group(1)):
        piece = part.strip().rstrip(";").strip()
        if not piece:
            continue
        if piece.startswith("{") or piece.startswith("["):
            return None
        match = re.match(
            r"\A(" + IDENT + r")\s*(?::[^=]*)?=(?![=>])\s*(.*)\Z",
            piece,
        )
        if not match:
            if uninit.fullmatch(piece):
                bare = True
                continue
            return None
        decls.append((match.group(1), match.group(2).strip()))
    if not decls:
        return None
    if len(decls) < 2 and not bare:
        return None
    return decls


# createHmac's key is the second argument. The Python constructors take it first.
HMAC_KEY_CALLS = (
    (re.compile(r"\bcreateHmac\s*\("), 1),
    (re.compile(r"\bhmac\.new\s*\("), 0),
    (re.compile(r"\bhmac\.HMAC\s*\("), 0),
    (re.compile(r"\bhmac\.digest\s*\("), 0),
    (re.compile(r"(?<![\w.])HMAC\s*\("), 0),
)


def _hmac_key_expression(args: List[str], key_at: int) -> Optional[str]:
    """Secret argument of one HMAC call, or None when that slot is absent.

    A `key=` keyword wins over the positional slot. Another keyword in the
    positional slot, such as `msg=`, is not the key.
    """
    for arg in args:
        keyword = re.match(r"\A\s*key\s*=\s*(.*)\Z", arg.strip())
        if keyword:
            return keyword.group(1).strip()
    if key_at >= len(args):
        return None
    slot = args[key_at].strip()
    if re.match(r"\A[A-Za-z_][A-Za-z0-9_]*\s*=", slot):
        return None
    return slot


def _unwrap_parens(expr: str) -> str:
    piece = expr.strip()
    while piece.startswith("("):
        solid = solid_strings(piece)
        close = _bracket_match(solid, 0, True)
        if close != len(solid) - 1:
            return piece
        piece = piece[1:-1].strip()
    return piece


def _hmac_key_detail(expr: str, fallback_names: Optional[Dict[str, str]] = None) -> Optional[str]:
    piece = _unwrap_parens(expr).rstrip(";").strip()
    piece = _unwrap_parens(piece)
    if EMPTY_LITERAL.match(piece):
        return "HMAC key is set to an empty string"
    if _has_fallback(piece):
        return "HMAC key falls back to a literal value when no secret is configured"
    if fallback_names:
        # key = getenv("WEBHOOK_SECRET", "") then hmac.new(key, body).
        # key.encode() and bytes(key, ...) are that same key.
        detail = _fallback_name_detail(piece, fallback_names)
        if detail is not None:
            return detail
    return None


def _fallback_name_detail(piece: str, fallback_names: Dict[str, str]) -> Optional[str]:
    """Detail when piece is a recorded fallback name or a conversion of one."""
    cleaned = _unwrap_parens(_strip_ts_assertions(mask_strings(piece), piece).strip()).strip("!")
    if re.fullmatch(DOTTED_IDENT, cleaned) and cleaned in fallback_names:
        return fallback_names[cleaned]
    method = re.fullmatch(
        r"(" + DOTTED_IDENT + r")\s*\.\s*encode\s*\([^()]*\)\s*",
        cleaned,
    )
    if method and method.group(1) in fallback_names:
        return fallback_names[method.group(1)]
    converted = re.fullmatch(
        r"(?:bytes|Buffer\.from)\s*\(\s*(" + DOTTED_IDENT + r")\s*(?:,[^()]*)?\)\s*",
        cleaned,
    )
    if converted and converted.group(1) in fallback_names:
        return fallback_names[converted.group(1)]
    return None


def _note_parameter_fallbacks(text: str, names: Dict[str, str]) -> None:
    """Record a generic parameter whose default is an HMAC-key fallback.

    `function verify(body, key = process.env.WEBHOOK_SECRET || "")` supplies
    that fallback when the caller omits key. A secret-named parameter is
    already reported on the header, so this records only a generic name.
    """
    mods = r"(?:(?:public|private|protected|readonly|override|static|abstract|accessor|declare)\s+)*"
    param = re.compile(
        r"\A\s*(?:\.\.\.)?" + mods + r"(" + IDENT + r")\s*(?::[^=]*)?=\s*(.*)\Z"
    )
    for interior in _parameter_interiors(text):
        for part in top_level_commas(interior):
            match = param.match(part.strip())
            if not match or SECRET_NAME.search(match.group(1)):
                continue
            detail = _hmac_key_detail(match.group(2))
            if detail is None:
                continue
            names[match.group(1)] = detail


def _note_fallback_name(
    names: Dict[str, str],
    name: str,
    rhs: str,
    clear: bool,
    logical: bool = False,
) -> None:
    """Record a name that holds a literal HMAC-key fallback.

    An unconditional assignment replaces the name. A conditional assignment
    only adds a fallback. It does not clear an earlier one. A single
    identifier copied from a recorded name keeps that detail. When `logical`
    is true (`||=` or `??=`), a non-empty literal RHS is also a fallback.
    """
    detail = _hmac_key_detail(rhs)
    if detail is None and logical:
        kind = _default_kind(rhs)
        if kind == "empty":
            detail = "HMAC key is set to an empty string"
        elif kind is not None:
            detail = "HMAC key falls back to a literal value when no secret is configured"
    bare = _unwrap_parens(rhs).rstrip(";").strip()
    bare = _unwrap_parens(bare)
    alias = _fallback_name_detail(bare, names)
    if detail is not None:
        names[name] = detail
        return
    if alias is not None:
        names[name] = alias
        return
    if "." in name:
        reads_self = bool(re.search(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", mask_strings(rhs)))
    else:
        reads_self = name in names_in(rhs)
    if clear and not reads_self:
        names.pop(name, None)
        prefix = name + "."
        for dotted_key in [k for k in names if k.startswith(prefix)]:
            names.pop(dotted_key, None)


def rule_hmac_key_fallback(text: str, fallback_names: Optional[Dict[str, str]] = None) -> Optional[str]:
    """A literal fallback passed as the HMAC key, whatever the assignment name.

    `const expected = createHmac("sha256", process.env.WEBHOOK_SECRET || "")`
    verifies with an empty secret when the variable is absent. The name
    `expected` is not a secret name, so the assignment rule does not see it.
    A generic name that stores the same fallback is reported when it is
    later passed as the key: `key = getenv("WEBHOOK_SECRET", "")` then
    `hmac.new(key, body)`. The algorithm argument and later arguments are
    not the key. A non-empty hard-coded key stays out, matching the
    assignment rule.
    """
    solid = solid_strings(text)
    for pattern, key_at in HMAC_KEY_CALLS:
        for match in pattern.finditer(solid):
            open_at = match.end() - 1
            end = _bracket_match(solid, open_at, True)
            if end is None:
                continue
            key_expr = _hmac_key_expression(top_level_commas(text[open_at + 1:end]), key_at)
            if key_expr is None:
                continue
            detail = _hmac_key_detail(key_expr, fallback_names)
            if detail is not None:
                return detail
    return None


def _depth0_assign(text: str) -> Optional[int]:
    """Index of a depth-0 `=` that is not `==`, `=>`, or an augmented assign."""
    solid = solid_strings(text)
    depth = 0
    index = 0
    while index < len(solid):
        char = solid[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "=" and depth == 0:
            prev = solid[index - 1] if index else ""
            nxt = solid[index + 1] if index + 1 < len(solid) else ""
            if prev not in "=!<>+-*/%&|?^" and nxt not in "=>":
                return index
        index += 1
    return None


def _wrapped(text: str, open_ch: str, close_ch: str) -> Optional[str]:
    """Interior when text is one matching pair, else None."""
    raw = text.strip()
    if len(raw) < 2 or raw[0] != open_ch or raw[-1] != close_ch:
        return None
    solid = solid_strings(raw)
    depth = 0
    for index, char in enumerate(solid):
        if char == open_ch:
            depth += 1
        elif char == close_ch:
            depth -= 1
            if depth == 0 and index != len(solid) - 1:
                return None
            if depth < 0:
                return None
    if depth != 0:
        return None
    return raw[1:-1].strip()


def _prop_key(text: str) -> Optional[str]:
    """Object key text, or None when it is not a name or a string."""
    stripped = text.strip()
    name = re.fullmatch(r"(" + IDENT + r")", stripped)
    if name:
        return name.group(1)
    quoted = re.fullmatch(r"""["'`]([^"'`\\]*)["'`]""", stripped)
    if quoted:
        return quoted.group(1)
    return None


def _binding_name(target: str) -> Tuple[Optional[str], bool]:
    """The name bound by one unpacking target, and whether it is starred."""
    text = target.strip()
    starred = text.startswith("...") or (text.startswith("*") and not text.startswith("**"))
    if text.startswith("..."):
        text = text[3:].strip()
    elif starred:
        text = text[1:].strip()
    default_at = _depth0_assign(text)
    if default_at is not None:
        text = text[:default_at].strip()
    name = re.fullmatch(r"(" + IDENT + r")", text.strip())
    if name is None:
        return None, starred
    return name.group(1), starred


def _pair_targets(targets: List[str], values: List[str]) -> List[Tuple[str, str]]:
    """Pair unpacking targets with the expressions that initialize them.

    A starred target keeps only the middle values. Targets after the star
    take that many values from the end, so `unused, *expected, made = None,
    None, digest` binds `made` to the digest and `expected` to `None`.
    Two stars are not paired.
    """
    occupied = [target for target in targets if target.strip()]
    star_at = []  # type: List[int]
    for index, target in enumerate(occupied):
        _name, starred = _binding_name(target)
        if starred:
            star_at.append(index)
    if len(star_at) > 1:
        return []
    if not star_at:
        pairs = []  # type: List[Tuple[str, str]]
        cursor = 0
        for target in targets:
            name, _starred = _binding_name(target)
            if cursor >= len(values):
                break
            if name is not None:
                pairs.append((name, values[cursor].strip()))
            cursor += 1
        return pairs
    index = star_at[0]
    before = occupied[:index]
    star = occupied[index]
    after = occupied[index + 1:]
    cleaned = [item.strip() for item in values]
    if cleaned and cleaned[-1] == '':
        cleaned = cleaned[:-1]
    if len(cleaned) < len(before) + len(after):
        return []
    head = cleaned[:len(before)]
    if after:
        tail = cleaned[len(cleaned) - len(after):]
        middle = cleaned[len(before):len(cleaned) - len(after)]
    else:
        tail = []  # type: List[str]
        middle = cleaned[len(before):]
    pairs = []
    for target, expr in zip(before, head):
        name, starred = _binding_name(target)
        if name is not None and not starred:
            pairs.append((name, expr))
    name, starred = _binding_name(star)
    if starred and name is not None:
        pairs.append((name, ", ".join(middle) if middle else "None"))
    for target, expr in zip(after, tail):
        name, starred = _binding_name(target)
        if name is not None and not starred:
            pairs.append((name, expr))
    return pairs


def _object_unpack(left: str, right: str) -> Optional[List[Tuple[str, str]]]:
    """Names bound by `{key: name} = {key: expr}` and each initializer."""
    bindings = _wrapped(left, "{", "}")
    literal = _wrapped(right, "{", "}")
    if bindings is None or literal is None:
        return None
    props = {}  # type: Dict[str, str]
    for part in top_level_commas(literal):
        piece = part.strip()
        if not piece:
            continue
        if piece.startswith("..."):
            return None
        colon = _colon_at_depth0(piece)
        if colon is None:
            key = _prop_key(piece)
            if key is None:
                return None
            props[key] = key
            continue
        key = _prop_key(piece[:colon])
        if key is None:
            return None
        props[key] = piece[colon + 1:].strip()
    pairs = []  # type: List[Tuple[str, str]]
    for part in top_level_commas(bindings):
        piece = part.strip()
        if not piece or piece.startswith("..."):
            continue
        default_at = _depth0_assign(piece)
        core = piece[:default_at].strip() if default_at is not None else piece
        colon = _colon_at_depth0(core)
        if colon is None:
            key = _prop_key(core)
            bound = key
        else:
            key = _prop_key(core[:colon])
            bound_name, _starred = _binding_name(core[colon + 1:])
            bound = bound_name
        if key is None or bound is None or key not in props:
            continue
        pairs.append((bound, props[key]))
    return pairs or None


def _unpack_pairs(line: str, lang: str) -> Optional[List[Tuple[str, str]]]:
    """Each name in an unpacking assignment and the expression that initializes it.

    `expected, unused = hmac.new(key, body).hexdigest(), None` binds
    `expected` to the digest. A JavaScript array or object pattern does the
    same. A single target, and `a = b = value`, stay on the other paths.
    """
    stripped = line.strip().rstrip(";").strip()
    head = re.match(r"\A(?:export\s+)?(?:const|let|var)\s+", stripped)
    body = stripped[head.end():] if head else stripped
    eq = _depth0_assign(body)
    if eq is None:
        return None
    left = body[:eq].strip()
    right = body[eq + 1:].strip()
    if not left or not right:
        return None
    if left.startswith("{"):
        if lang != "js":
            return None
        return _object_unpack(left, right)
    bracketed = left.startswith("[") or left.startswith("(")
    has_comma = "," in solid_strings(left)
    if not bracketed and not has_comma:
        return None
    if lang == "js" and not left.startswith("["):
        return None
    inner = _wrapped(left, "(", ")")
    if inner is None:
        inner = _wrapped(left, "[", "]")
    targets = [part.strip() for part in top_level_commas(inner if inner is not None else left)]
    right_inner = _wrapped(right, "(", ")")
    if right_inner is None:
        right_inner = _wrapped(right, "[", "]")
    if right_inner is None and "," not in solid_strings(right):
        return None
    values = [part.strip() for part in top_level_commas(right_inner if right_inner is not None else right)]
    pairs = _pair_targets(targets, values)
    return pairs or None


def assignment_chain(text: str) -> Optional[Tuple[List[str], str]]:
    """Bare or dotted targets and the final value of `a = self.b = value`.

    One target is an ordinary assignment. Two or more targets share that
    final value, including a property such as `self.saved`. `==` and `=>`
    stay comparisons and arrows.
    """
    head = re.match(r"\A\s*" + DECL, text)
    if head is None:
        return None
    rest = text[head.end():]
    names: List[str] = []
    while True:
        match = _CHAIN_ONE.match(rest)
        if match is None:
            break
        names.append(match.group(1))
        rest = rest[match.end():]
    if not names:
        return None
    return names, rest


def _secret_on_plain_rhs(name: str, rhs: str) -> Optional[str]:
    """Empty string or literal fallback assigned to one secret-named target."""
    if not SECRET_NAME.search(name):
        return None
    if EMPTY_LITERAL.match(rhs):
        return "%s is set to an empty string" % name
    if _has_fallback(rhs):
        return "%s falls back to a literal value when no secret is configured" % name
    return None


def rule_secret(text: str, fallback_names: Optional[Dict[str, str]] = None) -> Optional[str]:
    chain = assignment_chain(text)
    if chain is not None and len(chain[0]) >= 2:
        names, rhs = chain
        for name in names:
            detail = _secret_on_plain_rhs(name.split(".")[-1], rhs)
            if detail is not None:
                return detail
        return rule_parameter_secret(text) or rule_hmac_key_fallback(text, fallback_names)
    m = ASSIGN_DOTTED.match(text)
    if not m:
        return (rule_destructured_secret(text) or rule_parameter_secret(text)
                or rule_hmac_key_fallback(text, fallback_names))
    name = m.group(1).split(".")[-1]
    if SECRET_NAME.search(name):
        rhs = m.group(2)
        # `webhookSecret ||= "dev"` and `webhookSecret ??= "dev"` supply a
        # literal when the name is empty or nullish. A plain `= "dev"` is a
        # hard-coded secret and stays out of this rule.
        between = text[m.end(1):m.start(2)]
        if "||=" in between or "??=" in between:
            kind = _default_kind(rhs)
            if kind == "empty":
                return "%s is set to an empty string" % name
            if kind is not None:
                return "%s falls back to a literal value when no secret is configured" % name
        elif EMPTY_LITERAL.match(rhs):
            return "%s is set to an empty string" % name
        elif _has_fallback(rhs):
            return "%s falls back to a literal value when no secret is configured" % name
    # `const verify = (body, webhookSecret = "") => body` is an assignment
    # whose name is not a secret. The parameter default still is. An HMAC
    # constructor can also carry the fallback in its key argument.
    return rule_parameter_secret(text) or rule_hmac_key_fallback(text, fallback_names)


def left_operand(text: str) -> str:
    end = len(text.rstrip())
    start = end
    while start > 0 and text[start - 1] not in OPERAND_STOP:
        start -= 1
    return text[start:end]


def right_operand(text: str) -> str:
    start = len(text) - len(text.lstrip())
    end = start
    while end < len(text) and text[end] not in OPERAND_STOP:
        end += 1
    return text[start:end]


def solid_strings(text: str) -> str:
    """Fill each string literal with a non-stop character, same length."""
    return QUOTED.sub(lambda q: "x" * len(q.group(0)), text)


def _bracket_match(solid: str, index: int, forward: bool) -> Optional[int]:
    """Index of the bracket that pairs with the one at index, or None."""
    opens, closes = "([", ")]"
    depth = 0
    step = 1 if forward else -1
    i = index
    while 0 <= i < len(solid):
        c = solid[i]
        if c in (opens if forward else closes):
            depth += 1
        elif c in (closes if forward else opens):
            depth -= 1
            if depth == 0:
                return i
        i += step
    return None


def _walk_back(solid: str, start: int) -> int:
    """Move start left over one operand piece; bracketed groups stay whole.

    A TypeScript postfix `!` (`signature!`) belongs to the operand. `!=`
    is a comparison, so a `!` followed by a single `=` stays a boundary.
    A `!` glued to `==` or `===` (`signature!===candidate`) is still the
    postfix: that text is `signature! === candidate`, not `!==`.
    """
    while start > 0:
        c = solid[start - 1]
        if c in ")]":
            j = _bracket_match(solid, start - 1, False)
            if j is not None:
                start = j
                continue
        if c == "!":
            nxt = solid[start:start + 3]
            glued_equal = nxt.startswith("==")
            real_not_equal = start < len(solid) and solid[start] == "=" and not glued_equal
            if not real_not_equal:
                j = start - 1
                while j > 0 and solid[j - 1] == "!":
                    j -= 1
                prev = solid[j - 1] if j > 0 else ""
                if prev.isalnum() or prev in ")]_":
                    start = j
                    continue
        if c in OPERAND_STOP:
            break
        start -= 1
    return start


def top_level(operand: str) -> str:
    """Operand text with nested bracket contents removed.

    Outer brackets that wrap the whole operand are opened first. A call such
    as compute(len(payload), payload) becomes compute(), so a length call
    nested in an argument does not make the whole operand a length.
    """
    solid = solid_strings(operand.strip())
    while solid.startswith("(") and _bracket_match(solid, 0, True) == len(solid) - 1:
        solid = solid[1:-1].strip()
    out = []
    depth = 0
    for c in solid:
        if c in "([":
            if depth == 0:
                out.append(c)
            depth += 1
        elif c in ")]" and depth > 0:
            depth -= 1
            if depth == 0:
                out.append(c)
        elif depth == 0:
            out.append(c)
    return "".join(out)


def _walk_forward(solid: str, end: int) -> int:
    """Move end right over one operand piece; bracketed groups stay whole."""
    n = len(solid)
    while end < n:
        c = solid[end]
        if c in "([":
            j = _bracket_match(solid, end, True)
            if j is not None:
                end = j + 1
                continue
        if c in OPERAND_STOP:
            break
        end += 1
    return end


_ASSERTION_WORDS = ("satisfies", "as")


def _assertion_word_ending_at(solid: str, index: int) -> Optional[str]:
    """`as` or `satisfies` ending at index, when it is a whole word."""
    for word in _ASSERTION_WORDS:
        start = index - len(word)
        if start < 0 or solid[start:index] != word:
            continue
        before = solid[start - 1] if start else ""
        if before.isalnum() or before in "_$":
            continue
        return word
    return None


def _postfix_bang(solid: str, index: int) -> bool:
    """True when index is just after a TypeScript postfix `!`, not `!=`."""
    if index <= 0 or solid[index - 1] != "!":
        return False
    if index < len(solid) and solid[index] == "=" and not solid.startswith("==", index):
        return False
    j = index - 1
    while j > 0 and solid[j - 1] == "!":
        j -= 1
    prev = solid[j - 1] if j > 0 else ""
    return bool(prev.isalnum() or prev in ")]_")


def _assertion_word_starting_at(solid: str, index: int) -> Optional[str]:
    """`as` or `satisfies` starting at index, when it is a whole word."""
    for word in _ASSERTION_WORDS:
        end = index + len(word)
        if solid[index:end] != word:
            continue
        after = solid[end] if end < len(solid) else ""
        if after.isalnum() or after in "_$":
            continue
        return word
    return None


def _angle_match_back(solid: str, index: int) -> Optional[int]:
    """Index of the `<` that pairs with the `>` at index, or None.

    Nested brackets count. A `>` followed by `=` is an arrow, not a generic.
    """
    if index < 0 or index >= len(solid) or solid[index] != ">":
        return None
    if index + 1 < len(solid) and solid[index + 1] == "=":
        return None
    depth = 0
    i = index
    while i >= 0:
        c = solid[i]
        if c == ">":
            depth += 1
        elif c == "<":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _assertion_keyword_before_type(solid: str, end: int) -> Optional[int]:
    """Start of `as` or `satisfies` when a type expression ends at end.

    Unions (`string | undefined`), intersections (`string & Brand`), and
    generics (`Promise<string>`, including nested `<>`) stay in the type.
    `||` and `&&` are value operators, so they stop the walk. None means
    no assertion keyword sits in front of that type.
    """
    i = end
    for _ in range(len(solid) + 1):
        while i > 0 and solid[i - 1] in " \t":
            i -= 1
        word = _assertion_word_ending_at(solid, i)
        if word is not None:
            return i - len(word)
        if i == 0:
            return None
        prev = i
        c = solid[i - 1]
        if c == ">":
            j = _angle_match_back(solid, i - 1)
            if j is None:
                return None
            i = j
        elif c in "|&":
            if i >= 2 and solid[i - 2] == c:
                return None
            i -= 1
        else:
            i = _walk_back(solid, i)
            if i == prev:
                return None
        if i >= prev:
            return None
    return None


def expression_operand(solid: str, pos: int, left: bool, join_assertions: bool = False) -> Tuple[int, int]:
    """Bounds of the whole operand next to a comparison at pos.

    solid is the line with string literals filled, so text such as the "=" in
    "sha256=" does not end the operand. A "+" between parts joins them with
    any spacing, so header == "sha256=" +digest yields the full right side.
    When join_assertions is set, an unparenthesized `as` or `satisfies`
    stays on the operand, including a composite type, so
    `signature as string | undefined === candidate` still includes `signature`.
    """
    n = len(solid)
    if left:
        end = pos
        while end > 0 and solid[end - 1] in " \t":
            end -= 1
        start = end
        if join_assertions:
            # A composite type sits between the keyword and the comparison.
            # Land just left of the keyword so the next walk still takes the
            # value (`signature`, `signature!`, or a `+` piece).
            keyword = _assertion_keyword_before_type(solid, end)
            if keyword is not None:
                k = keyword
                while k > 0 and solid[k - 1] in " \t":
                    k -= 1
                blocked = k == 0 or (
                    solid[k - 1] in OPERAND_STOP and not _postfix_bang(solid, k))
                start = keyword if blocked else k
        while True:
            start = _walk_back(solid, start)
            k = start
            joined = start < end and solid[start] == "+"
            if not joined:
                # The piece does not start with "+": look for a "+" or a
                # TypeScript `as` / `satisfies` before it.
                while k > 0 and solid[k - 1] in " \t":
                    k -= 1
                if k > 0 and solid[k - 1] == "+":
                    k -= 1
                    joined = True
                elif join_assertions:
                    word = _assertion_word_ending_at(solid, k)
                    if word is not None:
                        k -= len(word)
                        joined = True
            if not joined:
                break
            while k > 0 and solid[k - 1] in " \t":
                k -= 1
            # A postfix `!` (`signature! as string`) belongs to the name.
            if k == 0 or (solid[k - 1] in OPERAND_STOP and not (join_assertions and _postfix_bang(solid, k))):
                break
            start = k
        return start, end
    start = pos
    while start < n and solid[start] in " \t":
        start += 1
    end = start
    while True:
        end = _walk_forward(solid, end)
        k = end
        joined = end > start and solid[end - 1] == "+"
        if not joined:
            # The piece does not end with "+": look for a "+" or a
            # TypeScript `as` / `satisfies` after it.
            while k < n and solid[k] in " \t":
                k += 1
            word = _assertion_word_starting_at(solid, k) if join_assertions else None
            if word is not None:
                k += len(word)
                joined = True
            elif k < n and solid[k] == "+":
                k += 1
                joined = True
        if not joined:
            break
        while k < n and solid[k] in " \t":
            k += 1
        if k >= n or solid[k] in OPERAND_STOP:
            break
        end = k
    return start, end


# Names for signature metadata, such as signature_algorithm, digest_size or
# sig_version. They are configuration values, not secrets, so a plain
# comparison of them is not a timing leak.
_METADATA_WORDS = ("algorithm", "algo", "alg", "version", "size", "length", "len", "type",
                   "kind", "scheme", "method", "format", "encoding", "count")
# The suffix follows "_" in any case (signature_Algorithm, SIG_ALG), or starts
# a camel-case word: after a lower-case letter or digit in any case (sigVersion,
# signatureALG), or after an acronym as Upper+lower (HMACType).
SIG_METADATA = re.compile(
    r"_(?i:%s)\Z|(?<=[a-z0-9])(?:%s)\Z|(?<=[A-Z])(?:%s)\Z" % (
        "|".join(_METADATA_WORDS),
        "|".join("[%s](?i:%s)" % (w[0].upper(), w[1:]) for w in _METADATA_WORDS),
        "|".join(w.capitalize() for w in _METADATA_WORDS)))


def _short_sig(name: str) -> bool:
    """True when name holds the short word sig, in any case.

    sigHeader stays a match: the capital H starts a new word. signal and
    SIGNAL stay out: the extra letters continue the same word. SIG_HEADER
    matches because the underscore ends the short word.
    """
    for match in re.finditer(r"(?i)sig", name):
        start = match.start()
        end = match.end()
        if start and name[start - 1].isalnum():
            continue
        if end == len(name):
            return True
        nxt = name[end]
        if nxt.islower() or nxt.isdigit():
            continue
        if nxt.isupper() and name[start:end].isupper():
            index = end
            while index < len(name) and name[index].isupper():
                index += 1
            if index == len(name) or not name[index].islower():
                continue
        return True
    return False


_VALIDITY_WORDS = frozenset({
    "valid", "validated", "validity", "verify", "verifies", "verified",
})
_SIGNATURE_WORDS = frozenset({
    "signature", "signatures", "digest", "digests", "sig",
    "hmac", "hmacs", "mac", "macs",
})
_MAC_NON_SIG_WORDS = frozenset({
    "address", "addresses", "addr", "os", "book", "mini", "device",
    "eth", "ethernet", "wifi", "nic", "iface", "interface", "hw", "hardware",
    "vendor", "oui",
})
_HMAC_NON_VALUE_PREFIXES = frozenset({
    "is", "has", "was", "are", "can", "should", "does", "did",
    "use", "uses", "using", "enable", "enables", "disable", "disables",
    "require", "requires", "check", "checks", "validate", "validates",
    "verify", "verifies", "skip", "skips", "allow", "allows",
    "with", "without", "no", "num", "count", "max", "min",
})
_HMAC_TAIL_VALUE_WORDS = frozenset({
    "value", "values", "val", "vals", "hex", "hexdigest",
    "bytes", "byte", "base", "raw", "header", "headers",
    "tag", "tags", "token", "tokens", "hash", "hashes",
    "buf", "buffer", "str", "string", "out", "output",
    "expected", "actual", "received", "computed", "calculated",
    "provided", "supplied", "incoming", "candidate", "parsed",
    "decoded", "encoded", "verified", "validated",
    "body", "payload", "webhook", "request", "req",
    "sha", "md", "blake", "ripemd", "keccak",
})
_MAC_SIG_CONTEXT_WORDS = frozenset({
    "expected", "actual", "received", "computed", "calculated",
    "provided", "supplied", "incoming", "candidate", "verified", "validated",
    "signed", "webhook", "payload", "body", "request", "req", "header", "headers",
    "msg", "message", "value", "values", "val", "vals", "hex", "hexdigest",
    "bytes", "byte", "base", "raw", "tag", "tags", "token", "tokens",
    "hash", "hashes", "buf", "buffer", "str", "string", "out", "output",
    "parsed", "decoded", "encoded", "sha", "md", "blake", "ripemd", "keccak",
    "auth", "hmac", "hmacs",
})


def _name_words(name: str) -> List[str]:
    """Words in a snake_case or camelCase identifier."""
    words = []  # type: List[str]
    for piece in name.split("_"):
        if not piece:
            continue
        found = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+", piece)
        words.extend(found or [piece])
    return [word.lower() for word in words]


_PREDICATE_PREFIXES = frozenset({
    "is", "has", "was", "are", "can", "should", "does", "did",
})


def _validity_predicate(name: str) -> bool:
    """True when the name is a boolean check, not signature bytes.

    `isSignatureValid` and `verifySignature` report whether a check passed.
    A past participle in front of the noun does not: `verifiedSignature`
    and `validatedDigest` still name the bytes. `expectedSignature` does too.
    """
    words = _name_words(name)
    if not words:
        return False
    if not any(word in _SIGNATURE_WORDS for word in words):
        return False
    if not any(word in _VALIDITY_WORDS for word in words):
        return False
    if words[0] in _PREDICATE_PREFIXES or words[0] in ("verify", "verifies"):
        return True
    return words[-1] in _VALIDITY_WORDS


def _hmac_tail_valid(tail: List[str]) -> bool:
    """True when every word after hmac/mac denotes a value, hash, or index."""
    for idx, word in enumerate(tail):
        if word in _HMAC_TAIL_VALUE_WORDS or word.isdigit():
            continue
        if word == "b" and (
            (idx + 1 < len(tail) and tail[idx + 1] == "64")
            or (idx > 0 and tail[idx - 1] == "2")
        ):
            continue
        if word == "s" and idx > 0 and tail[idx - 1] == "2":
            continue
        return False
    return True


def _hmac_or_mac_sig_name(words: List[str]) -> bool:
    """True when words name an HMAC/MAC signature value, not config or unrelated nouns."""
    if not words or words[0] in _HMAC_NON_VALUE_PREFIXES:
        return False
    hmac_idx = -1
    mac_idx = -1
    for idx, word in enumerate(words):
        if word in ("hmac", "hmacs"):
            hmac_idx = idx
        elif word in ("mac", "macs"):
            mac_idx = idx
    if hmac_idx >= 0:
        return _hmac_tail_valid(words[hmac_idx + 1:])
    if mac_idx >= 0:
        if any(word in _MAC_NON_SIG_WORDS for word in words):
            return False
        tail = words[mac_idx + 1:]
        if not _hmac_tail_valid(tail):
            return False
        other_words = words[:mac_idx] + tail
        return any(word in _MAC_SIG_CONTEXT_WORDS for word in other_words)
    return False


def sig_name(name: str) -> bool:
    """A name that holds a signature, digest, or HMAC/MAC value, not its metadata."""
    if _validity_predicate(name):
        return False
    lower = name.lower()
    words = _name_words(name)
    if not ("signature" in lower or "digest" in lower or _short_sig(name) or _hmac_or_mac_sig_name(words)):
        return False
    return not SIG_METADATA.search(name)


# An operand that is only one string literal, with no interpolation: a value
# such as "signature.created", not an accessor such as headers.get("X-Signature").
# f-strings and templates with ${...} are left out, because they run code.
VALUE_LITERAL = re.compile(
    r"\A(?:(?:[rRuU]|[bB][rR]?|[rR][bB])?(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')"
    r"|`(?:\\.|[^`\\$]|\$(?!\{))*`)\Z"
)


def _non_data_chain_receivers(bare: str) -> Dict[str, int]:
    """Count names whose call chain ends in a boolean or metadata method.

    `signature.lower().isascii()` ends in isascii, so signature is counted.
    `signature.replace("sha256=", "")` ends in replace, so it is not counted.
    `signature.charCodeAt(i)` ends in charCodeAt, so it is not counted.
    A call with nested parentheses is left uncounted, so the name stays data.
    """
    counts = {}  # type: Dict[str, int]
    chain = re.compile(
        r"(?<![\w.$])(" + IDENT + r")"
        r"((?:\s*\.\s*" + IDENT + r"\s*\([^()]*\))+)"
    )
    method = re.compile(r"\.\s*(" + IDENT + r")\s*\(")
    for match in chain.finditer(bare):
        methods = method.findall(match.group(2))
        if methods and methods[-1] in NON_DATA_METHODS:
            name = match.group(1)
            counts[name] = counts.get(name, 0) + 1
    return counts


def _sig_name_is_data(operand: str) -> bool:
    """True when a signature name in the operand is still signature bytes.

    Words inside strings count, so `headers.get("X-Signature")` is a signature
    read. `signature.lower()`, `signature.replace("sha256=", "")` and
    `signature.slice(7)` are still the signature text. `signature.charCodeAt(i)`
    and `signature.codePointAt(i)` are still signature data. `signature.isascii()`
    and `signature.lower().isascii()` are booleans. The name is not signature
    data only when every use is a chain that ends in a known non-data method.
    """
    if not any(sig_name(n) for n in re.findall(IDENT, operand)):
        return False
    bare = mask_strings(operand)
    code_names = [n for n in re.findall(IDENT, bare) if sig_name(n)]
    if not code_names:
        # The signature word was only inside a string.
        return True
    # A method such as hexdigest() is itself signature data. Only a receiver
    # of a chain that ends in a known non-data method is not.
    recv_counts = _non_data_chain_receivers(bare)
    seen = {}  # type: Dict[str, int]
    for name in code_names:
        seen[name] = seen.get(name, 0) + 1
    for name, count in seen.items():
        if count > recv_counts.get(name, 0):
            return True
    return False


def sig_like(operand: str, minted: Set[str], lang: str = "py") -> bool:
    # A standalone value literal, such as event_type == "signature", is an
    # enum or event name, not a signature.
    if VALUE_LITERAL.match(operand.strip().strip("()!:;").strip()):
        return False
    # Other words inside strings count, such as a "X-Signature" header name.
    # A boolean method on a signature name does not.
    if _sig_name_is_data(operand):
        return True
    if operand.strip("()!:;") in minted:
        return True
    # A minted value under a value-preserving method, such as
    # expected.lower() or expected.toLowerCase(), is still the signature.
    # Boolean and metadata methods are not.
    if value_preserving_minted(operand, minted, lang):
        return True
    # A concatenation such as "sha256=" + expected is signature-like when
    # one of its parts was minted in this function.
    bare, replaced = _mask_minted_properties(mask_strings(operand), minted)
    return "+" in operand and bool(names_in(bare) & _allows_minted(minted, replaced))


FSTRING_PREFIX = re.compile(r"(?<![A-Za-z0-9_])[rRbBuU]?[fF][rRbB]?\Z")
# Any Python string prefix (f, rb, u, ...) directly before a quote.
STRING_PREFIX = re.compile(r"(?<![A-Za-z0-9_$])(?:[rRbBuU]?[fF][rRbB]?|[rR][bB]?|[bB][rR]?|[uU])\Z")


def interpolations(body: str, js: bool) -> List[Tuple[int, int]]:
    """Spans of executable expressions inside an f-string or template body."""
    spans: List[Tuple[int, int]] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if js and ch == "\\":
            i += 2
            continue
        if js:
            opens = body.startswith("${", i)
            start = i + 2
        else:
            if body.startswith("{{", i) or body.startswith("}}", i):
                i += 2
                continue
            opens = ch == "{"
            start = i + 1
        if not opens:
            i += 1
            continue
        depth = 1
        j = start
        while j < len(body) and depth:
            if body[j] in "\"'`":
                # A string inside the expression: its braces are text.
                q = QUOTED.match(body, j)
                if q:
                    j = q.end()
                    continue
            if body[j] == "{":
                depth += 1
            elif body[j] == "}":
                depth -= 1
            j += 1
        end = j - 1 if depth == 0 else len(body)
        spans.append((start, end))
        i = j
    return spans


def _blank_conversion(field: str) -> str:
    """Blank Python f-string conversion markers (`!s`, `!r`, `!a`) recursively.

    In `f"{made!s}"` the `!s` asks for str(made). It is not a name the
    field reads. The marker sits at bracket depth 0, right after the
    expression, and is followed by the end of the field or a `:` format
    spec. `!=` is a comparison and stays. Nested replacement fields inside
    a format spec, such as `f"{header:{width!s}}"`, are blanked the same way.
    """
    depth = 0
    i = 0
    colon = -1
    chars = list(field)
    while i < len(field):
        ch = field[i]
        if ch in "\"'":
            q = QUOTED.match(field, i)
            if q:
                i = q.end()
                continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0:
            if ch == "!" and re.match(r"![sra]\s*(?::|\Z)", field[i:]):
                chars[i] = " "
                chars[i + 1] = " "
                m = re.match(r"![sra]\s*:", field[i:])
                if m:
                    colon = i + m.end() - 1
                break
            if ch == ":":
                colon = i
                break
        i += 1
    if colon >= 0:
        spec = field[colon + 1:]
        for a, b in interpolations(spec, False):
            chars[colon + 1 + a:colon + 1 + b] = _blank_conversion(spec[a:b])
    return "".join(chars)


def mask_strings(text: str) -> str:
    """Blank out literal string text; keep f-string and template interpolations."""
    out = []
    pos = 0
    for q in QUOTED.finditer(text):
        lit = q.group(0)
        before = text[pos:q.start()]
        prefix = STRING_PREFIX.search(text[:q.start()]) if lit[0] != "`" else None
        if prefix and prefix.start() >= pos:
            # A string prefix such as f or rb is part of the literal, not a
            # name that the expression reads.
            before = before[:len(before) - len(prefix.group(0))] + " " * len(prefix.group(0))
        out.append(before)
        pos = q.end()
        js = lit[0] == "`"
        if js or FSTRING_PREFIX.search(text[:q.start()]):
            delim = _string_delim(lit) if not js else 1
            body = lit[delim:-delim]
            masked = [" "] * len(lit)
            for a, b in interpolations(body, js):
                field = body[a:b] if js else _blank_conversion(body[a:b])
                masked[a + delim:b + delim] = mask_strings(field)
            out.append("".join(masked))
        else:
            out.append(" " * len(lit))
    out.append(text[pos:])
    return "".join(out)


def _locale_compare_against_zero(lop: str, rop: str, minted: Set[str]) -> bool:
    """True when one side is signature.localeCompare(...) and the other is 0.

    localeCompare returns the comparison result. `=== 0` means the strings
    are equal. That is a plain compare, not a numeric check. The argument
    may itself be a call, as in `signature.localeCompare(expected.trim())`.
    """
    def is_zero(operand: str) -> bool:
        return re.fullmatch(r"[+-]?0", operand.strip("()!:;")) is not None

    def is_locale_compare(operand: str) -> bool:
        bare = mask_strings(_unwrap_parens(operand).strip("!:;"))
        # Match a balanced localeCompare(...) that ends the operand.
        # `[^()]*` missed `expected.trim()` and `normalize(expected)`.
        for match in re.finditer(r"\.localeCompare\s*\(", bare):
            close = _bracket_match(bare, match.end() - 1, True)
            if close is None or bare[close + 1:].strip():
                continue
            return sig_like(operand, minted)
        return False

    return (is_locale_compare(lop) and is_zero(rop)) or (is_locale_compare(rop) and is_zero(lop))


def _interpolation_field(text: str, pos: int) -> Optional[Tuple[int, int]]:
    """Span of the innermost f-string field or template interpolation at pos."""
    found: Optional[Tuple[int, int]] = None
    base = 0
    for _ in range(MAX_CALLS):
        inner = None
        for q in QUOTED.finditer(text):
            if not q.start() <= pos < q.end():
                continue
            lit = q.group(0)
            js = lit[0] == "`"
            if not (js or FSTRING_PREFIX.search(text[:q.start()])):
                break
            delim = _string_delim(lit) if not js else 1
            for a, b in interpolations(lit[delim:-delim], js):
                a += q.start() + delim
                b += q.start() + delim
                if a <= pos < b:
                    inner = (a, b)
                    break
            break
        if inner is None:
            break
        found = (base + inner[0], base + inner[1])
        base += inner[0]
        pos -= inner[0]
        text = text[inner[0]:inner[1]]
    return found


def rule_compare(text: str, minted: Set[str], lang: str = "py") -> Optional[str]:
    # Operators inside literal string text are not comparisons; operators
    # inside f-string or template-literal interpolations still run.
    # A JavaScript regex literal is data too: /signature==expected/ is not
    # a comparison. mask_strings leaves that text in place.
    masked = mask_strings(text)
    if lang == "js":
        masked = mask_js_regex(masked)
    solid = solid_strings(text)
    literals = [(q.start(), q.end()) for q in QUOTED.finditer(text)]
    for m in itertools.islice(COMPARE.finditer(masked), MAX_CALLS):
        op_start, op_end = m.start(), m.end()
        # `signature!===candidate` matches `!==` and leaves a spare `=`.
        # The `!` is a TypeScript postfix and the operator is `===`.
        if (masked[op_start:op_end] == "!==" and op_end < len(masked)
                and masked[op_end] == "=" and masked[op_start + 1:op_start + 4] == "==="):
            op_start += 1
            op_end = op_start + 3
        left = text[:op_start]
        right = text[op_end:]
        field = _interpolation_field(text, op_start) if any(
            a <= op_start < b for a, b in literals) else None
        if field is not None:
            # Inside an f-string field or template interpolation: scan the
            # field as its own expression, so `"sha256=" + expected` stays
            # one operand there too.
            fa, fb = field
            sub = text[fa:fb]
            sub_solid = solid_strings(sub)
            a, b = expression_operand(sub_solid, op_start - fa, True, lang == "js")
            lop = sub[a:b]
            a, b = expression_operand(sub_solid, op_end - fa, False, lang == "js")
            rop = sub[a:b]
        elif any(a <= op_start < b for a, b in literals):
            # No field found: keep the character scan on the raw text.
            lop = left_operand(left)
            rop = right_operand(right)
        else:
            a, b = expression_operand(solid, op_start, True, lang == "js")
            lop = text[a:b]
            a, b = expression_operand(solid, op_end, False, lang == "js")
            rop = text[a:b]
        if lop == "" or rop == "":
            continue
        if re.search(r"\btypeof\s+[^\s]*\s*\Z", left):
            continue
        if PLAIN_LITERAL.match(lop.strip("()!:;")) or PLAIN_LITERAL.match(rop.strip("()!:;")):
            # localeCompare(...) === 0 is string equality. A bare number is not.
            if _locale_compare_against_zero(lop, rop, minted):
                return "a signature is compared with %s; use a constant-time compare" % text[op_start:op_end]
            continue
        if LENGTH.search(top_level(lop)) or LENGTH.search(top_level(rop)):
            continue
        if sig_like(lop, minted, lang) or sig_like(rop, minted, lang):
            return "a signature is compared with %s; use a constant-time compare" % text[op_start:op_end]
    return None


def _mask_code(text: str, lang: str) -> str:
    """Blank out string literals (and JS regex literals) while keeping interpolations."""
    masked = mask_strings(text)
    if lang == "js":
        masked = mask_js_regex(masked)
    return masked


def rule_reserialized(text: str, bodies: Set[str], lang: str, hashers: Optional[Set[str]] = None) -> Optional[str]:
    # Body-call text inside a literal string does not run; calls inside
    # f-string or template interpolations do. mask_strings keeps offsets.
    for m in itertools.islice(BODY_CALL.finditer(_mask_code(text, lang)), MAX_CALLS):
        args = split_args(text, m.end() - 1)
        if args is None:
            continue
        if m.group(2) and not hash_receiver(text[:m.start()], hashers or set()):
            continue  # update() on an object not known to be an HMAC or hash.
        name = m.group(1) or m.group(2) or m.group(3) or m.group(4)
        if m.group(4):
            # A hashlib constructor hashes its data argument directly; any
            # argument that is a re-serialized body counts.
            if any(RESERIALIZE.search(_mask_code(arg, lang)) or (names_in(arg) & bodies) for arg in args):
                return "%s is given a re-serialized body; use the raw request body" % name
            continue
        if m.group(3) and lang == 'py':
            kw = next((re.match(r"\A\s*msg\s*=\s*(.*)\Z", arg) for arg in args
                       if re.match(r"\A\s*msg\s*=", arg)), None)
            positional = [arg for arg in args if not re.match(r"\A\s*" + IDENT + r"\s*=", arg)]
            if kw:
                arg = kw.group(1)
            elif len(positional) >= 2:
                arg = positional[1]
            else:
                continue
        elif m.group(3):
            if len(args) < 2:
                continue
            arg = args[1]
        else:
            if not args:
                continue
            if m.group(1):
                payload, _header = _construct_payload_and_header(args)
                if payload is None:
                    continue
                arg = payload
            else:
                arg = args[0]
        if RESERIALIZE.search(_mask_code(arg, lang)) or (names_in(arg) & bodies):
            return "%s is given a re-serialized body; use the raw request body" % name
    return None


def _parse(text: str) -> ast.AST:
    """Parse source. An invalid escape is still valid input.

    Python 3.12 warns with SyntaxWarning. Python 3.11 uses DeprecationWarning
    for the same escape. The warning must not reach stderr.
    """
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.filterwarnings(
            "ignore", category=DeprecationWarning, message=r"invalid escape sequence")
        return ast.parse(text)


def unconditional_python_assignments(text: str) -> Dict[Tuple[int, str], Set[str]]:
    """Find simple assignments executed directly in a module or function body.

    Branches and invalid snippets are deliberately excluded. Their control flow
    cannot safely justify discarding provenance in this line-oriented scanner.
    """
    try:
        tree = _parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}
    direct: Dict[Tuple[int, str], Set[str]] = {}
    statement_counts: Dict[int, int] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.stmt):
            statement_counts[node.lineno] = statement_counts.get(node.lineno, 0) + 1
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for stmt in node.body:
            if stmt.end_lineno != stmt.lineno or statement_counts[stmt.lineno] != 1:
                continue
            if isinstance(stmt, ast.Assign) and stmt.targets and all(
                    isinstance(target, ast.Name) for target in stmt.targets):
                # `made = expected = hmac.new(...).digest()` has one value
                # and every target. Each name reads that value, not the others.
                reads = {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
                for target in stmt.targets:
                    direct[(stmt.lineno, target.id)] = reads
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                direct[(stmt.lineno, stmt.target.id)] = {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Attribute) and stmt.value is not None:
                key = dotted_name(stmt.target)
                if key:
                    reads = {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
                    reads |= {name for name in map(dotted_name, ast.walk(stmt.value)) if name}
                    direct[(stmt.lineno, key)] = reads
            elif isinstance(stmt, ast.Assign) and stmt.targets:
                # `made = self.saved = ...` and `self.ctx = ...`: reads include
                # dotted names, so self.ctx = self.ctx.copy() still reads the old value.
                keys = _dotted_assign_keys(stmt.targets)
                if keys:
                    reads = {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
                    reads |= {name for name in map(dotted_name, ast.walk(stmt.value)) if name}
                    for key in keys:
                        direct[(stmt.lineno, key)] = reads
    return direct


_PY_COMPOUND_NODES = tuple(
    node for node in (
        ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith,
        ast.Try, getattr(ast, "TryStar", None), getattr(ast, "Match", None),
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
    )
    if node is not None
)


def _direct_body_lines(text: str) -> Set[int]:
    """Lines that sit directly in a module or function body.

    A statement inside `if`, `for`, `while`, `try`, or `with` is absent.
    A semicolon split on an absent line must not clear provenance, because
    that assignment may not run.
    """
    try:
        tree = _parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    lines: Set[int] = set()

    def mark(statements: List[ast.stmt]) -> None:
        for stmt in statements:
            if not isinstance(stmt, _PY_COMPOUND_NODES):
                lineno = getattr(stmt, "lineno", None)
                if lineno:
                    lines.add(lineno)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                mark(stmt.body)

    mark(tree.body)
    return lines


def _dotted_assign_keys(targets: List[ast.AST]) -> Optional[List[str]]:
    """Target names when every target is a bare name or a dotted property.

    None when any target is something else, or when every target is a bare
    name. The bare-name path keeps its own read set.
    """
    keys: List[str] = []
    dotted = False
    for target in targets:
        if isinstance(target, ast.Name):
            keys.append(target.id)
            continue
        key = dotted_name(target)
        if not key:
            return None
        dotted = True
        keys.append(key)
    if not dotted:
        return None
    return keys


def dotted_name(node: ast.AST) -> Optional[str]:
    """self.ctx for an attribute chain on a plain name; None otherwise."""
    if not isinstance(node, ast.Attribute):
        return None
    parts = [node.attr]
    value = node.value
    while isinstance(value, ast.Attribute):
        parts.append(value.attr)
        value = value.value
    if not isinstance(value, ast.Name):
        return None
    parts.append(value.id)
    return ".".join(reversed(parts))


def _simple_assignment_reads(line: str) -> Optional[Set[str]]:
    """Names read by one simple assignment, or None when it is not one.

    A one-line function is split into these statements before the scan.
    The original source still has several statements on that physical line,
    so the whole-file assignment map skips them.
    """
    try:
        tree = _parse(line.lstrip())
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if len(tree.body) != 1:
        return None
    stmt = tree.body[0]
    if getattr(stmt, "end_lineno", stmt.lineno) != stmt.lineno:
        return None
    if isinstance(stmt, ast.Assign) and stmt.targets and all(
            isinstance(target, ast.Name) for target in stmt.targets):
        return {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
        return {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
    if isinstance(stmt, ast.Assign) and _dotted_assign_keys(stmt.targets):
        reads = {child.id for child in ast.walk(stmt.value) if isinstance(child, ast.Name)}
        reads |= {name for name in map(dotted_name, ast.walk(stmt.value)) if name}
        return reads
    return None


_PY_KEEP_WHOLE = re.compile(
    r"\A\s*(?:(?:async\s+)?(?:def|for|with)|class|if|elif|else|while|except|finally|try|match|case)\b"
)
_PY_BRANCH_HEAD = re.compile(
    r"\A\s*(?:(?:async\s+)?(?:for|with)|if|elif|else|while|except|finally|try|match|case)\b"
)
_JS_PAREN_CONTROL = re.compile(
    r"\A(\s*(?:\}\s*)?(?:(?:else\s+)?if|while|for(?:\s+await)?|with|catch))\s*\("
)
_JS_BARE_CONTROL = re.compile(
    r"\A(\s*(?:\}\s*)?(?:else|do|try|finally|catch))\b(?!\s*(?:if\b|:))"
)


def _js_blank_literals(line: str) -> str:
    """Blank strings, comments, and regexes. The result has the same length.

    Braces and semicolons in that text are not syntax. The code that remains
    keeps its original index, so a function body can be cut out of the line.
    """
    mask = [" "] * len(line)
    code: List[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch in "\"'`":
            quoted = QUOTED.match(line, i)
            if not quoted:
                break
            code.append("0")
            i = quoted.end()
            continue
        if line.startswith("//", i):
            break
        if line.startswith("/*", i):
            close = line.find("*/", i + 2)
            if close < 0:
                break
            i = close + 2
            continue
        if ch == "/":
            before = "".join(code).rstrip()
            if _js_regex_can_start(before):
                end = js_regex_end(line, i)
                if end is not None:
                    code.append("0")
                    i = end
                    continue
        mask[i] = ch
        code.append(ch)
        i += 1
    return "".join(mask)


def _split_semicolons(text: str, lang: str) -> List[str]:
    """Split text at semicolons outside strings, comments, and brackets."""
    if lang == "js":
        solid = _js_blank_literals(text)
    else:
        solid = solid_strings(text)
        comment = solid.find("#")
        if comment >= 0:
            text = text[:comment]
            solid = solid[:comment]
    parts: List[str] = []
    start = 0
    depth = 0
    for index, char in enumerate(solid):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == ";" and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return parts


def _parameter_close(before: str) -> Optional[str]:
    """Text through the parameter `)`, with a return type after it removed.

    `function verify(body): string` still ends at the parameter list. An
    `if (test)` or `for (;;)` header is returned too; the caller rejects it.
    """
    text = before.rstrip()
    if text.endswith(")"):
        return text
    if text.endswith("=>"):
        return text
    depth = 0
    for index in range(len(text) - 1, -1, -1):
        char = text[index]
        # The parameter list's own ")" is the first one at depth 0. A ")"
        # inside the return type, such as `(): Array<string>`, is nested.
        if char == ")" and depth == 0:
            return text[:index + 1]
        if char in ")]}>":
            depth += 1
            continue
        if char in "([{<":
            depth = max(0, depth - 1)
            continue
        if depth == 0 and char == ":":
            continue
        if depth == 0 and not (char.isalnum() or char in "_$. \t"):
            return None
    return None


def _return_type_complete(suffix: str) -> bool:
    """True when suffix is a finished return type, not a type still open.

    `: { valid: boolean }` is finished. `:` alone is not: the next brace
    belongs to the type. `=>` inside the type is a function type, not a body.
    """
    text = suffix.lstrip()
    if not text.startswith(":"):
        return False
    depth = 0
    saw = False
    index = 1
    while index < len(text):
        char = text[index]
        if char in "{[(<":
            depth += 1
            saw = True
        elif char in "}])>":
            if depth == 0:
                return False
            depth -= 1
            saw = True
        elif depth == 0 and text.startswith("=>", index):
            saw = True
            index += 2
            continue
        elif depth == 0 and char == ":":
            saw = True
        elif depth == 0 and not (char.isalnum() or char in "_$ \t|&.,?"):
            return False
        elif not char.isspace():
            saw = True
        index += 1
    return depth == 0 and saw


def _brace_follows_header(before: str, closed: str) -> bool:
    """True when the next `{` is the function body, not a return-type brace."""
    rest = before.rstrip()[len(closed):]
    if not rest.strip():
        return True
    return _return_type_complete(rest)


def _opens_function_body(before: str) -> bool:
    """True when `before` is a function header whose body brace comes next."""
    closed = _parameter_close(before)
    if closed is None:
        return False
    if closed.endswith("=>"):
        return _brace_follows_header(before, closed)
    if not closed.endswith(")"):
        return False
    depth = 0
    open_at = None
    for index in range(len(closed) - 1, -1, -1):
        char = closed[index]
        if char == ")":
            depth += 1
        elif char == "(":
            depth -= 1
            if depth == 0:
                open_at = index
                break
    if open_at is None:
        return False
    head = closed[:open_at]
    if re.search(r"(?:^|[^\w$])(?:if|for|while|switch|catch|with|do)\s*$", head):
        return False
    if re.search(r"\bfunction\b", head) or METHOD_JS_NEXT_BRACE.match(closed) is not None:
        return _brace_follows_header(before, closed)
    return False


def _js_function_body_span(line: str) -> Optional[Tuple[int, int]]:
    """Start and end indexes of a same-line function body, or None."""
    solid = _js_blank_literals(line)
    index = 0
    while index < len(solid):
        if solid[index] != "{":
            index += 1
            continue
        if _opens_function_body(js_code_only(line[:index])):
            end = _matching_brace(solid, index)
            if end is not None:
                return index, end
        index += 1
    return None


def _matching_paren(solid: str, open_at: int) -> Optional[int]:
    """Index of the `)` that closes the `(` at open_at, or None."""
    depth = 0
    for i in range(open_at, len(solid)):
        ch = solid[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return None


def _expand_js_branch(line: str, conditional: bool = False) -> List[Tuple[str, bool]]:
    """Split a one-line JS/TS branch into header and conditional body pieces."""
    solid = _js_blank_literals(line)
    rest_start: Optional[int] = None
    allow_braceless = False
    paren_match = _JS_PAREN_CONTROL.match(solid)
    if paren_match is not None:
        close_paren = _matching_paren(solid, paren_match.end() - 1)
        if close_paren is None:
            return [(line, conditional)]
        rest_start = close_paren + 1
        allow_braceless = not paren_match.group(1).rstrip().endswith("catch")
    else:
        bare_match = _JS_BARE_CONTROL.match(solid)
        if bare_match is not None:
            rest_start = bare_match.end()
            kw = bare_match.group(1).strip().lstrip("}").strip()
            allow_braceless = kw in ("else", "do")
    if rest_start is None:
        return [(line, conditional)]
    tail = line[rest_start:].strip()
    if not tail or tail == "{":
        return [(line, conditional)]
    if tail.startswith("{"):
        brace_at = solid.find("{", rest_start)
        if brace_at < 0:
            return [(line, conditional)]
        close_brace = _matching_brace(solid, brace_at)
        if close_brace is None:
            interior = line[brace_at + 1:].strip()
            if not interior:
                return [(line, conditional)]
            parts: List[Tuple[str, bool]] = [(line[:brace_at + 1], conditional)]
            for stmt in _split_semicolons(interior, "js"):
                piece = stmt.strip()
                if piece and piece != line:
                    parts.extend(_expand_js_line_flagged(piece, True))
            return parts
        interior = line[brace_at + 1:close_brace].strip()
        after = line[close_brace + 1:].strip()
        parts = [(line[:brace_at + 1], conditional)]
        for stmt in _split_semicolons(interior, "js"):
            piece = stmt.strip()
            if piece and piece != line:
                parts.extend(_expand_js_line_flagged(piece, True))
        if after:
            if re.match(r"\A(?:else|catch|finally|while)\b", after):
                tail_text = "} " + after
                if tail_text != line:
                    parts.extend(_expand_js_line_flagged(tail_text, conditional))
                else:
                    parts.append((tail_text, conditional))
            else:
                parts.append(("}", conditional))
                if after != line:
                    parts.extend(_expand_js_line_flagged(after, conditional))
                else:
                    parts.append((after, conditional))
        else:
            parts.append(("}", conditional))
        return parts
    if not allow_braceless:
        return [(line, conditional)]
    if tail.startswith(";"):
        semi_at = solid.find(";", rest_start)
        after_semi = line[semi_at + 1:].strip()
        if not after_semi:
            return [(line, conditional)]
        parts = [(line[:semi_at + 1], conditional)]
        for stmt in _split_semicolons(after_semi, "js"):
            piece = stmt.strip()
            if piece and piece != line:
                parts.extend(_expand_js_line_flagged(piece, conditional))
        return parts
    head = line[:rest_start]
    raw_pieces = _split_semicolons(line[rest_start:], "js")
    pieces: List[Tuple[str, bool]] = []
    for idx, raw in enumerate(raw_pieces):
        piece = raw.strip()
        if piece:
            had_semi = idx < len(raw_pieces) - 1
            pieces.append((piece, had_semi))
    if not pieces:
        return [(line, conditional)]
    parts = [(head, conditional)]
    first, _ = pieces[0]
    if first != line:
        parts.extend(_expand_js_line_flagged(first, True))
    else:
        parts.append((first, True))
    for piece, had_semi in pieces[1:]:
        text = piece + (";" if had_semi and JS_CONTROL.match(piece) else "")
        if text != line:
            parts.extend(_expand_js_line_flagged(text, conditional))
        else:
            parts.append((text, conditional))
    return parts


def _expand_js_line_flagged(line: str, conditional: bool = False) -> List[Tuple[str, bool]]:
    span = _js_function_body_span(line)
    if span is None:
        return _expand_js_branch(line, conditional)
    open_at, close_at = span
    interior = line[open_at + 1:close_at]
    if not interior.strip():
        return [(line, conditional)]
    statements = [part.strip() for part in _split_semicolons(interior, "js") if part.strip()]
    if not statements:
        return [(line, conditional)]
    parts: List[Tuple[str, bool]] = [(line[:open_at + 1], conditional)]
    for statement in statements:
        if statement == line:
            parts.append((statement, False))
            continue
        parts.extend(_expand_js_line_flagged(statement, False))
    tail = line[close_at:].strip()
    if tail and tail != line:
        parts.extend(_expand_js_line_flagged(tail, conditional))
    return parts


def _expand_js_line(line: str) -> List[str]:
    """Header plus each body statement of a function or branch written on one line.

    `function verify(body) { const key = env || ""; return cmp(made, made); }`
    hides both statements from an anchored assignment match. Each statement
    is returned on its own so the match can see it. The original line number
    stays with every piece.
    """
    return [part for part, _ in _expand_js_line_flagged(line)]


def _py_header_colon(line: str) -> Optional[Tuple[str, int]]:
    """Return (code_without_comment, colon_index) for a Python header line."""
    solid = solid_strings(line)
    comment = solid.find("#")
    code = line if comment < 0 else line[:comment]
    solid_code = solid if comment < 0 else solid[:comment]
    depth = 0
    index = 0
    while index < len(solid_code):
        char = solid_code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif depth == 0 and char == ":" and not solid_code.startswith(":=", index):
            return code, index
        elif depth == 0 and _word_at(solid_code, index, "lambda"):
            parsed = _parse_py_lambda(code, index, len(code), lambda pos: solid_code[pos] == "0")
            if parsed is not None and parsed[1] > index:
                index = parsed[1]
                continue
        index += 1
    return None


def _expand_py_branch_flagged(line: str, conditional: bool = False) -> List[Tuple[str, bool]]:
    """Expand a one-line Python branch suite into header plus conditional statements."""
    if not _PY_BRANCH_HEAD.match(line):
        return [(line, conditional)]
    found = _py_header_colon(line)
    if found is None:
        return [(line, conditional)]
    code, colon = found
    rest = code[colon + 1:]
    if not rest.strip():
        return [(line, conditional)]
    statements = [part.strip() for part in _split_semicolons(rest, "py") if part.strip()]
    if not statements:
        return [(line, conditional)]
    pad = " " * (len(line) - len(line.lstrip()) + 4)
    return [(code[:colon + 1], conditional)] + [(pad + part, True) for part in statements]


def _expand_py_line_flagged(line: str) -> List[Tuple[str, bool]]:
    if not FUNC_PY.search(line):
        return _expand_py_branch_flagged(line, False)
    found = _py_header_colon(line)
    if found is None:
        return [(line, False)]
    code, colon = found
    rest = code[colon + 1:]
    if not rest.strip():
        return [(line, False)]
    statements = [part.strip() for part in _split_semicolons(rest, "py") if part.strip()]
    if not statements:
        return [(line, False)]
    pad = " " * (len(line) - len(line.lstrip()) + 4)
    if len(statements) == 1 and _PY_BRANCH_HEAD.match(statements[0]):
        return [(code[:colon + 1], False)] + _expand_py_branch_flagged(pad + statements[0], False)
    if any(_PY_KEEP_WHOLE.match(part) for part in statements):
        return [(line, False)]
    return [(code[:colon + 1], False)] + [(pad + part, False) for part in statements]


def _expand_py_line(line: str) -> List[str]:
    """Header plus each simple statement of a one-line Python function or branch."""
    return [part for part, _ in _expand_py_line_flagged(line)]


def _split_body_line(line: str, lang: str) -> List[str]:
    """Split one physical line at top-level semicolons.

    Inline function bodies are already expanded. A Python compound
    statement stays whole. `if ready: a = 1; b = 2` puts `b = 2` in the
    suite, and splitting it would make `b` look unconditional.
    """
    pieces = [part.strip() for part in _split_semicolons(line, lang) if part.strip()]
    if len(pieces) <= 1:
        return [line]
    if lang == "py" and any(_PY_KEEP_WHOLE.match(part) for part in pieces):
        return [line]
    if lang == "py":
        indent = line[:len(line) - len(line.lstrip())]
        return [indent + part for part in pieces]
    return pieces


def _word_at(text: str, index: int, word: str) -> bool:
    """True when word sits at index and is not part of a longer name."""
    if index < 0 or not text.startswith(word, index):
        return False
    if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
        return False
    after = index + len(word)
    if after < len(text) and (text[after].isalnum() or text[after] == "_"):
        return False
    return True


def _read_py_ident(text: str, index: int) -> Tuple[Optional[str], int]:
    if index >= len(text) or not (text[index].isalpha() or text[index] == "_"):
        return None, index
    end = index + 1
    while end < len(text) and (text[end].isalnum() or text[end] == "_"):
        end += 1
    return text[index:end], end


def _find_py_lambda(line: str, begin: int, end: int,
                    in_string: Callable[[int], bool]) -> Optional[int]:
    index = begin
    while index < end:
        if in_string(index):
            index += 1
            continue
        if line[index] == "#":
            return None
        if _word_at(line, index, "lambda"):
            return index
        index += 1
    return None


def _py_lambda_body_end(line: str, begin: int, limit: int,
                        in_string: Callable[[int], bool]) -> int:
    """Index where the lambda body that starts at begin stops.

    The body is one expression. A comma, colon, or closer at depth 0
    belongs to the surrounding code. A nested lambda is skipped whole.
    """
    index = begin
    depth = 0
    while index < limit:
        if in_string(index):
            index += 1
            continue
        char = line[index]
        if char == "#" and depth == 0:
            return index
        if char in "([{":
            depth += 1
            index += 1
            continue
        if char in ")]}":
            if depth == 0:
                return index
            depth -= 1
            index += 1
            continue
        if depth == 0 and char in ",;:":
            return index
        if depth == 0 and _word_at(line, index, "lambda"):
            nested = _parse_py_lambda(line, index, limit, in_string)
            if nested is None or nested[1] <= index:
                index += 6
                continue
            index = nested[1]
            continue
        index += 1
    return limit


def _parse_py_lambda(line: str, keyword: int, limit: int,
                     in_string: Callable[[int], bool]
                     ) -> Optional[Tuple[int, int, List[str]]]:
    """Return (colon index, body end, parameter names) for the lambda at keyword.

    A default expression is evaluated in the enclosing scope, so names in
    it are not parameters. A nested lambda in a default is one expression.
    """
    if not _word_at(line, keyword, "lambda"):
        return None
    index = keyword + 6
    names: List[str] = []
    depth = 0
    in_default = False
    while index < limit:
        if in_string(index):
            index += 1
            continue
        char = line[index]
        if char in " \t":
            index += 1
            continue
        if char == "#" and depth == 0:
            return None
        if char == ":" and depth == 0:
            return index, _py_lambda_body_end(line, index + 1, limit, in_string), names
        if char in "([{":
            depth += 1
            index += 1
            continue
        if char in ")]}":
            if depth == 0:
                return None
            depth -= 1
            index += 1
            continue
        if depth == 0 and char == ",":
            in_default = False
            index += 1
            continue
        if depth == 0 and char == "/" and not in_default:
            index += 1
            continue
        if depth == 0 and char == "*":
            stars = 2 if index + 1 < limit and line[index + 1] == "*" else 1
            cursor = index + stars
            while cursor < limit and line[cursor] in " \t":
                cursor += 1
            name, cursor = _read_py_ident(line, cursor)
            if name and not in_default:
                names.append(name)
            index = cursor
            continue
        if depth == 0 and char == "=" and not (index + 1 < limit and line[index + 1] == "="):
            in_default = True
            index += 1
            continue
        if char.isalpha() or char == "_":
            if depth == 0 and _word_at(line, index, "lambda"):
                nested = _parse_py_lambda(line, index, limit, in_string)
                if nested is None or nested[1] <= index:
                    return None
                index = nested[1]
                continue
            name, cursor = _read_py_ident(line, index)
            if name and depth == 0 and not in_default:
                names.append(name)
            index = cursor
            continue
        index += 1
    return None


def _hide_py_lambda_bindings(line: str) -> str:
    """Blank lambda parameter names inside the lambda body.

    A lambda parameter is a new binding. It hides an inherited minted name,
    body name, hasher, or fallback the way a def parameter does. The same
    spelling in a default still names the enclosing value. The parameter
    shadows a bare name only. An attribute component (`self.made`) and a
    keyword name (`made=value`) stay, so a later rule can still see them.
    """
    if "lambda" not in line:
        return line
    spans = [(item.start(), item.end()) for item in QUOTED.finditer(line)]

    def in_string(index: int) -> bool:
        for start, end in spans:
            if index < start:
                return False
            if start <= index < end:
                return True
        return False

    chars = list(line)

    def bare_name(start: int, stop: int, limit: int) -> bool:
        """True when the identifier is not an attribute or a keyword name."""
        prev = start - 1
        while prev >= 0 and chars[prev] in " \t":
            if in_string(prev):
                break
            prev -= 1
        if prev >= 0 and not in_string(prev) and chars[prev] == ".":
            return False
        nxt = stop
        while nxt < limit and chars[nxt] in " \t":
            if in_string(nxt):
                break
            nxt += 1
        if (nxt < limit and not in_string(nxt) and chars[nxt] == "="
                and not (nxt + 1 < limit and chars[nxt + 1] == "=")):
            return False
        return True

    def blank_names(begin: int, end: int, names: List[str]) -> None:
        wanted = set(names)
        index = begin
        while index < end:
            if in_string(index):
                index += 1
                continue
            if not (chars[index].isalpha() or chars[index] == "_"):
                index += 1
                continue
            name_end = index + 1
            while name_end < end and (chars[name_end].isalnum() or chars[name_end] == "_"):
                name_end += 1
            if ("".join(chars[index:name_end]) in wanted
                    and bare_name(index, name_end, end)):
                for cursor in range(index, name_end):
                    chars[cursor] = " "
            index = name_end

    def mask(begin: int, end: int) -> None:
        cursor = begin
        while cursor < end:
            at = _find_py_lambda(line, cursor, end, in_string)
            if at is None:
                return
            parsed = _parse_py_lambda(line, at, end, in_string)
            if parsed is None:
                cursor = at + 6
                continue
            colon, body_end, names = parsed
            if names:
                blank_names(colon + 1, body_end, names)
            mask(colon + 1, body_end)
            cursor = body_end

    mask(0, len(line))
    return "".join(chars)


class _ExpandedRow(tuple):
    """A `(line_number, text)` pair that preserves per-occurrence metadata."""

    def __new__(
        cls,
        number: int,
        text: str,
        conditional: bool = False,
        reads: Optional[Set[str]] = None,
    ):
        row = super().__new__(cls, (number, text))
        row.conditional = conditional
        row.reads = reads
        return row


def expand_inline_statements(
        lines: List[Tuple[int, str]], lang: str,
) -> List[_ExpandedRow]:
    """Give each statement its own row.

    A same-line function or branch body is split. A normal body line is split
    at top-level semicolons too. The row keeps the physical line number.
    Statements expanded from one-line branches keep `conditional=True` per
    occurrence so they never clear earlier provenance as unconditional
    assignments, without affecting an identical unconditional statement on
    the same physical line.
    """
    expand = _expand_py_line_flagged if lang == "py" else _expand_js_line_flagged
    out: List[_ExpandedRow] = []
    for number, line in lines:
        parts: List[Tuple[str, bool]] = []
        for part, is_cond in expand(line):
            if not part.strip():
                continue
            pieces = [piece for piece in _split_body_line(part, lang) if piece.strip()]
            if lang == "js" and len(pieces) > 1:
                for piece in pieces:
                    parts.extend(_expand_js_line_flagged(piece, is_cond))
            else:
                parts.extend((piece, is_cond) for piece in pieces)
        multi_py = lang == "py" and len(parts) > 1
        for part, is_cond in parts:
            row_reads: Optional[Set[str]] = None
            if multi_py and not is_cond:
                row_reads = _simple_assignment_reads(part)
            out.append(_ExpandedRow(number, part, conditional=is_cond, reads=row_reads))
    return out


_PY_FUNC_NAME = re.compile(r"\A\s*(?:async\s+)?def\s+(" + IDENT + r")\b")
_JS_FUNC_DECL = re.compile(
    r"\A\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s*(" + IDENT + r")\b"
)
_JS_FUNC_ASSIGN = re.compile(
    r"\A\s*(?:export\s+)?(?:(?:const|let|var)\s+)?(" + IDENT + r")\s*(?::(?:[^=]|=>)+)?=\s*"
    r"(?:async\s+)?(?:function\b|(?:<[^>]*>\s*)?\(|" + IDENT + r"\s*=>)"
)


def _scope_binding_name(header: str, lang: str) -> Tuple[Optional[str], bool]:
    """Return (binding_name, hoisted) for a function or closure header."""
    if lang == "py":
        match = _PY_FUNC_NAME.match(header)
        return (match.group(1), False) if match else (None, False)
    match = _JS_FUNC_DECL.match(header)
    if match:
        return match.group(1), True
    match = _JS_FUNC_ASSIGN.match(header)
    if match:
        return match.group(1), False
    return None, False


_PY_HMAC_MEMBERS = frozenset({"new", "HMAC", "digest", "compare_digest"})


def _py_import_node_updates(node: ast.stmt) -> List[Tuple[str, Optional[str]]]:
    """Map imported Python local names to canonical hmac targets, or None when rebound away."""
    updates: List[Tuple[str, Optional[str]]] = []
    if isinstance(node, ast.Import):
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            if alias.name == "hmac":
                updates.append((local, "hmac" if local != "hmac" else None))
            else:
                updates.append((local, None))
    elif isinstance(node, ast.ImportFrom):
        if node.level == 0 and node.module == "hmac":
            for alias in node.names:
                if alias.name == "*":
                    for member in ("new", "HMAC", "digest", "compare_digest"):
                        updates.append((member, "hmac." + member))
                else:
                    local = alias.asname or alias.name
                    if alias.name in _PY_HMAC_MEMBERS:
                        updates.append((local, "hmac." + alias.name))
                    else:
                        updates.append((local, None))
        else:
            for alias in node.names:
                if alias.name != "*":
                    local = alias.asname or alias.name
                    updates.append((local, None))
    return updates


def _py_imports_by_line(text: str) -> Dict[int, List[Tuple[str, Optional[str]]]]:
    """Collect Python import alias updates keyed by each statement's starting line."""
    try:
        tree = _parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}
    by_line: Dict[int, List[Tuple[str, Optional[str]]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            updates = _py_import_node_updates(node)
            if updates:
                by_line.setdefault(node.lineno, []).extend(updates)
    return by_line


def _py_single_import_updates(line: str) -> Optional[List[Tuple[str, Optional[str]]]]:
    """Parse one physical import statement line; return None if incomplete (e.g. multiline)."""
    stripped = line.lstrip()
    if not stripped.startswith(("import ", "from ")):
        return None
    try:
        tree = _parse(stripped)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    updates: List[Tuple[str, Optional[str]]] = []
    for stmt in tree.body:
        updates.extend(_py_import_node_updates(stmt))
    return updates


def _py_target_names(node: Optional[ast.AST]) -> Set[str]:
    """Collect bare local Name targets from Python for/with/del targets."""
    if node is None:
        return set()
    names: Set[str] = set()
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name):
            names.add(cur.id)
        elif isinstance(cur, (ast.Tuple, ast.List)):
            stack.extend(cur.elts)
        elif isinstance(cur, ast.Starred):
            stack.append(cur.value)
    return names


def _py_pattern_names(pattern: ast.AST) -> Set[str]:
    """Collect bare local names bound by a Python match/case pattern."""
    names: Set[str] = set()
    match_as = getattr(ast, "MatchAs", None)
    match_star = getattr(ast, "MatchStar", None)
    match_mapping = getattr(ast, "MatchMapping", None)
    for node in ast.walk(pattern):
        if match_as is not None and isinstance(node, match_as) and node.name:
            names.add(node.name)
        elif match_star is not None and isinstance(node, match_star) and node.name:
            names.add(node.name)
        elif match_mapping is not None and isinstance(node, match_mapping) and node.rest:
            names.add(node.rest)
    return names


def _py_nonfunc_alias_bindings(
    text: str,
) -> Tuple[Dict[int, Set[str]], Dict[int, List[Tuple[int, Set[str]]]]]:
    """Collect Python non-function binding clears and block-scoped shadows.

    Returns `(direct_clears, block_shadows)`:
    - `direct_clears[line]` lists local names unconditionally bound by a direct
      `class`, `for`/`async for`, or `with`/`async with` header finishing on
      `line`.
    - `block_shadows[line]` lists `(end_line, names)` pairs whose shadowing
      applies through `end_line` and restores afterward (such as `except ... as`,
      `match`/`case`, or bindings inside conditional/class blocks).
    """
    try:
        tree = _parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return {}, {}
    direct_clears: Dict[int, Set[str]] = {}
    block_shadows: Dict[int, List[Tuple[int, Set[str]]]] = {}
    match_type = getattr(ast, "Match", None)
    try_star_type = getattr(ast, "TryStar", None)
    try_types = (ast.Try, try_star_type) if try_star_type is not None else (ast.Try,)

    def _stmts_end(stmts: List[ast.stmt], fallback: int) -> int:
        if not stmts:
            return fallback
        return getattr(stmts[-1], "end_lineno", None) or getattr(stmts[-1], "lineno", fallback)

    def _visit_block(stmts: List[ast.stmt], is_direct: bool) -> None:
        block_end = _stmts_end(stmts, 0)
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _visit_block(stmt.body, True)
            elif isinstance(stmt, ast.ClassDef):
                if is_direct:
                    direct_clears.setdefault(stmt.lineno, set()).add(stmt.name)
                else:
                    end_line = max(block_end, getattr(stmt, "end_lineno", None) or stmt.lineno)
                    block_shadows.setdefault(stmt.lineno, []).append((end_line, {stmt.name}))
                _visit_block(stmt.body, False)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    names = _py_target_names(item.optional_vars)
                    if not names:
                        continue
                    header_line = (
                        getattr(item.optional_vars, "end_lineno", None)
                        or getattr(item.optional_vars, "lineno", None)
                        or stmt.lineno
                    )
                    if is_direct:
                        direct_clears.setdefault(header_line, set()).update(names)
                    else:
                        end_line = max(block_end, getattr(stmt, "end_lineno", None) or header_line)
                        block_shadows.setdefault(header_line, []).append((end_line, names))
                _visit_block(stmt.body, False)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                names = _py_target_names(stmt.target)
                if names:
                    header_line = max(
                        stmt.lineno,
                        getattr(stmt.target, "end_lineno", None) or stmt.lineno,
                        getattr(stmt.iter, "end_lineno", None) or stmt.lineno,
                    )
                    if is_direct:
                        direct_clears.setdefault(header_line, set()).update(names)
                    else:
                        body_end = _stmts_end(stmt.body, header_line)
                        block_shadows.setdefault(header_line, []).append((body_end, names))
                _visit_block(stmt.body, False)
                _visit_block(stmt.orelse, False)
            elif isinstance(stmt, (ast.If, ast.While)):
                _visit_block(stmt.body, False)
                _visit_block(stmt.orelse, False)
            elif isinstance(stmt, try_types):
                _visit_block(stmt.body, False)
                for handler in stmt.handlers:
                    if handler.name:
                        end_line = getattr(handler, "end_lineno", None) or _stmts_end(handler.body, handler.lineno)
                        block_shadows.setdefault(handler.lineno, []).append((end_line, {handler.name}))
                    _visit_block(handler.body, False)
                _visit_block(stmt.orelse, False)
                _visit_block(stmt.finalbody, False)
            elif match_type is not None and isinstance(stmt, match_type):
                for case in stmt.cases:
                    names = _py_pattern_names(case.pattern)
                    if names:
                        case_line = getattr(case.pattern, "lineno", stmt.lineno)
                        case_end = _stmts_end(case.body, case_line)
                        block_shadows.setdefault(case_line, []).append((case_end, names))
                    _visit_block(case.body, False)

    _visit_block(tree.body, True)
    return direct_clears, block_shadows


def _py_del_target_names(line: str) -> Set[str]:
    """Collect bare local names deleted by a single Python `del` statement row."""
    stripped = line.lstrip()
    if not stripped.startswith("del "):
        return set()
    try:
        tree = _parse(stripped)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    names: Set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
    return names


def _expire_py_shadows(
    shadow_stack: List[Tuple[int, Dict[str, str]]],
    hmac_aliases: Dict[str, str],
    next_line: float,
) -> None:
    """Restore saved aliases for block-scoped shadows that ended before `next_line`."""
    while shadow_stack and shadow_stack[-1][0] < next_line:
        _, saved = shadow_stack.pop()
        for alias_name, alias_target in saved.items():
            hmac_aliases[alias_name] = alias_target


def _note_py_hmac_alias_assign(
    aliases: Dict[str, str],
    name: str,
    rhs: str,
    clear: bool,
    source_aliases: Optional[Dict[str, str]] = None,
) -> None:
    """Propagate or clear Python hmac aliases across simple assignments."""
    if "." in name:
        return
    source = aliases if source_aliases is None else source_aliases
    bare = _unwrap_parens(rhs).strip()
    if re.fullmatch(DOTTED_IDENT, bare):
        if bare == "hmac":
            if name == "hmac":
                aliases.pop(name, None)
            else:
                aliases[name] = "hmac"
            return
        if bare in ("hmac.new", "hmac.HMAC", "hmac.digest", "hmac.compare_digest"):
            aliases[name] = bare
            return
        if bare in source:
            target = source[bare]
            if name == "hmac" and target == "hmac":
                aliases.pop(name, None)
            else:
                aliases[name] = target
            return
        if "." in bare:
            mod, attr = bare.split(".", 1)
            if source.get(mod) == "hmac" and attr in _PY_HMAC_MEMBERS:
                aliases[name] = "hmac." + attr
                return
    if clear:
        aliases.pop(name, None)


def _normalize_py_hmac_aliases(text: str, aliases: Dict[str, str]) -> str:
    """Rewrite aliased Python hmac calls to canonical hmac.<member>(...) form.

    Replaces only call sites outside string literals and comments, leaving
    attribute accesses (`obj.new(...)`) and definitions (`def new(...)`) untouched.
    """
    if not aliases:
        return text
    stripped = text.lstrip()
    if stripped.startswith(("import ", "from ")):
        return text
    masked = mask_strings(text)
    comment_at = masked.find("#")
    if comment_at >= 0:
        masked = masked[:comment_at] + " " * (len(masked) - comment_at)
    mod_names = sorted((k for k, v in aliases.items() if v == "hmac"), key=len, reverse=True)
    mem_names = sorted((k for k, v in aliases.items() if v != "hmac"), key=len, reverse=True)
    parts: List[str] = []
    if mod_names:
        mod_alt = "|".join(re.escape(name) for name in mod_names)
        parts.append(r"(?P<mod>" + mod_alt + r")\s*\.\s*(?P<attr>new|HMAC|digest|compare_digest)")
    if mem_names:
        mem_alt = "|".join(re.escape(name) for name in mem_names)
        parts.append(r"(?P<mem>" + mem_alt + r")")
    if not parts:
        return text
    pattern = re.compile(r"(?<![\w.])(?:" + "|".join(parts) + r")(?=\s*\()")
    out: List[str] = []
    pos = 0
    for match in pattern.finditer(masked):
        start, end = match.span()
        before = masked[:start].rstrip()
        if before.endswith("."):
            continue
        if re.search(r"\b(?:def|class)\Z", before):
            continue
        if match.groupdict().get("mod") is not None:
            replacement = "hmac." + match.group("attr")
        else:
            replacement = aliases[match.group("mem")]
        out.append(text[pos:start])
        out.append(replacement)
        pos = end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


_JS_CRYPTO_MODULES = frozenset({"crypto", "node:crypto"})
_JS_CRYPTO_MEMBERS = frozenset({"createHmac", "timingSafeEqual"})
_JS_IMPORT_FROM_RE = re.compile(
    r"\Aimport\s+(?:(type)\s+)?(.+?)\s+from\s+(['\"])([^'\"]+)\3"
)
_JS_CRYPTO_LOAD_RE = re.compile(
    r"\A(?:await\s+)?(?:require|import)\s*\(\s*(['\"])(?:node:)?crypto\1\s*\)\Z"
)
_JS_CRYPTO_LOAD_MEMBER_RE = re.compile(
    r"\A(?:await\s+)?(?:require|import)\s*\(\s*(['\"])(?:node:)?crypto\1\s*\)\s*\.\s*(createHmac|timingSafeEqual)\Z"
)
_JS_DESTRUCTURE_RE = re.compile(
    r"\A\s*(?:export\s+)?(?:const|let|var)\s*\{([^}]+)\}\s*(?::[^=]*)?=\s*(.*)\Z"
)


def _mask_js_comments(masked: str) -> str:
    """Blank // and /* ... */ comments in a string/regex-masked JS line."""
    chars = list(masked)
    i = 0
    n = len(chars)
    while i < n - 1:
        if chars[i] == "/" and chars[i + 1] == "/":
            for j in range(i, n):
                chars[j] = " "
            break
        if chars[i] == "/" and chars[i + 1] == "*":
            end = masked.find("*/", i + 2)
            stop = n if end < 0 else end + 2
            for j in range(i, stop):
                chars[j] = " "
            i = stop
            continue
        i += 1
    return "".join(chars)


def _strip_js_comments(text: str) -> str:
    """Remove // and /* ... */ comments outside strings from one JS snippet."""
    masked = _mask_code(text, "js")
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        if i + 1 < n and masked[i] == "/" and masked[i + 1] == "/":
            break
        if i + 1 < n and masked[i] == "/" and masked[i + 1] == "*":
            end = masked.find("*/", i + 2)
            if end < 0:
                break
            out.append(" ")
            i = end + 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _js_import_clause_updates(clause: str, is_crypto: bool) -> List[Tuple[str, Optional[str]]]:
    """Extract (local_name, canonical_target_or_None) pairs from one JS/TS import clause."""
    updates: List[Tuple[str, Optional[str]]] = []
    rest = clause.strip()
    brace_start = rest.find("{")
    if brace_start >= 0:
        brace_end = rest.find("}", brace_start + 1)
        if brace_end < 0:
            return updates
        interior = rest[brace_start + 1:brace_end]
        for raw_spec in interior.split(","):
            spec = raw_spec.strip()
            if not spec:
                continue
            if re.match(r"\Atype\s+", spec):
                continue
            aliased = re.fullmatch(r"(" + IDENT + r")\s+as\s+(" + IDENT + r")", spec)
            if aliased:
                imported, local = aliased.group(1), aliased.group(2)
            elif re.fullmatch(IDENT, spec):
                imported = local = spec
            else:
                continue
            if is_crypto and imported in _JS_CRYPTO_MEMBERS:
                updates.append((local, imported if local != imported else None))
            else:
                updates.append((local, None))
        rest = (rest[:brace_start] + " " + rest[brace_end + 1:]).strip().strip(",").strip()
    if rest:
        ns = re.fullmatch(r"\*\s*as\s+(" + IDENT + r")", rest)
        if ns:
            local = ns.group(1)
            updates.append((local, "crypto" if is_crypto else None))
        elif re.fullmatch(IDENT, rest):
            updates.append((rest, "crypto" if is_crypto else None))
    return updates


def _js_imports_by_line(lines: List[Tuple[int, str]]) -> Dict[int, List[Tuple[str, Optional[str]]]]:
    """Collect JS/TS ESM import alias updates keyed by each import's starting line."""
    by_line: Dict[int, List[Tuple[str, Optional[str]]]] = {}
    idx = 0
    total = len(lines)
    while idx < total:
        start_num, raw_line = lines[idx]
        cleaned = _strip_js_comments(raw_line).strip()
        if not re.match(r"\Aimport(?:\s+|\{|\*)", cleaned):
            idx += 1
            continue
        if re.match(r"\Aimport\s*['\"]", cleaned):
            idx += 1
            continue
        parts = [cleaned]
        end_idx = idx
        while not _JS_IMPORT_FROM_RE.match(" ".join(parts)):
            if ";" in parts[-1] or end_idx - idx >= 25 or end_idx + 1 >= total:
                break
            nxt = _strip_js_comments(lines[end_idx + 1][1]).strip()
            if re.match(r"\A(?:const|let|var|function|class|return|export|import)\b", nxt):
                break
            end_idx += 1
            parts.append(nxt)
        joined = " ".join(parts)
        match = _JS_IMPORT_FROM_RE.match(joined)
        if match and not match.group(1):
            is_crypto = match.group(4) in _JS_CRYPTO_MODULES
            updates = _js_import_clause_updates(match.group(2), is_crypto)
            if updates:
                by_line.setdefault(start_num, []).extend(updates)
        idx = end_idx + 1
    return by_line


def _clean_js_alias_rhs(rhs: str) -> str:
    """Normalize a JS/TS alias RHS by stripping comments, semicolons, parens, and TS assertions."""
    piece = _strip_js_comments(rhs).strip().rstrip(";").strip()
    piece = _unwrap_parens(piece)
    masked = mask_strings(piece)
    stripped_mask = _strip_ts_assertions(masked, piece)
    if stripped_mask != masked and len(stripped_mask) == len(piece):
        piece = "".join(
            ch if (stripped_mask[idx] != " " or masked[idx] == " ") else " "
            for idx, ch in enumerate(piece)
        )
    piece = piece.strip().rstrip("!").strip()
    return _unwrap_parens(piece)


def _js_destructured_alias_updates(
    line: str,
    source_aliases: Dict[str, str],
    clear: bool,
) -> List[Tuple[str, Optional[str]]]:
    """Extract alias updates from JS/TS object destructuring assignments."""
    match = _JS_DESTRUCTURE_RE.match(line)
    if not match:
        return []
    rhs = _clean_js_alias_rhs(match.group(2))
    is_crypto_obj = bool(_JS_CRYPTO_LOAD_RE.match(rhs))
    if not is_crypto_obj and re.fullmatch(IDENT, rhs):
        is_crypto_obj = rhs == "crypto" or source_aliases.get(rhs) == "crypto"
    updates: List[Tuple[str, Optional[str]]] = []
    for raw_item in top_level_commas(match.group(1)):
        item = _strip_js_comments(raw_item).strip()
        if not item or item.startswith("..."):
            continue
        eq = _depth0_assign(item)
        if eq is not None:
            item = item[:eq].strip()
        if ":" in item:
            prop_part, local_part = item.split(":", 1)
            prop = prop_part.strip()
            local = local_part.strip()
        else:
            prop = local = item
        if not re.fullmatch(IDENT, prop) or not re.fullmatch(IDENT, local):
            continue
        if is_crypto_obj and prop in _JS_CRYPTO_MEMBERS:
            updates.append((local, prop if local != prop else None))
        elif clear:
            updates.append((local, None))
    return updates


def _note_js_hmac_alias_assign(
    aliases: Dict[str, str],
    name: str,
    rhs: str,
    clear: bool,
    source_aliases: Optional[Dict[str, str]] = None,
) -> None:
    """Propagate or clear JS/TS crypto HMAC aliases across simple assignments."""
    if "." in name:
        return
    source = aliases if source_aliases is None else source_aliases
    bare = _clean_js_alias_rhs(rhs)
    if _JS_CRYPTO_LOAD_RE.match(bare):
        if name == "crypto":
            aliases.pop(name, None)
        else:
            aliases[name] = "crypto"
        return
    load_member = _JS_CRYPTO_LOAD_MEMBER_RE.match(bare)
    if load_member:
        member = load_member.group(2)
        if name == member:
            aliases.pop(name, None)
        else:
            aliases[name] = member
        return
    if re.fullmatch(DOTTED_IDENT, bare):
        if bare == "crypto" or source.get(bare) == "crypto":
            if name == "crypto":
                aliases.pop(name, None)
            else:
                aliases[name] = "crypto"
            return
        if bare in _JS_CRYPTO_MEMBERS:
            if name == bare:
                aliases.pop(name, None)
            else:
                aliases[name] = bare
            return
        if bare in source:
            target = source[bare]
            if name == target:
                aliases.pop(name, None)
            else:
                aliases[name] = target
            return
        if "." in bare:
            mod, attr = bare.split(".", 1)
            if (mod == "crypto" or source.get(mod) == "crypto") and attr in _JS_CRYPTO_MEMBERS:
                if name == attr:
                    aliases.pop(name, None)
                else:
                    aliases[name] = attr
                return
    if clear:
        aliases.pop(name, None)


def _normalize_js_hmac_aliases(text: str, aliases: Dict[str, str]) -> str:
    """Rewrite aliased JS/TS crypto HMAC calls to canonical createHmac/timingSafeEqual."""
    if not aliases:
        return text
    stripped = text.lstrip()
    if re.match(r"\Aimport(?:\s+|\{|\*)", stripped):
        return text
    mem_names = sorted(
        (k for k, v in aliases.items() if v in _JS_CRYPTO_MEMBERS),
        key=len,
        reverse=True,
    )
    if not mem_names:
        return text
    masked = _mask_js_comments(_mask_code(text, "js"))
    mem_alt = "|".join(re.escape(name) for name in mem_names)
    pattern = re.compile(r"(?<![\w$.])(?P<mem>" + mem_alt + r")(?=\s*\()")
    out: List[str] = []
    pos = 0
    for match in pattern.finditer(masked):
        start, end = match.span()
        before = masked[:start].rstrip()
        if before.endswith(".") or before.endswith("?."):
            continue
        if re.search(r"\b(?:function\s*\*?|class|new|get|set)\Z", before):
            continue
        out.append(text[pos:start])
        out.append(aliases[match.group("mem")])
        pos = end
    if pos == 0:
        return text
    out.append(text[pos:])
    return "".join(out)


def _normalize_hmac_aliases(text: str, aliases: Dict[str, str], lang: str) -> str:
    if not aliases:
        return text
    if lang == "py":
        return _normalize_py_hmac_aliases(text, aliases)
    return _normalize_js_hmac_aliases(text, aliases)


def _js_pattern_binding_names(pattern: str) -> Set[str]:
    """Extract local variable names bound by a JS identifier or simple destructuring target."""
    text = _strip_js_comments(pattern).strip()
    if not text:
        return set()
    # Strip leading TypeScript annotation on a simple parameter like `err: unknown`.
    if not text.startswith(("{", "[")):
        colon = text.find(":")
        if colon >= 0:
            text = text[:colon].strip()
        eq = _depth0_assign(text)
        if eq is not None:
            text = text[:eq].strip()
        if text.startswith("..."):
            text = text[3:].strip()
        return {text} if re.fullmatch(IDENT, text) else set()
    names: Set[str] = set()
    stack = [text]
    while stack:
        cur = stack.pop().strip()
        if not cur:
            continue
        if cur.startswith("..."):
            cur = cur[3:].strip()
        eq = _depth0_assign(cur)
        if eq is not None:
            cur = cur[:eq].strip()
        if cur.startswith("{") and cur.endswith("}"):
            for item in top_level_commas(cur[1:-1]):
                part = item.strip()
                if not part:
                    continue
                if part.startswith("..."):
                    stack.append(part[3:].strip())
                    continue
                item_eq = _depth0_assign(part)
                if item_eq is not None:
                    part = part[:item_eq].strip()
                if ":" in part:
                    _, rhs_part = part.split(":", 1)
                    stack.append(rhs_part.strip())
                else:
                    stack.append(part)
        elif cur.startswith("[") and cur.endswith("]"):
            for item in top_level_commas(cur[1:-1]):
                stack.append(item.strip())
        elif re.fullmatch(IDENT, cur):
            names.add(cur)
    return names


def _js_block_binding_names(line: str) -> Set[str]:
    """Collect local names bound by a JS `for (...)` or `catch (...)` header."""
    masked = _mask_js_comments(_mask_code(line, "js"))
    solid = solid_strings(line)
    names: Set[str] = set()
    for match in re.finditer(r"\bfor\s*(?:await\s*)?\(", masked):
        open_at = match.end() - 1
        end = _bracket_match(solid, open_at, True)
        if end is None:
            continue
        interior = _strip_js_comments(line[open_at + 1:end]).strip()
        decl = re.match(r"\A(?:const|let|var)\s+(.*)\Z", interior)
        if not decl:
            continue
        rest = decl.group(1).strip()
        in_of = re.search(r"\s+(?:of|in)\b", _mask_code(rest, "js"))
        if in_of:
            names.update(_js_pattern_binding_names(rest[:in_of.start()]))
        else:
            init_part = rest.split(";", 1)[0]
            for item in top_level_commas(init_part):
                names.update(_js_pattern_binding_names(item))
    for match in re.finditer(r"\bcatch\s*\(", masked):
        open_at = match.end() - 1
        end = _bracket_match(solid, open_at, True)
        if end is None:
            continue
        names.update(_js_pattern_binding_names(line[open_at + 1:end]))
    return names


def _js_leading_close_braces(line: str) -> int:
    """Count leading `}` tokens on a JS line outside strings, regexes, and comments."""
    masked = _mask_js_comments(_mask_code(line, "js")).lstrip()
    count = 0
    for ch in masked:
        if ch == "}":
            count += 1
        elif ch in " \t":
            continue
        else:
            break
    return count


def _restore_js_shadows(saved: Dict[str, Optional[str]], hmac_aliases: Dict[str, str]) -> None:
    for alias_name, prev_target in saved.items():
        if prev_target is None:
            hmac_aliases.pop(alias_name, None)
        else:
            hmac_aliases[alias_name] = prev_target


def _expire_js_depth_shadows(
    js_shadow_stack: List[Tuple[str, int, Dict[str, Optional[str]]]],
    hmac_aliases: Dict[str, str],
    current_depth: int,
) -> None:
    while js_shadow_stack and js_shadow_stack[-1][0] == "depth" and current_depth <= js_shadow_stack[-1][1]:
        _, _, saved = js_shadow_stack.pop()
        _restore_js_shadows(saved, hmac_aliases)


def scan(text: str, lang: str) -> List[Finding]:
    """Scan one source file.

    A nested function inherits minted names, body names, hasher names,
    HMAC-key fallback names, and HMAC import/local aliases from the enclosing
    scope, including applicable later assignments visible when the closure
    executes. Names assigned inside the function do not leak back out.
    """
    found: List[Finding] = []
    direct_assignments = unconditional_python_assignments(text) if lang == 'py' else {}
    direct_lines = _direct_body_lines(text) if lang == 'py' else set()
    py_imports_by_line = _py_imports_by_line(text) if lang == 'py' else {}
    py_direct_clears, py_block_shadows = (
        _py_nonfunc_alias_bindings(text) if lang == 'py' else ({}, {})
    )
    raw_lines = code_lines(text, lang)
    js_imports_by_line = _js_imports_by_line(raw_lines) if lang == 'js' else {}
    expanded = expand_inline_statements(raw_lines, lang)
    records = split_headed_scopes(expanded, lang)
    children: List[List[Tuple[int, int]]] = [[] for _ in records]
    for scope_index, (_, _, parent, prefix) in enumerate(records):
        if parent is not None:
            children[parent].append((prefix, scope_index))

    def consume(
        scope, start, end, minted, bodies, hashers, fallback_names,
        hmac_aliases, shadow_stack, applied_binding_lines, depth, base, sink,
    ):
        for index in range(start, end):
            row = scope[index]
            number, line = row
            if lang == 'py':
                _expire_py_shadows(shadow_stack, hmac_aliases, number)
            pre_depth = depth
            leading_closes = 0
            if lang == 'js':
                if shadow_stack and shadow_stack[-1][0] == "pending_brace":
                    _, pending_depth, pending_saved = shadow_stack.pop()
                    if brace_delta(line) > 0:
                        shadow_stack.append(("depth", pending_depth, pending_saved))
                    else:
                        shadow_stack.append(("stmt", index, pending_saved))
                leading_closes = _js_leading_close_braces(line)
                if leading_closes > 0:
                    _expire_js_depth_shadows(shadow_stack, hmac_aliases, pre_depth - leading_closes)
            is_cond_row = bool(getattr(row, "conditional", False))
            row_reads = getattr(row, "reads", None) if lang == 'py' else None
            pending_alias_updates: List[Tuple[str, str, bool, bool]] = []
            pending_direct_alias_updates: List[Tuple[str, Optional[str]]] = []
            js_block_decl = (
                lang == 'js' and depth > base and bool(re.match(r"\A\s*(?:const|let)\b", line))
            )
            js_header_bindings = _js_block_binding_names(line) if lang == 'js' else set()
            if lang == 'py' and line.lstrip().startswith(("import ", "from ")):
                updates = _py_single_import_updates(line)
                if updates is None:
                    updates = py_imports_by_line.get(number, [])
                for local, target in updates:
                    if target is not None:
                        hmac_aliases[local] = target
                    elif not is_cond_row and number in direct_lines:
                        hmac_aliases.pop(local, None)
            elif lang == 'py' and not is_cond_row and number in direct_lines and line.lstrip().startswith("del "):
                for del_name in _py_del_target_names(line):
                    hmac_aliases.pop(del_name, None)
            uncond_js = (not is_cond_row) and unconditional_js_assignment(scope, index, base, depth)
            if lang == 'js' and number in js_imports_by_line and number not in applied_binding_lines:
                applied_binding_lines.add(number)
                for local, target in js_imports_by_line[number]:
                    if target is not None:
                        hmac_aliases[local] = target
                    elif uncond_js:
                        hmac_aliases.pop(local, None)
            if lang == 'js':
                pending_direct_alias_updates = _js_destructured_alias_updates(
                    line, hmac_aliases, uncond_js or js_block_decl
                )
            js_decls = _js_simple_declarators(line) if lang == 'js' else None
            # One const/let/var line can declare several names. The single
            # assignment match would treat everything after the first "=" as
            # that name's value, so the later names would never be minted.
            multi = js_decls is not None
            if multi:
                for decl_name, decl_rhs in js_decls:
                    _note_fallback_name(
                        fallback_names, decl_name, decl_rhs, uncond_js)
                    pending_alias_updates.append((decl_name, decl_rhs, uncond_js or js_block_decl, True))
                    if (uncond_js
                            and not (names_in(decl_rhs) & (minted | bodies | hashers))):
                        minted.discard(decl_name)
                        bodies.discard(decl_name)
                        hashers.discard(decl_name)
                    norm_decl_rhs = _normalize_hmac_aliases(decl_rhs, hmac_aliases, lang)
                    masked_rhs = _mask_code(norm_decl_rhs, lang)
                    if (SIGN.search(masked_rhs)
                            or _preserves_assigned_mint(norm_decl_rhs, minted, lang)):
                        minted.add(decl_name)
                    if RESERIALIZE.search(masked_rhs) or (
                            names_in(decl_rhs) & bodies
                            and not SIGN.search(masked_rhs) and not HASHER.search(masked_rhs)):
                        bodies.add(decl_name)
                    if HASHER.search(masked_rhs) and not re.search(r"\.(?:hex)?digest\s*\(", masked_rhs):
                        hashers.add(decl_name)
            unpack = None if multi else _unpack_pairs(line, lang)
            if unpack:
                # Each unpacking target keeps its own initializer.
                # `expected, unused = digest(), None` mints only expected.
                multi = True
                split_reads = row_reads
                for name, rhs in unpack:
                    if is_cond_row:
                        clear_fallback = False
                    elif lang == 'py' and split_reads is not None:
                        clear_fallback = number in direct_lines
                    elif lang == 'py':
                        clear_fallback = (number, name) in direct_assignments
                    else:
                        clear_fallback = uncond_js
                    _note_fallback_name(fallback_names, name, rhs, clear_fallback)
                    pending_alias_updates.append((name, rhs, clear_fallback or js_block_decl, False))
                    if is_cond_row:
                        pass
                    elif lang == 'py' and split_reads is not None:
                        if number in direct_lines and not (split_reads & (minted | bodies | hashers)):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    elif lang == 'py' and (number, name) in direct_assignments:
                        if not (direct_assignments[(number, name)] & (minted | bodies | hashers)):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    elif lang == 'js':
                        if (uncond_js
                                and not (names_in(rhs) & (minted | bodies | hashers))):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    norm_rhs = _normalize_hmac_aliases(rhs, hmac_aliases, lang)
                    masked_rhs = _mask_code(norm_rhs, lang)
                    if (SIGN.search(masked_rhs)
                            or _preserves_assigned_mint(norm_rhs, minted, lang)):
                        minted.add(name)
                    if RESERIALIZE.search(masked_rhs) or (
                            names_in(rhs) & bodies
                            and not SIGN.search(masked_rhs) and not HASHER.search(masked_rhs)):
                        bodies.add(name)
                    if HASHER.search(masked_rhs) and not re.search(r"\.(?:hex)?digest\s*\(", masked_rhs):
                        hashers.add(name)
            chain = None if multi else assignment_chain(line)
            if chain is not None and len(chain[0]) >= 2:
                # Every target gets the final value. The first `=` alone
                # would hide `key = ""` and would not mint `expected`.
                names, rhs = chain
                split_reads = row_reads
                norm_rhs = _normalize_py_hmac_aliases(rhs, hmac_aliases) if lang == 'py' else rhs
                for name in names:
                    if is_cond_row:
                        clear_fallback = False
                    elif lang == 'py' and split_reads is not None:
                        clear_fallback = number in direct_lines
                    elif lang == 'py':
                        clear_fallback = (number, name) in direct_assignments
                    else:
                        clear_fallback = uncond_js
                    _note_fallback_name(fallback_names, name, rhs, clear_fallback)
                    pending_alias_updates.append((name, rhs, clear_fallback or js_block_decl, False))
                    if is_cond_row:
                        pass
                    elif lang == 'py' and split_reads is not None:
                        if number in direct_lines and not (split_reads & (minted | bodies | hashers)):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    elif lang == 'py' and (number, name) in direct_assignments:
                        if not (direct_assignments[(number, name)] & (minted | bodies | hashers)):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    elif lang == 'js':
                        if (uncond_js
                                and not (names_in(rhs) & (minted | bodies | hashers))):
                            minted.discard(name)
                            bodies.discard(name)
                            hashers.discard(name)
                    masked_rhs = _mask_code(norm_rhs, lang)
                    if (SIGN.search(masked_rhs)
                            or _preserves_assigned_mint(norm_rhs, minted, lang)):
                        minted.add(name)
                    if RESERIALIZE.search(masked_rhs) or (
                            names_in(rhs) & bodies
                            and not SIGN.search(masked_rhs) and not HASHER.search(masked_rhs)):
                        bodies.add(name)
                    if HASHER.search(masked_rhs) and not re.search(r"\.(?:hex)?digest\s*\(", masked_rhs):
                        hashers.add(name)
                assigned = None
            else:
                assigned = None if multi else ASSIGN.match(line)
            if assigned:
                if is_cond_row:
                    clear_fallback = False
                elif lang == 'py' and row_reads is not None:
                    clear_fallback = number in direct_lines
                elif lang == 'py':
                    clear_fallback = (number, assigned.group(1)) in direct_assignments
                else:
                    clear_fallback = uncond_js
                _note_fallback_name(
                    fallback_names, assigned.group(1), assigned.group(2), clear_fallback)
                pending_alias_updates.append(
                    (assigned.group(1), assigned.group(2), clear_fallback or js_block_decl, False))
            split_reads = row_reads
            if is_cond_row:
                pass
            elif assigned and lang == 'py' and split_reads is not None:
                name = assigned.group(1)
                if number in direct_lines and not (split_reads & (minted | bodies | hashers)):
                    minted.discard(name)
                    bodies.discard(name)
                    hashers.discard(name)
            elif assigned and lang == 'py' and (number, assigned.group(1)) in direct_assignments:
                name = assigned.group(1)
                if not (direct_assignments[(number, name)] & (minted | bodies | hashers)):
                    minted.discard(name)
                    bodies.discard(name)
                    hashers.discard(name)
            elif assigned and lang == 'js':
                name = assigned.group(1)
                if (uncond_js
                        and not (names_in(assigned.group(2)) & (minted | bodies | hashers))):
                    minted.discard(name)
                    bodies.discard(name)
                    hashers.discard(name)
            dotted = None if assigned or multi else ASSIGN_DOTTED.match(line)
            if dotted and "." not in dotted.group(1):
                # `key ||=` and `key ??=` do not match ASSIGN. They add a
                # fallback for a generic HMAC key and do not clear an earlier one.
                between = line[dotted.end(1):dotted.start(2)]
                if "||=" in between or "??=" in between:
                    _note_fallback_name(
                        fallback_names, dotted.group(1), dotted.group(2), False, logical=True)
            elif dotted and "." in dotted.group(1):
                # A property assignment tracks fallback provenance and clears
                # stale hasher/mint/body provenance when it runs unconditionally
                # and does not read the old value.
                prop = dotted.group(1)
                between = line[dotted.end(1):dotted.start(2)]
                is_logical = "||=" in between or "??=" in between
                if is_logical or is_cond_row:
                    clear_fallback = False
                elif lang == 'py' and row_reads is not None:
                    clear_fallback = number in direct_lines
                elif lang == 'py':
                    clear_fallback = (number, prop) in direct_assignments
                else:
                    clear_fallback = uncond_js
                _note_fallback_name(
                    fallback_names, prop, dotted.group(2), clear_fallback, logical=is_logical)
                reads_old = re.search(r"(?<![\w$.])" + re.escape(prop) + r"(?![\w$])", mask_strings(dotted.group(2)))
                if is_logical or is_cond_row:
                    clear = False
                elif lang == 'py' and row_reads is not None:
                    clear = number in direct_lines and not (
                        row_reads & (minted | bodies | hashers))
                elif lang == 'py':
                    clear = (number, prop) in direct_assignments and not (
                        direct_assignments[(number, prop)] & (minted | bodies | hashers))
                else:
                    clear = (uncond_js
                             and not (names_in(dotted.group(2)) & (minted | bodies | hashers)))
                if clear and not reads_old:
                    hashers.discard(prop)
                    minted.discard(prop)
                    bodies.discard(prop)
            if lang == 'js':
                depth += brace_delta(line)
            mint_target = assigned or dotted
            if mint_target and (assigned or "." in mint_target.group(1)):
                norm_mint_rhs = _normalize_hmac_aliases(mint_target.group(2), hmac_aliases, lang)
                if (SIGN.search(mask_strings(norm_mint_rhs))
                        or _preserves_assigned_mint(norm_mint_rhs, minted, lang)):
                    # A signing call, or a simple alias or encoding of a minted value.
                    # A property such as this.expected is minted the same way.
                    minted.add(mint_target.group(1))
            if assigned:
                norm_assigned_rhs = _normalize_hmac_aliases(assigned.group(2), hmac_aliases, lang)
                masked_assigned = _mask_code(norm_assigned_rhs, lang)
                if RESERIALIZE.search(masked_assigned) or (
                        names_in(assigned.group(2)) & bodies
                        and not SIGN.search(masked_assigned) and not HASHER.search(masked_assigned)):
                    # A re-serialized body, or an alias or encoding of one.
                    bodies.add(assigned.group(1))
            target = None if multi else (assigned or ASSIGN_DOTTED.match(line))
            if target:
                norm_target_rhs = _normalize_hmac_aliases(target.group(2), hmac_aliases, lang)
                masked_target = _mask_code(norm_target_rhs, lang)
                if HASHER.search(masked_target) and not re.search(r"\.(?:hex)?digest\s*\(", masked_target):
                    # Simple names (h) and properties (this.ctx, self.ctx).
                    hashers.add(target.group(1))
            _note_parameter_fallbacks(line, fallback_names)
            # Lambda parameters hide inherited names only in the body.
            # The assignment on this line still uses the original text.
            ruled = _hide_py_lambda_bindings(line) if lang == "py" else line
            if hmac_aliases:
                ruled = _normalize_hmac_aliases(ruled, hmac_aliases, lang)
            checks: List[Tuple[str, Optional[str]]] = [
                (RULES[0], rule_self_minted(ruled, minted, lang)),
                (RULES[1], rule_secret(ruled, fallback_names)),
                (RULES[2], rule_compare(ruled, minted, lang)),
                (RULES[3], rule_reserialized(ruled, bodies, lang, hashers)),
            ]
            for rule, detail in checks:
                if detail is not None:
                    sink.append(Finding(number, rule, detail))
            if pending_alias_updates:
                pre_aliases = dict(hmac_aliases)
                note_alias = _note_py_hmac_alias_assign if lang == 'py' else _note_js_hmac_alias_assign
                block_saved: Dict[str, Optional[str]] = {}
                for alias_name, alias_rhs, alias_clear, sequential in pending_alias_updates:
                    if js_block_decl and "." not in alias_name and alias_name not in block_saved:
                        block_saved[alias_name] = hmac_aliases.get(alias_name)
                    note_alias(
                        hmac_aliases,
                        alias_name,
                        alias_rhs,
                        alias_clear,
                        hmac_aliases if sequential else pre_aliases,
                    )
                if js_block_decl and block_saved:
                    shadow_stack.append(("depth", pre_depth - 1, block_saved))
            if pending_direct_alias_updates:
                block_saved_direct: Dict[str, Optional[str]] = {}
                for local, alias_target in pending_direct_alias_updates:
                    if js_block_decl and local not in block_saved_direct:
                        block_saved_direct[local] = hmac_aliases.get(local)
                    if alias_target is not None:
                        hmac_aliases[local] = alias_target
                    elif uncond_js or js_block_decl:
                        hmac_aliases.pop(local, None)
                if js_block_decl and block_saved_direct:
                    shadow_stack.append(("depth", pre_depth - 1, block_saved_direct))
            if lang == 'js':
                while shadow_stack and shadow_stack[-1][0] == "stmt" and index >= shadow_stack[-1][1]:
                    _, _, stmt_saved = shadow_stack.pop()
                    _restore_js_shadows(stmt_saved, hmac_aliases)
                _expire_js_depth_shadows(shadow_stack, hmac_aliases, depth)
                if js_header_bindings:
                    opened_depth = pre_depth - leading_closes
                    saved_hdr: Dict[str, Optional[str]] = {}
                    for bname in js_header_bindings:
                        if bname in hmac_aliases:
                            saved_hdr[bname] = hmac_aliases.pop(bname)
                    if saved_hdr:
                        if depth > opened_depth:
                            shadow_stack.append(("depth", opened_depth, saved_hdr))
                        elif index + 1 < len(scope) and scope[index + 1][1].lstrip().startswith("{"):
                            shadow_stack.append(("pending_brace", depth, saved_hdr))
                        else:
                            shadow_stack.append(("stmt", index + 1, saved_hdr))
            if lang == 'py' and number not in applied_binding_lines:
                applied_binding_lines.add(number)
                for bound_name in py_direct_clears.get(number, ()):
                    hmac_aliases.pop(bound_name, None)
                for end_line, bound_names in py_block_shadows.get(number, ()):
                    saved: Dict[str, str] = {}
                    for bound_name in bound_names:
                        if bound_name in hmac_aliases:
                            saved[bound_name] = hmac_aliases.pop(bound_name)
                    shadow_stack.append((end_line, saved))
        return depth

    visited: Set[Tuple] = set()
    budget = [len(records) * 4 + 32]

    def _state_key(state):
        return (
            frozenset(state[0]),
            frozenset(state[1]),
            frozenset(state[2]),
            tuple(sorted(state[3].items())),
            tuple(sorted(state[4].items())),
        )

    def _copy_state(minted, bodies, hashers, fallback_names, hmac_aliases):
        return (set(minted), set(bodies), set(hashers), dict(fallback_names), dict(hmac_aliases))

    ident_chain_re = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*")

    def _subtree_names(root_index: int) -> Set[str]:
        names: Set[str] = set()
        stack = [root_index]
        while stack:
            idx = stack.pop()
            for _, raw_line in records[idx][0]:
                for chain in ident_chain_re.findall(raw_line):
                    if "." not in chain:
                        names.add(chain)
                    else:
                        parts = chain.split(".")
                        acc = parts[0]
                        names.add(acc)
                        for part in parts[1:]:
                            acc = acc + "." + part
                            names.add(acc)
                            names.add(part)
            stack.extend(grand for _, grand in children[idx])
        return names

    def _project_state(state, relevant: Set[str]):
        return (
            {name for name in state[0] if name in relevant},
            {name for name in state[1] if name in relevant},
            {name for name in state[2] if name in relevant},
            {name: detail for name, detail in state[3].items() if name in relevant},
            {name: target for name, target in state[4].items() if name in relevant},
        )

    def _merge_states(states):
        minted_merged: Set[str] = set()
        bodies_merged: Set[str] = set()
        hashers_merged: Set[str] = set()
        fallback_merged: Dict[str, str] = {}
        aliases_merged: Dict[str, str] = {}
        for state in states:
            minted_merged.update(state[0])
            bodies_merged.update(state[1])
            hashers_merged.update(state[2])
            for name, detail in state[3].items():
                fallback_merged.setdefault(name, detail)
            for name, target in state[4].items():
                aliases_merged.setdefault(name, target)
        return (minted_merged, bodies_merged, hashers_merged, fallback_merged, aliases_merged)

    def _child_states(scope_index, scope, states_before, child_prefix, child):
        child_scope = records[child][0]
        header = _header_text(child_scope, scope, child_prefix, lang)
        binding, hoisted = _scope_binding_name(header, lang)
        candidates = []
        if binding is not None:
            call_re = re.compile(r"(?<![\w$.])" + re.escape(binding) + r"(?:\?\.)?\s*\(")
            ref_re = re.compile(r"(?<![\w$.])" + re.escape(binding) + r"\b")
            rebind_re = re.compile(r"\A\s*" + re.escape(binding) + r"\s*=(?!=)")
            start = 0 if hoisted else child_prefix
            escaped = False
            for idx in range(start, len(scope)):
                masked_line = _mask_code(scope[idx][1], lang)
                if call_re.search(masked_line):
                    candidates.append(states_before[idx])
                elif ref_re.search(masked_line) and not rebind_re.match(masked_line):
                    escaped = True
            if not escaped and candidates and scope_index != 0:
                stack = [other for _, other in children[scope_index] if other != child]
                while stack and not escaped:
                    other = stack.pop()
                    for _, other_line in records[other][0]:
                        if ref_re.search(_mask_code(other_line, lang)):
                            escaped = True
                            break
                    if not escaped:
                        stack.extend(grand for _, grand in children[other])
            if not candidates or escaped or scope_index == 0:
                candidates.append(states_before[len(scope)])
        else:
            candidates.append(states_before[child_prefix])
            candidates.append(states_before[len(scope)])
        relevant = _subtree_names(child)
        unique = []
        seen_keys: Set[Tuple] = set()
        for state in candidates:
            projected = _project_state(state, relevant)
            key = _state_key(projected)
            if key not in seen_keys:
                seen_keys.add(key)
                unique.append(projected)
        if len(unique) > 4:
            merged = _merge_states(unique[3:])
            unique = unique[:3]
            if _state_key(merged) not in {_state_key(s) for s in unique}:
                unique.append(merged)
        return unique

    if records:
        worklist: List[Tuple[int, Tuple[Set[str], Set[str], Set[str], Dict[str, str], Dict[str, str]]]] = [
            (0, (set(), set(), set(), {}, {}))
        ]
        while worklist:
            scope_index, inherited = worklist.pop()
            memo_key = (scope_index, _state_key(inherited))
            if memo_key in visited or budget[0] <= 0:
                continue
            visited.add(memo_key)
            budget[0] -= 1
            scope, headed, parent, prefix = records[scope_index]
            minted = set(inherited[0])
            bodies = set(inherited[1])
            hashers = set(inherited[2])
            fallback_names = dict(inherited[3])
            hmac_aliases = dict(inherited[4])
            if headed and scope:
                # The header's parameters hide the same names from the parent.
                # The header can span lines, and a `) =>` line can follow the
                # names. `function make() { const h = mint(); "verify"(p, h, s) { use(h) } }`
                # uses the method parameter, not the minted h.
                parent_scope = records[parent][0] if parent is not None else None
                header = _header_text(scope, parent_scope, prefix, lang)
                for name in _parameter_names(header):
                    minted.discard(name)
                    bodies.discard(name)
                    hashers.discard(name)
                    hmac_aliases.pop(name, None)
                    for key in [k for k in fallback_names if k == name or k.startswith(name + ".")]:
                        fallback_names.pop(key, None)
                if "\n" in header:
                    # The parameter list spans lines. Record generic defaults from
                    # the joined header. A trailing comma hides them on one line.
                    _note_parameter_fallbacks(header, fallback_names)
            depth = 0
            base = 0
            if lang == 'js' and headed and scope:
                # The body brace may end the header line or start the next line.
                if brace_delta(scope[0][1]) > 0 or (len(scope) > 1 and scope[1][1].lstrip().startswith('{')):
                    base = 1
            shadow_stack: List[Tuple[int, Dict[str, str]]] = []
            applied_binding_lines: Set[int] = set()
            if not children[scope_index]:
                consume(
                    scope, 0, len(scope), minted, bodies, hashers, fallback_names,
                    hmac_aliases, shadow_stack, applied_binding_lines, depth, base, found)
                continue
            child_bindings_at: Dict[int, List[str]] = {}
            for child_prefix, child in children[scope_index]:
                child_scope = records[child][0]
                child_header = _header_text(child_scope, scope, child_prefix, lang)
                binding, hoisted = _scope_binding_name(child_header, lang)
                if binding:
                    target_idx = 0 if (lang == 'js' and hoisted) else child_prefix
                    child_bindings_at.setdefault(target_idx, []).append(binding)
            states_before = []
            for idx in range(len(scope)):
                if lang == 'py':
                    _expire_py_shadows(shadow_stack, hmac_aliases, scope[idx][0])
                for binding in child_bindings_at.get(idx, ()):
                    hmac_aliases.pop(binding, None)
                states_before.append(_copy_state(minted, bodies, hashers, fallback_names, hmac_aliases))
                depth = consume(
                    scope, idx, idx + 1, minted, bodies, hashers, fallback_names,
                    hmac_aliases, shadow_stack, applied_binding_lines, depth, base, found)
            if lang == 'py':
                _expire_py_shadows(shadow_stack, hmac_aliases, float("inf"))
            for binding in child_bindings_at.get(len(scope), ()):
                hmac_aliases.pop(binding, None)
            states_before.append(_copy_state(minted, bodies, hashers, fallback_names, hmac_aliases))
            next_items = []
            for child_prefix, child in sorted(children[scope_index]):
                for state in _child_states(scope_index, scope, states_before, child_prefix, child):
                    next_items.append((child, state))
            for item in reversed(next_items):
                worklist.append(item)
    _add_multiline_parameter_secrets(found, code_lines(text, lang))
    found.sort(key=lambda f: (f.line, RULES.index(f.rule)))
    return _one_finding_per_line_rule(found)


def _one_finding_per_line_rule(found: List[Finding]) -> List[Finding]:
    """Keep the first finding for each physical line and rule.

    A semicolon split keeps the source line. `signature == expected;
    signature == candidate` is two statements and one plain compare.
    """
    seen = set()
    kept: List[Finding] = []
    for item in found:
        key = (item.line, item.rule)
        if key in seen:
            continue
        seen.add(key)
        kept.append(item)
    return kept


def _multiline_parameter_groups(lines: List[Tuple[int, str]]) -> List[List[Tuple[int, str]]]:
    """Parameter lists and calls whose parentheses span more than one line.

    The closer ends the group. A `{` on the next line stays out. The caller
    decides whether the joined text is a function header.
    """
    groups: List[List[Tuple[int, str]]] = []
    index = 0
    while index < len(lines):
        depth = _paren_delta(lines[index][1])
        if depth <= 0:
            index += 1
            continue
        group = [lines[index]]
        cursor = index + 1
        while depth > 0 and cursor < len(lines) and len(group) < 30:
            group.append(lines[cursor])
            depth += _paren_delta(lines[cursor][1])
            cursor += 1
        if len(group) > 1 and depth <= 0:
            groups.append(group)
            index = cursor
            continue
        index += 1
    return groups


def _joined_offset_line(group: List[Tuple[int, str]], offset: int) -> int:
    """Source line of one character in the joined parameter group."""
    passed = 0
    for number, line in group:
        if offset < passed + len(line):
            return number
        passed += len(line) + 1
    return group[-1][0]


def _add_multiline_parameter_secrets(found: List[Finding], lines: List[Tuple[int, str]]) -> None:
    """Report secret defaults that a trailing comma splits across lines.

    `rule_secret` sees one physical line. `webhook_secret="",` is neither a
    finished parameter list nor an assignment. The joined header is both.
    Each occurrence keeps its own line. A nested callback with the same
    default text is not the outer parameter.
    """
    for group in _multiline_parameter_groups(lines):
        header = "\n".join(line for _, line in group)
        reported = {(item.line, item.detail) for item in found if item.rule == RULES[1]}
        for detail, offset in _parameter_secret_hits(header):
            number = _joined_offset_line(group, offset)
            if (number, detail) in reported:
                continue
            line = next(text for line_no, text in group if line_no == number)
            if rule_secret(line) == detail:
                reported.add((number, detail))
                continue
            found.append(Finding(number, RULES[1], detail))
            reported.add((number, detail))
