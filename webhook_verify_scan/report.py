from typing import List, Tuple

from webhook_verify_scan.scan import Finding


def render(path: str, findings: List[Finding]) -> Tuple[str, int]:
    lines = ["%s:%d: %s: %s" % (path, f.line, f.rule, f.detail) for f in findings]
    lines.append("summary: %d findings" % len(findings))
    return "\n".join(lines) + "\n", 1 if findings else 0
