import json
import sys
from typing import Any, List, Optional, Tuple

from . import rules
from .hooks import check_hooks, check_scope
from .model import render, show
from .perms import check_permissions


def fail(line: str) -> int:
    sys.stderr.write(line + chr(10))
    return 2


def parse_args(argv: List[str]) -> Optional[Tuple[str, str]]:
    scope = "project"
    rest: List[str] = []
    i = 0
    seen = False
    while i < len(argv):
        if argv[i] == "--scope":
            if seen or i + 1 >= len(argv) or argv[i + 1] not in rules.SCOPES:
                return None
            scope, seen = argv[i + 1], True
            i += 2
        else:
            rest.append(argv[i])
            i += 1
    if len(rest) != 1 or rest[0] == "" or (rest[0].startswith("-") and rest[0] != "-"):
        return None
    return rest[0], scope


def read(path: str) -> Optional[bytes]:
    try:
        if path == "-":
            return sys.stdin.buffer.read(rules.MAX_BYTES + 1)
        with open(path, "rb") as fh:
            return fh.read(rules.MAX_BYTES + 1)
    except OSError:
        return None


def main(argv: List[str]) -> int:
    args = parse_args(argv)
    if args is None:
        return fail(rules.USAGE)
    path, scope = args
    blob = read(path)
    if blob is None:
        return fail("error: %s: cannot read the file" % show(path, 40))
    if len(blob) > rules.MAX_BYTES:
        return fail("error: %s: the file is too large (limit is %d bytes)" % (show(path, 40), rules.MAX_BYTES))
    try:
        doc: Any = json.loads(blob.decode("utf-8"))
    except UnicodeDecodeError:
        return fail("error: %s: the file is not UTF-8 text" % show(path, 40))
    except ValueError:
        return fail("error: %s: not valid JSON" % show(path, 40))
    if not isinstance(doc, dict):
        return fail("error: %s: the settings file must be a JSON object" % show(path, 40))
    found = check_permissions(doc, scope) + check_scope(doc, scope) + check_hooks(doc)
    found.sort(key=lambda f: rules.ID_ORDER.index(f.check))
    sys.stdout.write(render(found, rules.ID_ORDER))
    return 1 if any(f.severity == "error" for f in found) else 0


def main_cli() -> int:
    return main(sys.argv[1:])
