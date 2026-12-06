from typing import Any, Dict, List, Optional

from . import rules
from .model import Finding, show
from .parse import Rule, rule_list


def err(where: str, message: str) -> Finding:
    return Finding("dead-rule", "error", where, message)


def anchored(tool: str) -> bool:
    if not tool.startswith("mcp__"):
        return False
    rest = tool[5:]
    cut = rest.find("__")
    return cut > 0 and "*" not in rest[:cut]


def param_name(spec: str) -> Optional[str]:
    if ":" not in spec:
        return None
    head, tail = spec.split(":", 1)
    name = head.strip()
    if not name or name[0].isdigit():
        return None
    if len(name) == 1 and name.isalpha() and tail.startswith(("/", "\\")):
        return None
    if not all(c.isalnum() or c in ("_", "-") for c in name) or not any(c.isalpha() for c in name):
        return None
    return name


def dead_rules(kind: str, items: List[Rule]) -> List[Finding]:
    found: List[Finding] = []
    for r in items:
        shown = show(r.text)
        field = param_name(r.spec) if r.spec is not None else None
        if r.tool.startswith("mcp__") and r.spec is not None:
            found.append(err(r.where, "%s has parentheses, so Claude Code skips it at load; write the bare tool name" % shown))
        elif field in rules.CONTENT_FIELDS:
            found.append(err(r.where, "%s names a content field; it is ignored with a startup warning" % shown))
        elif r.tool in rules.DEAD_TOOLS and r.spec is not None and r.spec != "*":
            if not (kind in ("deny", "ask") and field in rules.TOOL_PARAMS.get(r.tool, ()) and r.spec.split(":", 1)[1].strip() != ""):
                found.append(err(r.where, "%s is accepted but never matches; use %s(...) instead" % (shown, rules.DEAD_TOOLS[r.tool])))
        elif kind == "allow" and "*" in r.tool and not anchored(r.tool):
            found.append(err(r.where, "%s is an allow rule with a tool-name pattern that has no literal mcp__SERVER__ prefix; it is skipped" % shown))
    return found


def bash_shape(kind: str, items: List[Rule]) -> List[Finding]:
    found: List[Finding] = []
    noted = False
    for r in items:
        if r.tool != "Bash" or r.spec is None:
            continue
        spec, shown = r.spec, show(r.text)
        if kind == "allow":
            at = spec.find(":*")
            while at != -1:
                if at + 2 != len(spec):
                    found.append(Finding("bash-shape", "error", r.where, "%s: ':*' only works at the end of the specifier; elsewhere the colon is literal" % shown))
                    break
                at = spec.find(":*", at + 1)
            words = spec.split(" ")
            if len(words) > 2 and "*" in words[1]:
                found.append(Finding("bash-shape", "warning", r.where, "%s: a '*' in the word after the program name can match more than you expect" % shown))
            for prog in rules.WRAPPERS:
                if spec.startswith(prog + " *"):
                    found.append(Finding("bash-shape", "warning", r.where, "%s: the rule matches whatever %s runs next" % (shown, prog)))
        elif not noted:
            base = spec
            for tail in (":*", " *", "*"):
                if base.endswith(tail):
                    base = base[:-len(tail)]
                    break
            if base != spec and base in rules.RISKY_BASH:
                noted = True
                found.append(Finding("bash-shape", "note", r.where, "%s: a Bash rule is not a security boundary (full paths, sh -c and git -C are not matched)" % shown))
    return found


def single_dir(spec: str) -> bool:
    if not spec.endswith("/**"):
        return False
    head = spec[:-3]
    return head != "" and "/" not in head and "*" not in head and head[0] not in ("~", ".", "!")


def path_pattern(kind: str, items: List[Rule], scope: str, others: Dict[str, List[Rule]]) -> List[Finding]:
    found: List[Finding] = []
    for i, r in enumerate(items):
        if r.tool not in ("Read", "Edit") or r.spec is None:
            continue
        spec, shown = r.spec, show(r.text)
        single = spec.startswith("/") and not spec.startswith("//")
        if single and spec[1:].startswith(rules.ROOT_DIRS):
            found.append(Finding("path-pattern", "warning", r.where, "%s anchors at the settings source, not the filesystem root; write // for an absolute path" % shown))
        if single and scope == "user":
            found.append(Finding("path-pattern", "note", r.where, "%s resolves under ~/.claude/ in user settings" % shown))
        if spec.startswith("!"):
            if i == 0:
                found.append(Finding("path-pattern", "note", r.where, "%s is listed before any earlier rule, so it carves nothing out" % shown))
            if spec[1:].startswith(("/", "~/")):
                found.append(Finding("path-pattern", "warning", r.where, "%s: a ! pattern starting with / or ~/ is read relative to the current directory" % shown))
        if kind == "allow" and single_dir(spec):
            found.append(Finding("path-pattern", "note", r.where, "%s matches only under the current directory; in deny or ask the same text matches at any depth" % shown))
        if kind == "deny" and r.tool == "Read" and not any(o.tool == "Edit" and o.spec == spec for o in others["deny"]):
            found.append(Finding("path-pattern", "note", r.where, "%s also blocks Edit and Write but not NotebookEdit, and no Edit deny rule names the same path" % shown))
    return found


def check_permissions(doc: Dict[str, Any], scope: str) -> List[Finding]:
    perms = doc.get("permissions")
    lists = {name: rule_list(perms, name) for name in rules.LISTS}
    found: List[Finding] = []
    for name in rules.LISTS:
        found.extend(dead_rules(name, lists[name]))
    shape: List[Finding] = []
    for name in rules.LISTS:
        shape.extend(bash_shape(name, lists[name]))
    notes = [f for f in shape if f.severity == "note"]
    found.extend(f for f in shape if f.severity != "note" or f is notes[0])
    for name in rules.LISTS:
        found.extend(path_pattern(name, lists[name], scope, lists))
    return found
