from typing import Any, Dict, List

from . import rules
from .model import Finding, show


def exact_mode(matcher: str) -> bool:
    return all(c in rules.EXACT_CHARS for c in matcher)


def full_mcp_tool(part: str) -> bool:
    if not part.startswith("mcp__") or " " in part:
        return False
    rest = part[5:]
    cut = rest.find("__")
    return cut > 0 and cut + 2 < len(rest)


def check_scope(doc: Dict[str, Any], scope: str) -> List[Finding]:
    found: List[Finding] = []
    perms = doc.get("permissions")
    if not isinstance(perms, dict):
        return found
    mode = perms.get("defaultMode")
    if scope in ("project", "local") and isinstance(mode, str) and mode in rules.BAD_MODES:
        found.append(Finding("scope-and-hooks", "warning", "permissions.defaultMode", "%s has no effect from a %s settings file" % (show(mode), scope)))
    if scope == "project":
        for key in ("allow", "additionalDirectories"):
            if perms.get(key):
                found.append(Finding("scope-and-hooks", "note", "permissions." + key, "project permissions.allow and additionalDirectories apply only after the workspace trust dialog is accepted"))
                break
    return found


def check_matcher(event: str, matcher: str, where: str) -> List[Finding]:
    shown = show(matcher)
    if event in rules.NO_MATCHER_EVENTS:
        if matcher not in ("", "*"):
            return [Finding("scope-and-hooks", "warning", where, "%s: the %s event has no matcher support, so the matcher is silently ignored" % (shown, event))]
        return []
    if event not in rules.TOOL_EVENTS:
        return []
    if exact_mode(matcher):
        parts = [part.strip() for part in matcher.replace(",", "|").split("|")]
        if any(part.startswith("mcp__") and not full_mcp_tool(part) for part in parts):
            return [Finding("scope-and-hooks", "error", where, "%s is an exact match and matches no tool; write mcp__SERVER__.* or the full tool name" % shown)]
        return []
    if "Edit" in matcher and not matcher.startswith("^"):
        return [Finding("scope-and-hooks", "note", where, "%s is an unanchored pattern and also matches NotebookEdit; anchor it with ^ and $" % shown)]
    return []


def check_hooks(doc: Dict[str, Any]) -> List[Finding]:
    found: List[Finding] = []
    hooks = doc.get("hooks")
    if not isinstance(hooks, dict):
        return found
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for i, group in enumerate(groups):
            if isinstance(group, dict) and isinstance(group.get("matcher"), str):
                found.extend(check_matcher(str(event), group["matcher"], "hooks.%s[%d].matcher" % (show(str(event)), i)))
    return found
