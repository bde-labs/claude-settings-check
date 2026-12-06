from typing import Any, List, NamedTuple, Optional


class Rule(NamedTuple):
    text: str
    tool: str
    spec: Optional[str]
    where: str


def parse_rule(text: str, where: str) -> Rule:
    if text.endswith(")") and "(" in text:
        cut = text.index("(")
        return Rule(text, text[:cut], text[cut + 1:-1], where)
    return Rule(text, text, None, where)


def rule_list(perms: Any, name: str) -> List[Rule]:
    if not isinstance(perms, dict) or not isinstance(perms.get(name), list):
        return []
    items = perms[name]
    return [parse_rule(v, "permissions.%s[%d]" % (name, i)) for i, v in enumerate(items) if isinstance(v, str)]
