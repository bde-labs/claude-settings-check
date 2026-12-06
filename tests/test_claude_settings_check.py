import contextlib
import io
import json
import os
import sys
from typing import Any, Dict, List, Optional, Union
import unittest

from claude_settings_check import rules
from claude_settings_check.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLEAN = [0, "findings: 0 errors, 0 warnings, 0 notes" + chr(10), ""]


def run(argv: List[str], stdin: Optional[Union[str, bytes]] = None) -> List[Any]:
    out, err = io.StringIO(), io.StringIO()
    saved = sys.stdin
    if stdin is not None:
        raw = stdin if isinstance(stdin, bytes) else stdin.encode("utf-8")
        sys.stdin = io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = saved
    return [code, out.getvalue(), err.getvalue()]


def lint(doc: Union[str, Dict[str, Any]], scope: Optional[str] = None) -> List[Any]:
    text = doc if isinstance(doc, str) else json.dumps(doc)
    return run(["-"] + (["--scope", scope] if scope else []), stdin=text)


def perms(**lists: Any) -> Dict[str, Any]:
    return {"permissions": lists}


def hooks(event: str, matcher: str) -> Dict[str, Any]:
    return {"hooks": {event: [{"matcher": matcher, "hooks": [{"type": "command", "command": "echo hi"}]}]}}


def hits(result: List[Any]) -> List[str]:
    out: List[str] = []
    for line in result[1].splitlines():
        if not line.startswith("findings:"):
            head, severity = line.split(": ")[:2]
            out.append("%s %s" % (head, severity))
    return out


def sample(name: str) -> str:
    return os.path.join(ROOT, "samples", name)


class SettingsTests(unittest.TestCase):
    def test_clean_file_exits_0(self) -> None:
        self.assertEqual(run([sample("clean.json")]), CLEAN)
        good = perms(allow=["Bash(git status)", "Read(docs/guide.md)", "mcp__github__*", "mcp__github__create_issue", "Grep(*)", "Bash(npm run test:*)"], deny=["mcp__*", "Bash(rm -rf /)"])
        self.assertEqual(lint(good, "user"), CLEAN)

    def test_grep_deny_is_an_error_naming_read(self) -> None:
        got = lint(perms(deny=["Grep(docs/**)"]))
        self.assertEqual((got[0], hits(got)), (1, ["dead-rule permissions.deny[0] error"]))
        self.assertIn("use Read(...) instead", got[1])

    def test_other_dead_tools_name_their_replacement(self) -> None:
        got = lint(perms(allow=["Write(a)", "NotebookEdit(a)", "MultiEdit(a)", "Glob(a)", "Write(*)", "Write"]), "local")
        self.assertEqual(hits(got), ["dead-rule permissions.allow[%d] error" % i for i in range(4)])
        self.assertEqual(got[1].count("use Edit(...) instead"), 3)
        self.assertEqual(got[1].count("use Read(...) instead"), 1)

    def test_mcp_rule_with_parentheses_is_an_error(self) -> None:
        got = lint(perms(deny=["mcp__github(*)", "mcp__github__create_issue"]))
        self.assertEqual((got[0], hits(got)), (1, ["dead-rule permissions.deny[0] error"]))
        self.assertIn("skips it at load", got[1])

    def test_mcp_star_is_an_error_in_allow_and_passes_in_deny(self) -> None:
        got = lint(perms(allow=["mcp__*", "*", "B*", "mcp__*__x"]), "local")
        self.assertEqual(hits(got), ["dead-rule permissions.allow[%d] error" % i for i in range(4)])
        self.assertEqual(lint(perms(deny=["mcp__*", "B*"], ask=["mcp__*"]), "user"), CLEAN)

    def test_content_field_rules_are_errors(self) -> None:
        got = lint(perms(deny=["Bash(command:rm *)", "Bash(command :rm *)", "Grep(path : docs/**)"], allow=["Read(file_path:/x)", "Read(path:x)", "WebFetch(url:x)", "WebFetch(domain:example.com)"]), "local")
        self.assertEqual(hits(got), ["dead-rule permissions.allow[%d] error" % i for i in range(3)] + ["dead-rule permissions.deny[%d] error" % i for i in range(3)])

    def test_parameter_rules_on_file_tools_pass_in_deny_and_ask(self) -> None:
        valid = perms(
            deny=["Grep(output_mode:content)", "Grep(output_mode : content)", "Grep(-i:true)", "NotebookEdit(edit_mode:delete)", "Glob(pattern:*.py)", "Write(content:secret)"],
            ask=["Grep(head_limit:10)", "NotebookEdit(edit_mode:replace)"],
        )
        self.assertEqual(lint(valid, "local"), CLEAN)
        in_allow = lint(perms(allow=["Grep(output_mode:content)"]), "local")
        self.assertEqual((in_allow[0], hits(in_allow)), (1, ["dead-rule permissions.allow[0] error"]))
        invalid = lint(
            perms(deny=["Grep(C:/secret)", "Grep(output_mode:)", "Grep(output_mdoe:content)", "Grep(docs:private/**)", "Grep(edit_mode:delete)", "MultiEdit(edits:x)"]),
            "local",
        )
        self.assertEqual((invalid[0], hits(invalid)), (1, ["dead-rule permissions.deny[%d] error" % i for i in range(6)]))

    def test_colon_star_must_end_the_specifier(self) -> None:
        got = lint(perms(allow=["Bash(git:* push)"]), "user")
        self.assertEqual((got[0], hits(got)), (1, ["bash-shape permissions.allow[0] error"]))
        self.assertEqual(lint(perms(allow=["Bash(git push:*)", "Bash(git:*)"]), "user"), CLEAN)

    def test_star_in_the_second_word_warns(self) -> None:
        got = lint(perms(allow=["Bash(git * main)", "Bash(git *)", "Bash(git status *)", "Bash(npm run *)"]), "user")
        self.assertEqual((got[0], hits(got)), (0, ["bash-shape permissions.allow[0] warning"]))

    def test_wrapper_programs_with_a_star_warn_in_allow_only(self) -> None:
        names = ["npx", "docker exec", "devbox run", "direnv exec", "mise exec"]
        got = lint(perms(allow=["Bash(%s *)" % n for n in names] + ["Bash(npx eslint .)"]), "user")
        self.assertEqual(hits(got), ["bash-shape permissions.allow[%d] warning" % i for i in range(5)])
        self.assertEqual(lint(perms(ask=["Bash(npx *)"]), "user"), CLEAN)

    def test_risky_bash_deny_gets_one_note(self) -> None:
        got = lint(perms(deny=["Bash(curl *)", "Bash(wget:*)", "Bash(rm *)", "Bash(git push *)"], ask=["Bash(rm *)"]), "user")
        self.assertEqual((got[0], hits(got)), (0, ["bash-shape permissions.ask[0] note"]))
        self.assertIn("not a security boundary", got[1])
        self.assertEqual(lint(perms(deny=["Bash(curl example.com)", "Bash(ls *)"]), "user"), CLEAN)

    def test_single_slash_path_warns(self) -> None:
        got = lint(perms(allow=["Edit(/Users/alice/x)"]), "local")
        self.assertEqual((got[0], hits(got)), (0, ["path-pattern permissions.allow[0] warning"]))
        self.assertIn("write //", got[1])
        also = lint(perms(allow=["Read(/home/a)", "Read(/etc/a)", "Edit(/tmp/a)", "Edit(/var/a)", "Read(/opt/a)", "Read(//Users/a)"]), "local")
        self.assertEqual(hits(also), ["path-pattern permissions.allow[%d] warning" % i for i in range(4)])

    def test_user_scope_notes_every_single_slash_path(self) -> None:
        got = lint(perms(allow=["Read(/opt/a)", "Read(//opt/a)", "Bash(/opt/a)"]), "user")
        self.assertEqual(hits(got), ["path-pattern permissions.allow[0] note"])
        self.assertIn("~/.claude/", got[1])
        self.assertEqual(lint(perms(allow=["Read(/opt/a)"]), "local"), CLEAN)

    def test_bang_rules(self) -> None:
        first = lint(perms(deny=["Edit(!a/b)", "Edit(!/x)", "Edit(!~/x)", "Edit(!//x)"]), "local")
        self.assertEqual(hits(first), ["path-pattern permissions.deny[0] note", "path-pattern permissions.deny[1] warning", "path-pattern permissions.deny[2] warning", "path-pattern permissions.deny[3] warning"])
        later = lint(perms(allow=["Read(x)", "Read(!x/y)"]), "local")
        self.assertEqual(later, CLEAN)

    def test_single_leading_directory_differs_between_allow_and_deny(self) -> None:
        got = lint(perms(allow=["Edit(src/**)", "Read(a/b/**)", "Edit(src/*.py)", "Edit(**/src/**)"], deny=["Edit(src/**)"]), "local")
        self.assertEqual((got[0], hits(got)), (0, ["path-pattern permissions.allow[0] note"]))
        self.assertIn("current directory", got[1])

    def test_read_deny_without_an_edit_deny_gets_a_note(self) -> None:
        got = lint(perms(deny=["Read(secrets/**)", "Read(.env)", "Edit(.env)"]), "local")
        self.assertEqual((got[0], hits(got)), (0, ["path-pattern permissions.deny[0] note"]))
        self.assertIn("not NotebookEdit", got[1])

    def test_default_mode_warns_in_project_scope_and_passes_in_user_scope(self) -> None:
        for mode in rules.BAD_MODES:
            doc = perms(defaultMode=mode)
            for scope in (None, "project", "local"):
                got = lint(doc, scope)
                self.assertEqual((got[0], hits(got)), (0, ["scope-and-hooks permissions.defaultMode warning"]), mode)
            self.assertEqual(lint(doc, "user"), CLEAN)
            self.assertEqual(lint(doc, "managed"), CLEAN)
        self.assertEqual(lint(perms(defaultMode="acceptEdits")), CLEAN)

    def test_project_permissions_note_the_trust_dialog_once(self) -> None:
        got = lint(perms(allow=["Bash(git status)"], additionalDirectories=["../x"]))
        self.assertEqual(hits(got), ["scope-and-hooks permissions.allow note"])
        self.assertIn("workspace trust dialog", got[1])
        self.assertEqual(hits(lint(perms(additionalDirectories=["../x"]))), ["scope-and-hooks permissions.additionalDirectories note"])
        self.assertEqual(lint(perms(allow=["Bash(git status)"]), "local"), CLEAN)
        self.assertEqual(lint(perms(allow=[])), CLEAN)

    def test_exact_mcp_matcher_is_an_error_and_a_pattern_passes(self) -> None:
        got = lint(hooks("PreToolUse", "mcp__memory"))
        self.assertEqual((got[0], hits(got)), (1, ["scope-and-hooks hooks.PreToolUse[0].matcher error"]))
        self.assertEqual(lint(hooks("PreToolUse", "mcp__memory__.*")), CLEAN)
        for valid in ("mcp__memory__create_entities", "Bash|mcp__memory__create_entities", "mcp__memory__create_entities, mcp__github__create_issue", "mcp__my-server__tool_v2"):
            self.assertEqual(lint(hooks("PreToolUse", valid)), CLEAN, valid)
        for invalid in ("mcp__", "mcp__memory__", "mcp____create_entities", "mcp__a b__c", "mcp__memory__create_entities|mcp__files"):
            self.assertEqual(lint(hooks("PreToolUse", invalid))[0], 1, invalid)
        for event in rules.TOOL_EVENTS:
            self.assertEqual(lint(hooks(event, "mcp__a, mcp__b"))[0], 1, event)
            self.assertEqual(lint(hooks(event, "mcp__a__tool_one, mcp__b__tool_two")), CLEAN, event)
        self.assertEqual(lint(hooks("PreToolUse", "Bash|mcp__files"))[0], 1)
        self.assertEqual(lint(hooks("PreToolUse", "Bash|Edit")), CLEAN)

    def test_matcher_on_an_event_without_matcher_support_warns(self) -> None:
        got = lint(hooks("Stop", "Bash"))
        self.assertEqual((got[0], hits(got)), (0, ["scope-and-hooks hooks.Stop[0].matcher warning"]))
        for event in rules.NO_MATCHER_EVENTS:
            self.assertEqual(hits(lint(hooks(event, "x"))), ["scope-and-hooks hooks.%s[0].matcher warning" % event])
        self.assertEqual(lint(hooks("Stop", "*")), CLEAN)
        self.assertEqual(lint(hooks("Stop", "")), CLEAN)
        self.assertEqual(lint(hooks("SessionStart", "mcp__memory")), CLEAN)

    def test_unanchored_edit_pattern_gets_a_note(self) -> None:
        got = lint(hooks("PreToolUse", "Edit.*"))
        self.assertEqual((got[0], hits(got)), (0, ["scope-and-hooks hooks.PreToolUse[0].matcher note"]))
        self.assertIn("NotebookEdit", got[1])
        self.assertEqual(lint(hooks("PreToolUse", "^Edit.*$")), CLEAN)
        self.assertEqual(lint(hooks("PreToolUse", "Bash.*")), CLEAN)

    def test_findings_are_grouped_by_check_id_and_counted(self) -> None:
        doc = perms(allow=["Grep(a)", "Bash(git * x)", "Edit(/Users/a)"], defaultMode="auto")
        doc.update(hooks("Stop", "Bash"))
        got = lint(doc, "local")
        self.assertEqual(got[1].splitlines()[-1], "findings: 1 errors, 4 warnings, 0 notes (dead-rule 1, bash-shape 1, path-pattern 1, scope-and-hooks 2)")
        self.assertEqual([h.split(" ")[0] for h in hits(got)], ["dead-rule", "bash-shape", "path-pattern", "scope-and-hooks", "scope-and-hooks"])

    def test_unexpected_shapes_are_ignored(self) -> None:
        for doc in ({}, {"permissions": 5}, {"permissions": {"allow": "x", "deny": [1, None, {}]}}, {"hooks": [1]}, {"hooks": {"Stop": 3}}, {"hooks": {"Stop": [4, {"matcher": 5}]}}):
            self.assertEqual(lint(doc, "local"), CLEAN, str(doc))

    def test_committed_samples(self) -> None:
        expected = {"clean.json": 0, "dead-rules.json": 1, "bash-rules.json": 1, "paths.json": 0, "scope-project.json": 0, "hooks.json": 1, "invalid.json": 2}
        for name, code in expected.items():
            self.assertEqual(run([sample(name)])[0], code, name)
        self.assertEqual(sorted(os.listdir(os.path.join(ROOT, "samples"))), sorted(expected))
        user = run([sample("scope-project.json"), "--scope", "user"])
        self.assertEqual(user, CLEAN)

    def test_stdin_and_file_agree(self) -> None:
        with open(sample("dead-rules.json")) as fh:
            text = fh.read()
        self.assertEqual(run([sample("dead-rules.json")]), lint(text))

    def test_invalid_json_exits_2(self) -> None:
        code, out, err = run([sample("invalid.json")])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: " + sample("invalid.json")[:40] + "...: not valid JSON" + chr(10))
        self.assertEqual(lint("[1, 2]"), [2, "", "error: -: the settings file must be a JSON object" + chr(10)])
        self.assertEqual(lint("")[0], 2)

    def test_non_utf8_and_oversized_input_exit_2(self) -> None:
        self.assertEqual(run(["-"], stdin=bytes([255, 254, 0])), [2, "", "error: -: the file is not UTF-8 text" + chr(10)])
        big = run(["-"], stdin=" " * (rules.MAX_BYTES + 1))
        self.assertEqual(big, [2, "", "error: -: the file is too large (limit is 1000000 bytes)" + chr(10)])

    def test_usage_and_unreadable_file_exit_2(self) -> None:
        for argv in ([], ["a", "b"], ["--bogus"], [""], ["--scope", "user"], ["x.json", "--scope"], ["x.json", "--scope", "team"], ["x.json", "--scope", "user", "--scope", "local"]):
            self.assertEqual(run(argv), [2, "", rules.USAGE + chr(10)], str(argv))
        code, out, err = run(["no" + chr(233) + "/missing.json"])
        self.assertEqual((code, out), (2, ""))
        self.assertEqual(err, "error: no?/missing.json: cannot read the file" + chr(10))


if __name__ == "__main__":
    unittest.main()
