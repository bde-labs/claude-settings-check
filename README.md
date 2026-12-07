# claude-settings-check

Lint a Claude Code settings.json for permission rules and hook matchers that never match.

[![Checks](https://github.com/bde-labs/claude-settings-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/claude-settings-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own file
uvx --from git+https://github.com/bde-labs/claude-settings-check claude-settings-check path/to/settings.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/claude-settings-check
claude-settings-check path/to/settings.json

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/claude-settings-check.git && cd claude-settings-check
python3 -B -m claude_settings_check samples/clean.json
```

The bundled sample exits 0:

```
findings: 0 errors, 0 warnings, 0 notes
```

A small offline linter for a Claude Code `settings.json` (user, project, local or managed). It lists permission rules and hook matchers that look right but do nothing, as the vendor's own documentation describes them: a `Grep(docs/**)` deny rule that is accepted but never blocks a search, an allow rule `mcp__*` that approves nothing, a hook matcher `mcp__memory` that matches no tool. It only reads the file. It does not run Claude Code, run hooks, read `~/.claude` or contact a server, and it does not decide whether a command would be allowed.

## What a clean result does not mean

- The tool never claims a file is safe. A clean result means none of the patterns below was found.
- The rules reflect the Claude Code documentation as read on Nov 27, 2026 and re-read on Dec 1, 2026: https://code.claude.com/docs/en/permissions, https://code.claude.com/docs/en/settings and https://code.claude.com/docs/en/hooks. These are the vendor's own description of its product.
- Behavior varies by Claude Code version, and Claude Code's own startup warnings and `claude doctor` are the authority. Two limits from the docs: `bypassPermissions` took effect from any settings file before Claude Code v2.1.257, and a Read deny blocks Write only from v2.1.228.
- A Bash deny rule is not a security boundary, and this tool does not make it one.
- Not checked: tool-name typos (the canonical tool list is on another page), which warnings Claude Code already prints, whether the docs match your installed version, managed-settings delivery, `.mcp.json`, hook script contents and plugin manifests.
- All samples are invented: paths such as `/Users/alice/...` and no real settings, tokens or servers.

## Run

From this folder: `python3 -B -m claude_settings_check SETTINGS_FILE [--scope user|project|local|managed]` (use `-` to read standard input). The default scope is `project`. `bash check` runs the unit tests and the committed samples, offline.

## Output and exit codes

One line per finding, `CHECK-ID JSON-PATH: SEVERITY: message`, where the path looks like `permissions.deny[2]` or `hooks.PreToolUse[0].matcher`, then `findings: E errors, W warnings, N notes (CHECK-ID count, ...)`. Exit 1 if any finding is an error, 0 otherwise (warnings and notes do not fail). Exit 2, with one line on standard error and nothing on standard output, for invalid JSON, a file that is not a JSON object, not UTF-8, unreadable or over 1,000,000 bytes, and a bad command line.

## Checks

| Check id | Severity | Meaning |
|---|---|---|
| `dead-rule` | error | In `allow`, `ask` or `deny`: a `Write`, `NotebookEdit`, `MultiEdit`, `Glob` or `Grep` path rule whose specifier is not `*` (never matches; use `Edit` or `Read`; known non-content input-parameter rules such as `Grep(output_mode:content)` in `deny` or `ask` are valid); an `mcp__` rule with parentheses (skipped at load); a rule on a content field (`command`, `file_path`, `path`, `notebook_path`, `url`) such as `Bash(command:rm *)` (with or without whitespace around `:`); an allow rule with a tool-name pattern that has no literal `mcp__SERVER__` prefix (`*`, `B*`, `mcp__*`). The same pattern in deny or ask is valid. |
| `bash-shape` | error, warning, note | In an allow `Bash` rule: `:*` anywhere but the end (error); a `*` in the word after the program name, as in `git * main` (warning); `npx`, `docker exec`, `devbox run`, `direnv exec` or `mise exec` followed by `*` (warning). One note per file when a deny or ask Bash rule is `curl`, `wget`, `rm` or `git push` with a trailing `*`. |
| `path-pattern` | warning, note | For `Read` and `Edit` rules: a single leading `/` followed by `Users/`, `home/`, `etc/`, `tmp/` or `var/` (warning; it anchors at the settings source, write `//`); with `--scope user`, any single-slash path (note); a `!` rule that comes first in its list (note) or that starts with `/` or `~/` (warning); an allow rule `dir/**` with one leading directory (note; deny and ask match at any depth); a Read deny with no Edit deny for the same text (note). |
| `scope-and-hooks` | error, warning, note | `permissions.defaultMode` of `auto` or `bypassPermissions` in project or local scope (warning); project `permissions.allow` or `additionalDirectories` (one note: applies only after the workspace trust dialog); a matcher on a tool event (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PermissionRequest`, `PermissionDenied`) made only of letters, digits, `_`, `-`, spaces, `,` and `|` containing an incomplete `mcp__` prefix rather than a full `mcp__SERVER__TOOL` name (error: an exact match that matches no tool; write `mcp__SERVER__.*` or the full `mcp__SERVER__TOOL` name); a matcher on an event without matcher support (`UserPromptSubmit`, `PostToolBatch`, `Stop`, `TeammateIdle`, `TaskCreated`, `TaskCompleted`, `WorktreeCreate`, `WorktreeRemove`, `MessageDisplay`, `CwdChanged`) other than empty or `*` (warning); an unanchored pattern with `Edit` and no leading `^` (note: also matches `NotebookEdit`). |

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/claude-settings-check/issues) or start a [discussion](https://github.com/bde-labs/claude-settings-check/discussions). Run `bash check` from the repository root to verify all tests offline.
