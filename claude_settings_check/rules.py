MAX_BYTES = 1000000
SCOPES = ("user", "project", "local", "managed")
USAGE = "error: expected SETTINGS_FILE (or - for standard input) and optionally --scope user|project|local|managed"
LISTS = ("allow", "ask", "deny")
DEAD_TOOLS = {"Write": "Edit", "NotebookEdit": "Edit", "MultiEdit": "Edit", "Glob": "Read", "Grep": "Read"}
TOOL_PARAMS = {
    "Write": ("content",),
    "NotebookEdit": ("cell_id", "cell_type", "edit_mode", "new_source"),
    "MultiEdit": (),
    "Glob": ("pattern",),
    "Grep": ("pattern", "glob", "type", "output_mode", "head_limit", "offset", "multiline", "context", "-i", "-n", "-A", "-B", "-C", "-o"),
}
CONTENT_FIELDS = ("command", "file_path", "path", "notebook_path", "url")
WRAPPERS = ("npx", "docker exec", "devbox run", "direnv exec", "mise exec")
RISKY_BASH = ("curl", "wget", "rm", "git push")
ROOT_DIRS = ("Users/", "home/", "etc/", "tmp/", "var/")
TOOL_EVENTS = ("PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "PermissionDenied")
NO_MATCHER_EVENTS = (
    "UserPromptSubmit", "PostToolBatch", "Stop", "TeammateIdle", "TaskCreated", "TaskCompleted",
    "WorktreeCreate", "WorktreeRemove", "MessageDisplay", "CwdChanged",
)
EXACT_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_- ,|"
BAD_MODES = ("auto", "bypassPermissions")
ID_ORDER = ("dead-rule", "bash-shape", "path-pattern", "scope-and-hooks")
