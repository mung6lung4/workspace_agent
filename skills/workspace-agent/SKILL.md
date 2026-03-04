---
name: workspace-agent
description: Use the local MCP tools (fs.*, search.rg, git.*, shell.run) instead of Codex built-in file IO. Triggers when the task involves reading/writing files, searching code, running rg/git commands, or running allowed shell commands in an allowed root.
---

# Workspace Agent (MCP-first)

When a request involves **files**, **search**, **git**, or **running commands**, prefer the MCP tools provided by the `fs` server over any built-in filesystem behavior.

## Tool routing (do this first)

- **Read file content** → `fs.read_file`
- **Write/modify files** → `fs.write_file` (prefer `mode="overwrite"` + `atomic=true`)
- **List directory** → `fs.list_dir`
- **Glob** → `fs.glob`
- **File metadata** → `fs.stat`
- **Search in workspace** → `search.rg` (preferred over manual scanning)
- **Git state** → `git.status`, `git.diff`, `git.log`, `git.show`, `git.blame`
- **Run commands** → `shell.run` (only for allowed executables + allowed prefixes)

## Safety / boundaries

- All paths and `cwd` must be inside the configured `allowed_roots`.
- If a command/prefix is blocked by policy, do **not** try to bypass it; ask the user to adjust the allowlist in the config UI.

## Assumptions / fallback

This skill assumes an MCP server named `fs` is configured in Codex (`mcp_servers.fs`) and exposes tools:
`fs.*`, `search.rg`, `git.*`, `shell.run`.

If the `fs` MCP server is not available / tools are missing, stop relying on MCP and proceed with the best available fallback (and tell the user what’s missing).

