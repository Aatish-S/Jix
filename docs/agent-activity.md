# Watching an AI agent work (Agent activity)

When Hermes, Claude Code or any other MCP client drives Jix, you normally see only its final answer. **View > Agent
activity** shows every tool call as it happens, so you can follow along, learn what it looks at, and stop it if it goes
the wrong way.

## What you see

- One line per call: time, kind, tool, what it asked for, and how it ended (`running...`, `ok, 38 ms`, `FAILED`).
  Kinds: `read` (looks only), `note` (saves a note), `EDIT` (changes names, comments or types; violet), `open` (opens a program).
  Running calls are amber, failed calls red.
- Click a line to read the call in full under the list: the arguments, and the start of what Jix answered (up to 3000
  characters; the line says how many more there were).
- **Follow newest** keeps the latest call selected and in view. Clicking a line turns it off so you can read in peace.
- The filter shows every call, only changes (edits and notes), or only failed calls.
- **Clear** empties the list for everyone watching.
- When the agent changes something, the function list and notes update on their own, and each edit is in
  **Notes and edit history**, where it can be undone.

The window opens by itself the first time an agent makes a call after Jix starts. Close it and it stays closed.

## Connecting an agent

The agent's MCP server must be *attached* to the Jix window (it then shares the open program and reports to the window):

```bat
.venv\Scripts\python jix_mcp.py --attach 127.0.0.1:9876 --edits none
```

That is already how the Hermes entry in `config.yaml` is set up. Add `--no-activity` to stop reporting.
Restart Jix from this build after updating: an older Jix bridge does not know the activity log, and the window says so.

## Good to know

- It records what *outside* agents do through the MCP server. The agent built into Jix (Agent mode in the chat pane)
  already shows its steps in the chat.
- The log is kept in memory by the Jix bridge (the last 300 calls) and is gone when Jix closes. Nothing is written to disk
  and nothing leaves your machine: the server only talks to the bridge on 127.0.0.1.
- Text is shown as plain ASCII: other characters appear as `?`.
- Without the Jix window (a standalone `jix_mcp.py --workspace ...`) the calls are still logged in that process, but there is nothing to watch them in.
