# Use task permissions

The example enables task enforcement and single-use approvals. Use synthetic documents. Keep keys and databases in a private, non-synced directory and verify its OS permissions.

```powershell
$Private = Join-Path $env:LOCALAPPDATA "MyShieldTasks"
New-Item -ItemType Directory -Force -Path $Private
Copy-Item examples/gateway-tasks.json (Join-Path $Private "gateway.json")
$Config = Join-Path $Private "gateway.json"
uv run --locked myshield tasks init --config $Config
uv run --locked myshield approvals init --config $Config
```

Connect the gateway to Codex using the absolute path to the installed executable and configuration. This command adds a Codex MCP entry when you run it.

```powershell
codex mcp add myshield_tasks -- "$PWD\.venv\Scripts\myshield.exe" serve --config $Config
```

Start a Codex session. The gateway logs a `session_started` event before accepting calls. Select the session belonging to the connection you intend to authorize.

```powershell
Get-Content (Join-Path $Private "task-audit.jsonl") |
    ConvertFrom-Json | Where-Object reason -eq "session_started" |
    Select-Object session, timestamp
$Session = Read-Host "Reviewed session ID"
```

Create an initial review-only task. Review the displayed scope before typing `APPROVE`.

```powershell
uv run --locked myshield tasks create --config $Config --session $Session --purpose "Review synthetic notes" --allow read_document=notes --ttl-seconds 3600
$Task = Read-Host "Task ID printed by the command"
uv run --locked myshield tasks show --config $Config --id $Task
```

Expand the same task after reviewing the proposed additions. Use the current revision shown by `tasks show`.

```powershell
uv run --locked myshield tasks expand --config $Config --id $Task --revision 1 --allow read_document=draft --allow delete_document=notes
```

A destructive operation still requires a separate exact, single-use [approval](APPROVALS.md). An expansion invalidates approvals bound to earlier task revisions. Revoking the task blocks further mediated calls in the session.

```powershell
uv run --locked myshield tasks revoke --config $Config --id $Task
```

One task is registered per gateway session. A new gateway process has a new session and requires a new registration. The advertised tool list describes potential policy grants. Every call checks the active task at dispatch.
