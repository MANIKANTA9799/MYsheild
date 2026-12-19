# Use trusted local approvals

Use the synthetic example only. Create a private, non-synced directory with permissions limited to your OS account. The key and database must stay outside the repository. Verify the directory's Windows ACLs before initializing.

```powershell
$Private = Join-Path $env:LOCALAPPDATA "MyShield"
New-Item -ItemType Directory -Force -Path $Private
Copy-Item examples/gateway-approvals.json (Join-Path $Private "gateway.json")
$Config = Join-Path $Private "gateway.json"
uv run --locked myshield approvals init --config $Config
```

Initialization creates new files exclusively and refuses to overwrite existing files. If initialization fails partway through, inspect the directory and choose fresh paths before retrying.

Start the gateway with this configuration using [the Codex setup guide](LOCAL_GATEWAY.md). Point the Codex server command at `serve --config $Config` with the absolute config path.

1. Request `demo__delete_document` with `{"document":"notes"}`. The gateway denies dispatch until an approval exists.
2. Review the audit event and its session ID.

```powershell
Get-Content (Join-Path $Private "approval-audit.jsonl") |
    ConvertFrom-Json | Where-Object reason -eq "approval_required" |
    Select-Object -Last 1 session, tool, reason
```

3. In a trusted interactive terminal, enter the session ID and review the displayed request. Type `APPROVE` only if the exact action is intended.

```powershell
$Session = Read-Host "Reviewed session ID"
uv run --locked myshield approvals grant --config $Config --session $Session --tool delete_document --document notes --ttl-seconds 300
```

4. Retry the exact operation in the same gateway session. It can dispatch once. A second call requires a new approval.

Revoke an unused approval with its printed ID.

```powershell
uv run --locked myshield approvals revoke --config $Config --id (Read-Host "Approval ID")
```

Changing the configuration or restarting the gateway invalidates existing bindings. `denied_tools` blocks tools even when an approval exists. Approvals cannot override mandatory denials.

The terminal workflow assumes a trusted OS account and terminal. A compromised process running with the same privileges may access local files or automate a terminal. See [the approval design](lld/approvals.md) for limits.

When task mode is enabled, approval requests require an active task scope. The approval binding includes the task ID and revision, so an expansion invalidates earlier approvals. See [task setup](TASKS.md).
