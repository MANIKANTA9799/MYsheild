# Privacy and local data

MyShield processes the configured MCP route locally. The current gateway sends no telemetry and calls no external model. A trusted downstream server can have its own network behavior, which remains outside gateway control.

## Stored data

- Audit JSON lines contain event and session IDs, tool identifiers, decisions, reasons, outcomes and timestamps. They exclude raw arguments and responses.
- The approval database contains keyed request digests, approval IDs and timestamps.
- The task database contains purpose, principal, session, policy revision, scope metadata, keyed resource digests and timestamps. Avoid sensitive prompts in purpose labels.
- Local key files enable binding and must remain private. Keep keys and databases outside source control and cloud-synced directories.

## Controls

Protect the storage directory with OS permissions. POSIX file modes are checked for task and approval storage. Windows ACLs require administrator verification. A same-user process with access to these files can alter local state.

Audit files have no automatic retention or rotation yet. Administrators should manage access, retention and deletion according to their needs. Metadata can still be sensitive. Local administrators can modify or roll back files.

## Inspection

The local detector recognizes synthetic markers and selected GitHub token, AWS access key ID and private-key header formats. It has no external provider and does not persist matched values. Unsupported response modalities are blocked. Broader data classification and optional external inspection remain planned.

Optional task IDs, task revisions and inferred exposure labels are recorded with dispatch intent. These fields can reveal activity patterns and need the same access and retention controls as other audit metadata.
