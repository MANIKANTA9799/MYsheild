"""Stdio gateway for the initial synthetic document contract."""

import asyncio
import sqlite3
from datetime import UTC, datetime
from uuid import uuid4

from mcp import Client, types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from myshield.approvals.runtime import ApprovalRuntime
from myshield.audit import AuditSink
from myshield.config import GatewayConfig
from myshield.inspection.local import (
    InspectionStatus,
    Inspector,
    LocalInspector,
    inspect_response,
    inspection_reason,
)
from myshield.policy.contracts import (
    CallContext,
    Decision,
    DecisionKind,
    Grant,
    PolicySnapshot,
    Reason,
    Risk,
    ToolDefinition,
    ToolId,
)
from myshield.policy.evaluator import evaluate
from myshield.protocol.definitions import (
    document_resource,
    fingerprint,
    supported_schema,
    valid_identifier,
)
from myshield.session_controls import Admission, SessionExposure
from myshield.tasks.contracts import TaskContract
from myshield.tasks.runtime import TaskRuntime, approval_revision


async def discover(client: Client) -> list[types.Tool]:
    tools: list[types.Tool] = []
    cursor: str | None = None
    seen: set[str] = set()
    for _ in range(16):
        page = await client.list_tools(cursor=cursor, cache_mode="refresh")
        tools.extend(page.tools)
        if len(tools) > 256:
            raise ValueError("Tool limit exceeded")
        cursor = page.next_cursor
        if cursor is None:
            names = [tool.name for tool in tools]
            if len(names) != len(set(names)) or any(
                not valid_identifier(name) or "__" in name for name in names
            ):
                raise ValueError("Invalid tool registry")
            return tools
        if cursor in seen:
            raise ValueError("Repeated tool cursor")
        seen.add(cursor)
    raise ValueError("Tool pagination limit exceeded")


def failure(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(text=message)], is_error=True)


class Gateway:
    def __init__(
        self,
        config: GatewayConfig,
        audit: AuditSink,
        approvals: ApprovalRuntime | None = None,
        tasks: TaskRuntime | None = None,
        inspector: Inspector | None = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.approvals = approvals
        self.tasks = tasks
        self.inspector = inspector if inspector is not None else LocalInspector()
        self.session = str(uuid4())
        self.suspended: set[str] = set()
        self.admission = Admission(
            config.max_in_flight, config.max_calls_per_minute, config.max_calls_per_session
        )
        exposure = config.session_exposure
        self.exposure = SessionExposure(
            set(exposure.sensitive_documents) if exposure else set(),
            set(exposure.egress_tools) if exposure else set(),
        )

    def snapshot(self, tools: list[types.Tool]) -> PolicySnapshot:
        definitions: list[ToolDefinition] = []
        grants: list[Grant] = []
        observed = {tool.name: fingerprint(tool) for tool in tools}
        for grant in self.config.grants:
            if observed.get(grant.tool) != grant.fingerprint:
                self.suspended.add(grant.tool)
        for tool in tools:
            tool_id = ToolId(self.config.server.id, tool.name)
            configured = [grant for grant in self.config.grants if grant.tool == tool.name]
            # Classification comes from trusted configuration, never tool annotations.
            risks = {grant.risk for grant in configured}
            risk = next(iter(risks)) if len(risks) == 1 else Risk.UNKNOWN
            if not supported_schema(tool):
                risk = Risk.UNKNOWN
            definitions.append(ToolDefinition(tool_id, fingerprint(tool), risk))
            for grant in configured:
                if tool.name in self.suspended:
                    continue
                for document in grant.documents:
                    grants.append(
                        Grant(
                            self.config.principal,
                            self.session,
                            tool_id,
                            document,
                            grant.fingerprint,
                            grant.risk,
                            grant.expires_at,
                        )
                    )
        denied = frozenset(ToolId(self.config.server.id, name) for name in self.config.denied_tools)
        return PolicySnapshot(tuple(definitions), tuple(grants), denied)

    def alias(self, name: str) -> str:
        return f"{self.config.server.id}__{name}"

    async def registry(self, client: Client) -> list[types.Tool]:
        async with asyncio.timeout(self.config.timeout_seconds):
            return await discover(client)

    def record(
        self,
        event_id: str,
        tool: str,
        decision: str,
        reason: str,
        outcome: str,
        *,
        task_id: str | None = None,
        task_revision: int | None = None,
        exposure: str | None = None,
    ) -> None:
        self.audit.record(
            event_id=event_id,
            session=self.session,
            tool=tool,
            decision=decision,
            reason=reason,
            outcome=outcome,
            task_id=task_id,
            task_revision=task_revision,
            exposure=exposure,
        )

    async def list_tools(self, client: Client) -> types.ListToolsResult:
        tools = await self.registry(client)
        policy = self.snapshot(tools)
        now = datetime.now(UTC)
        visible: list[types.Tool] = []
        for tool in tools:
            tool_id = ToolId(self.config.server.id, tool.name)
            for grant in policy.grants:
                if grant.tool != tool_id:
                    continue
                call = CallContext(self.config.principal, self.session, tool_id, grant.resource)
                kind = evaluate(call, policy, now=now).kind
                if kind is DecisionKind.ALLOW or (
                    kind is DecisionKind.APPROVAL_REQUIRED and self.approvals is not None
                ):
                    # Publish only the known input contract and a neutral description.
                    visible.append(
                        types.Tool(
                            name=self.alias(tool.name),
                            description=(
                                "Scoped document operation. Changes require approval."
                                + (" An active task is required." if self.tasks else "")
                            ),
                            input_schema=tool.input_schema,
                        )
                    )
                    break
        return types.ListToolsResult(tools=visible)

    async def call_tool(
        self, client: Client, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        rejected = self.admission.enter()
        if rejected is not None:
            try:
                self.record(str(uuid4()), "gateway", "deny", rejected, "not_dispatched")
            except OSError:
                return failure("Required audit unavailable.")
            return failure("Gateway call limit reached.")
        try:
            return await self._call_tool(client, params)
        finally:
            self.admission.leave()

    async def _call_tool(
        self, client: Client, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        event_id = str(uuid4())
        name = params.name.removeprefix(self.config.server.id + "__")
        valid_name = params.name == self.alias(name) and valid_identifier(name) and "__" not in name
        configured_names = {grant.tool for grant in self.config.grants}
        audit_name = self.alias(name) if valid_name and name in configured_names else "unknown"
        resource = document_resource(params.arguments)
        unsupported = (
            params.input_responses is not None
            or params.request_state is not None
            or params.task is not None
        )
        if not valid_name or resource is None or unsupported:
            try:
                self.record(event_id, audit_name, "deny", "invalid_request", "not_dispatched")
            except OSError:
                return failure("Required audit unavailable.")
            return failure("Request denied.")
        try:
            inspection = self.inspector.inspect({"document": resource})
            reason = inspection_reason("request", inspection)
        except Exception:
            inspection = None
            reason = inspection_reason("request", None)
        if inspection is None or inspection.status is not InspectionStatus.CLEAN:
            try:
                self.record(event_id, audit_name, "deny", reason, "not_dispatched")
            except OSError:
                return failure("Required audit unavailable.")
            return failure("Request blocked by content inspection.")
        try:
            tools = await self.registry(client)
            policy = self.snapshot(tools)
            call = CallContext(
                self.config.principal, self.session, ToolId(self.config.server.id, name), resource
            )
            decision = (
                Decision(DecisionKind.DENY, Reason.STALE_DEFINITION)
                if name in self.suspended
                else evaluate(call, policy, now=datetime.now(UTC))
            )
        except Exception:
            # Discovery or validation failures cannot authorize dispatch.
            try:
                self.record(event_id, audit_name, "deny", "registry_unavailable", "not_dispatched")
            except OSError:
                return failure("Required audit unavailable.")
            return failure("Tool registry unavailable.")
        if decision.kind in (DecisionKind.ALLOW, DecisionKind.APPROVAL_REQUIRED):
            if self.exposure.blocks(name, resource):
                decision = Decision(DecisionKind.DENY, Reason.SESSION_EXPOSURE)
        task: TaskContract | None = None
        if self.tasks is not None and decision.kind in (
            DecisionKind.ALLOW,
            DecisionKind.APPROVAL_REQUIRED,
        ):
            try:
                task = self.tasks.authorized(self.session, name, resource)
                if task is None:
                    decision = Decision(DecisionKind.DENY, Reason.TASK_REQUIRED)
            except (OSError, ValueError, KeyError, sqlite3.Error):
                decision = Decision(DecisionKind.DENY, Reason.TASK_UNAVAILABLE)
        if decision.kind is DecisionKind.APPROVAL_REQUIRED and self.approvals is not None:
            try:
                now = datetime.now(UTC)
                request = self.approvals.request(
                    self.session,
                    name,
                    resource,
                    now=now,
                    contract_revision=approval_revision(task) if task else "document-contract-v1",
                )
                approval_id = self.approvals.store.consume_matching(request)
                if approval_id is not None:
                    current = evaluate(call, policy, now=datetime.now(UTC))
                    if current.kind is DecisionKind.APPROVAL_REQUIRED:
                        decision = Decision(DecisionKind.ALLOW, Reason.APPROVED)
                    else:
                        decision = Decision(DecisionKind.DENY, current.reason)
            except (OSError, ValueError, sqlite3.Error):
                decision = Decision(DecisionKind.DENY, Reason.APPROVAL_UNAVAILABLE)
        try:
            self.record(
                event_id,
                audit_name,
                decision.kind.value,
                decision.reason.value,
                "dispatch_pending" if decision.kind is DecisionKind.ALLOW else "not_dispatched",
                task_id=task.id if task else None,
                task_revision=task.revision if task else None,
                exposure=self.exposure.classification(resource)
                if self.config.session_exposure and decision.kind is DecisionKind.ALLOW
                else None,
            )
        except OSError:
            return failure("Required audit unavailable.")
        if decision.kind is not DecisionKind.ALLOW:
            return failure("Request denied.")

        if self.tasks is not None and task is not None:
            try:
                latest = self.tasks.authorized(self.session, name, resource)
                if latest is None or latest.id != task.id or latest.revision != task.revision:
                    raise ValueError("Task changed")
            except (OSError, ValueError, KeyError, sqlite3.Error):
                try:
                    self.record(event_id, audit_name, "deny", "task_changed", "not_dispatched")
                except OSError:
                    pass
                return failure("Task authorization changed or is unavailable.")
        current = evaluate(call, policy, now=datetime.now(UTC))
        expected = (
            DecisionKind.APPROVAL_REQUIRED
            if decision.reason is Reason.APPROVED
            else DecisionKind.ALLOW
        )
        if current.kind is not expected:
            try:
                self.record(event_id, audit_name, "deny", current.reason.value, "not_dispatched")
            except OSError:
                pass
            return failure("Policy authorization expired or changed.")
        # No await occurs between the exposure check and this conservative mark.
        self.exposure.observe_dispatch(resource)
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                result = await client.call_tool(
                    name, {"document": resource}, read_timeout_seconds=self.config.timeout_seconds
                )
        except asyncio.CancelledError:
            try:
                self.record(event_id, audit_name, "allow", "cancelled", "unknown")
            except OSError:
                pass
            raise
        except Exception:
            try:
                self.record(event_id, audit_name, "allow", "upstream_failure", "unknown")
            except OSError:
                pass  # Dispatch may already have occurred. Never retry.
            return failure("Upstream failed; outcome unknown. Do not retry automatically.")
        size = len(result.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8"))
        if size > self.config.max_response_bytes:
            try:
                self.record(event_id, audit_name, "allow", "response_limit", "response_rejected")
            except OSError:
                return failure("Audit failed after dispatch; outcome may be unknown.")
            return failure("Upstream response exceeded the configured limit.")
        try:
            inspection = inspect_response(self.inspector, result)
            reason = inspection_reason("response", inspection)
        except Exception:
            inspection = None
            reason = inspection_reason("response", None)
        if inspection is None or inspection.status is not InspectionStatus.CLEAN:
            try:
                self.record(event_id, audit_name, "allow", reason, "response_rejected")
            except OSError:
                return failure("Audit failed after dispatch; outcome may be unknown.")
            return failure("Upstream response blocked by content inspection.")
        try:
            self.record(
                event_id,
                audit_name,
                "allow",
                "upstream_response",
                "upstream_error" if result.is_error else "completed",
            )
        except OSError:
            return failure("Audit failed after dispatch; outcome may be unknown.")
        return result

    async def serve(self, client: Client) -> None:
        if self.tasks is not None:
            self.record(str(uuid4()), "gateway", "info", "session_started", "ready")

        async def list_tools(
            context: object, params: types.PaginatedRequestParams | None
        ) -> types.ListToolsResult:
            try:
                return await self.list_tools(client)
            except Exception:
                return types.ListToolsResult(tools=[])

        async def call_tool(
            context: object, params: types.CallToolRequestParams
        ) -> types.CallToolResult:
            return await self.call_tool(client, params)

        server = Server(
            "myshield", version="0.1.0", on_list_tools=list_tools, on_call_tool=call_tool
        )
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
