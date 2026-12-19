# Product brief

## Audience

Individual developers using AI agents with tools. Team and enterprise controls follow local validation.

## Goals

- Mediate configured MCP tool calls with explicit authorization.
- Explain decisions and show evidence of protection coverage.
- Support scoped, time-limited task contracts and reproducible security assessments.
- Keep core operation local and usable without an external model or account.

## First release slice

Codex CLI is the first integration target. Discover tools from a trusted mock server, deny unauthorized calls, forward authorized calls and record sanitized audit metadata.

Acceptance requires protocol integration tests proving that denied calls never reach the mock, allowed calls do, unknown tools fail closed and failures remain controlled.

## Non-goals for this slice

Full system isolation, automatic bypass detection, hosted services, a dashboard and AI-based inspection. License selection remains an owner decision.
