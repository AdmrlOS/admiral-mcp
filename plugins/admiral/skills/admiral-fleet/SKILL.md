---
name: admiral-fleet
description: Use when the user asks about devices, robots or fleets managed by Admiral (admrl.co) - which devices are offline, why a device or workload is failing, reading device logs or metrics, changing a configuration, or rolling out a new image. Covers the Admiral MCP tools and the safe order to use them.
---

# Operating an Admiral fleet

Admiral is a managed Linux OS and fleet platform for robots and edge devices. Each device runs a
signed, read-only OS and one workload (one container image, or a set of services from a Docker
Compose file). Devices belong to fleets; a fleet is assigned a configuration version; rollouts move
fleets between versions canary-first.

The `admiral` MCP server in this plugin exposes the fleet. It needs a Personal API Token:
`ADMRL_API_TOKEN_ID` and `ADMRL_API_SECRET_KEY` (and `ADMRL_ORG_ID` when the token sees more
than one organisation), created in app.admrl.co under Account > API tokens. If a tool reports
missing credentials, tell the user to export these variables and restart Claude Code.

## Finding things

- Resolve devices by what the user calls them: `find_device` accepts a name, tag (`role=printer`),
  IP address or UUID. Ambiguous names return candidates; ask which one.
- `list_devices` filters by status, fleet or query. `fleet_health_report` groups a fleet's devices
  by their top problem.

## Diagnosing

Start broad, then narrow:

1. `troubleshoot_device` answers "what is wrong with this device?" in one call, with ranked
   findings and next steps.
2. `explain_workload_failure` for crash loops, exit codes, image pull or signature errors and OOM.
3. `check_device_connectivity` for link, DNS, clock and transport problems.
4. `get_device_logs` (historical, works for offline devices; `service` narrows to one service) and
   `get_device_events` for detail.
5. `get_device_dump` when you need the full snapshot.

Quote the evidence (log lines, exit codes, timestamps) in your answer rather than paraphrasing it.

## Changing things

Every tool that changes what devices run or how they behave takes `confirm` (default false).
Without it the tool only previews: it returns the exact effect, a diff or affected-device counts,
and a `next` call. Always:

1. Call without `confirm` and show the user the preview.
2. Call `next` with `confirm=true` only after the user explicitly agrees in this conversation.

Never set `confirm=true` on the first call, and never infer consent from an earlier, different
request.

For a fleet with running devices, ship a change as a rollout, not a direct assignment:
`edit_configuration` (new version, needs `change_reason`) -> `preview_rollout` -> `create_rollout`,
then follow it with `get_rollout`. A rollout pauses itself when its failure budget is spent;
to verify a release on the canary first, give `strategy` a `soak` and alert rule ids as `gates`
(`gate_failed` means one fired: read `gateResults`, fix, and create a new rollout, or resume to accept it);
`rollout_control` pauses, resumes, cancels or rolls back.

## Docs

- Product docs: https://docs.admrl.co
- MCP server and tool reference: https://github.com/AdmrlOS/admiral-mcp
