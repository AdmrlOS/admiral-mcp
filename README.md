# Admiral MCP server

Talk to an Admiral fleet from Hermes (or any MCP client) using a Personal API Token.

Natural questions this is built for:

- "What's the IP of my printer?"
- "Which devices are offline?"
- "Grab logs from the crashing kiosk and tell me why"

It is **not** a 1:1 dump of the swagger file. Tools resolve devices by name, tag, notes, IP, or UUID, then call the real Admiral API.

## Claude Code plugin

This repository is also a Claude Code plugin marketplace. The `admiral` plugin
(`plugins/admiral/`) runs this server with `uvx` and adds a skill for diagnosing devices and
rolling out changes safely:

```
/plugin marketplace add AdmrlOS/admiral-mcp
/plugin install admiral@admiral
```

Export `ADMRL_API_TOKEN_ID` and `ADMRL_API_SECRET_KEY` (see Auth below) before starting Claude Code.

## Auth

PAT only (for now):

| Header | Env var |
|---|---|
| `X-API-Token-ID` | `ADMRL_API_TOKEN_ID` |
| `X-API-Secret-Key` | `ADMRL_API_SECRET_KEY` |
| `X-Organization-ID` | `ADMRL_ORG_ID` (optional if the token sees one org) |

Create a token in **app.admrl.co → Settings → API Tokens**. The secret is shown once.

Copy `.env.example` and fill it in, or put the same keys in `~/.hermes/.env` (preferred for Hermes — stdio MCP subprocesses only inherit env you pass explicitly). Empty `${ADMRL_*}` placeholders from Hermes config are ignored so a project `.env` still works.

## Logs

Two Admiral log surfaces exist:

| Surface | Path | Auth | Offline devices |
|---|---|---|---|
| Historical query (VictoriaLogs) | `GET /v1/devices/{id}/logs`, `POST /v1/metrics/logs/query` | PAT | Yes |
| Live websocket tail | `wss://api.admrl.co/v1/ws/devices/{id}/logs/stream` | Firebase/JWT first-message `auth` | No |

This server uses the historical query. Live tail cannot be opened with a PAT — that is how `DeviceLogsTab.svelte` authenticates today.

## Tools

| Tool | Use |
|---|---|
| `list_organisations` | Pick an org when `ADMRL_ORG_ID` is unset |
| `what_can_i_do` | This connection's access level (look, bench, full), the fleets it may change and its permissions |
| `list_fleets` | Fleet list, optional search/tag |
| `list_devices` | Filter by status / fleet / query / `dev_session=true` (devices held by a developer session) |
| `find_device` | Resolve name, tag (`role=printer`), IP, UUID |
| `get_device` | Detail + effective tags + active developer session (`dev_session`). `device.attestation` is the boot attestation (`verdict`, `reason` with the platform's `reason_text`, `release_version`, `checked_at`, `valid_until`, `lab_root` for a verdict reached through a lab root, `waiver` with `until`, `reason`, `by` and `active`); `device.restricted` is set while the device holds the restricted credential. Both are left out when they do not apply, and also show in `list_devices` and `find_device` |
| `get_device_network` | IPs from list cache, spec, and live status |
| `get_device_specs` | Hardware / versions |
| `get_device_workload` | Workload state + live config identity; for a multi-service set also `set.state` and per-service `services[]` (state, image, digest, restarts, health, ip, pid) |
| `get_device_stats` | Health gauges |
| `get_device_screenshot` | Live display capture (metadata + image block) |
| `get_device_dump` | One-call full snapshot for analysis: Device document (requested and observed state, health) plus specifications, system services, USB, volumes, images, services, diagnose verdict, optional live probe (`probe=true`), memtest, boot reasons, configuration history, update state, versions, EdgeWire, progress. `sections` narrows it |
| `get_device_logs` | Historical logs + crash-signature distill; `service` keeps one service's lines |
| `get_device_events` | Lifecycle events |
| `diagnose_device` | Offline/error sweep, or one device: stats + events + logs |
| `troubleshoot_device` | "What is wrong with this device?" in one call: state, diagnosis, probe, logs, events, workload, storage, time, connectivity, drift → ranked findings with steps and docs links |
| `check_device_connectivity` | Link, DNS, TCP, NTP/clock and NATS/transport checks plus the classic causes |
| `explain_workload_failure` | Crash loops, exit codes, pull/signature/USB denials, OOM, with scrubbed log excerpts; per service (exit code, OOM, health output) for a multi-service set |
| `fleet_health_report` | Devices by status and grouped by top problem for a fleet or organisation (bounded) |
| `get_fleet_metrics` | Fleet CPU/memory/disk/network over a window: avg, max, latest, device count; `per_device=true` ranks devices; `device=` compares one device with its fleet |
| `get_fleet_health` | Fleet snapshot: devices online/offline and average CPU, memory, disk |
| `get_fleet_uptime` | Fleet uptime: current percentage plus hourly/daily/weekly/monthly buckets |
| `get_org_metrics` | Organisation-wide metric by fleet or device (avg/max, top N, optional fleet filter) with names resolved |
| `query_telemetry_metrics` | Advanced: bounded read-only PromQL (instant or range) through the organisation-scoped Telemetry API |
| `get_telemetry_scope` | What telemetry the caller can query (org-wide or specific fleets/devices) |
| `search` | Global search |
| `reboot_device` | Destructive: previews first, reboots only with `confirm=true` |
| `rollback_device` | Destructive: roll ONE device back, `component=system` (other system slot; restarts the device, the bootloader returns automatically if the older system fails to boot) or `agent` (previous agent binary; restarts the agent). Uses the target the device reports in `get_device_state` (`summary.rollback`) unless `to_version` is given; returns the device's refusal reason and detail if it refuses. The version left is not reinstalled until a forced update. Previews first, acts only with `confirm=true` |
| `start_memory_test` | RAM test. `mode=live` keeps the workload running (`quick`, `passes` optional); `mode=full_online` stops the workload for the run. Both modes preview first and start only with `confirm=true`. A test boot is not offered here: start it from the dashboard or the device console |
| `cancel_memory_test` | Stop the running memory test (restarts the workload if it was held) |
| `get_memory_test` | Status, coverage %, errors, verdict, retired pages, memory fault, capabilities; flags a fault or an interrupted last test |
| `list_memory_test_results` | Stored results, newest first (`limit` 1-100); works offline |

### Operations: configurations, fleets, devices, rollouts

Mutating tools resolve names (ambiguous names return candidates and change nothing), refuse no-ops, and read the
state back from the API after writing. They run only on an explicit request.

**Two-step confirmation.** Every tool annotated `destructiveHint=true` takes `confirm: bool = false` (always the last
parameter). Without `confirm=true` it only reads: it resolves names to UUIDs, computes the diff or the affected device
counts and returns

```json
{"summary": "Not done yet: <exact effect>", "confirmation_required": true,
 "action": {"tool": "...", "...": "targets and what changes"}, "preview": {"...": "diff / before-after / counts"},
 "irreversible": false, "warnings": ["..."],
 "next": {"tool": "...", "arguments": {"...": "resolved UUIDs", "confirm": true}},
 "instruction": "Show this to the user and call again with confirm=true only after they explicitly agree."}
```

Show the preview to the user and call `next` only after they agree. Destructive means: changes what devices run or how
they behave (reboot, workload commands, documents, local overrides, memory tests, configuration edits/rollbacks/
deletes, fleet assignment, update policy, device moves and wipes, overrides, rollouts and rollout control), network/
USB/SSH/security/registry-proxy/custom-metrics policy, and deletes, credential and secret-file changes. Harmless creates
and metadata (`create_fleet`, `create_configuration`, `update_fleet`, `update_device`, `update_configuration_metadata`,
`duplicate_*`, support tickets, alert rule create/update, `create_registry_credential`) are not gated.
`edit_configuration` and `rollback_configuration` without `confirm` behave like the old `dry_run` (still accepted).
Tests enforce the rule for every registered tool, and `register_extension` rejects an extension tool with
`destructiveHint=true` that has no `confirm` parameter defaulting to false.

| Tool | Use |
|---|---|
| `list_configurations` | Configurations with status, latest version and the fleets using each |
| `get_configuration` | Metadata, spec of the latest (or a given) version, version history, fleets (credential-looking env values masked) |
| `diff_configuration_versions` | Structured spec diff between two versions (default: previous → latest); rows are `services.<name>.*` plus set-level `network`, `volumes`, `options` |
| `create_configuration` | New configuration at version 1: `image`/`env`/`ports`/`command` (a one-service set named `app`), a version-2 `spec` with `services`, or `compose_yaml` (docker-compose text, translated by the backend; needs a backend with compose import) |
| `export_configuration_compose` | A configuration version (default latest) as a docker-compose file. Settings compose cannot express (registry credential ids, secret-file paths, EdgeWire, signature policy, ...) are kept under a top-level `x-admrl` key; credential-looking environment values come back as warnings. Read-only |
| `import_configuration_compose` | Create a configuration from compose, or update one (`configuration`) as a **new version**. `dry_run` defaults to true: diff against `base_version`, warnings, settings carried over from the base (a file without `x-admrl`), fleets following `latest`. Saving needs `dry_run=false` and `confirm=true` (write access). A stale `base_version` is a 409 `base_version_conflict` with the current version: export again, re-apply the edit, retry. Compose is capped at 256 KiB here |
| `edit_configuration` | Edit the latest spec into a **new version**: `image`/`image_tag`, `env_set`/`env_unset` (with `service` when the set has more than one service), `merge_patch` over the version-2 spec, or full `spec`. Needs `change_reason` to write; `base_version` guards concurrent edits; without `confirm` it previews the diff; shows which fleets follow `latest` vs pinned |
| `update_configuration_metadata` | Name, description, tags and lifecycle status |
| `rollback_configuration` | New latest version copied from an earlier one |
| `delete_configuration` | Refuses while a fleet or unfinished rollout still uses it |
| `get_fleet` | Devices, tags, assigned configuration (`latest` or pinned, resolved version), update policy/window, history, unfinished rollouts |
| `assign_fleet_configuration` | Assign a configuration/version to a fleet **directly** (no canary; use a rollout for running fleets) |
| `get_fleet_configuration_history` | Who assigned which configuration/version, when and why |
| `create_fleet`, `update_fleet` | Create a fleet; rename/describe/relocate and add/remove/replace tags |
| `set_fleet_update_policy` | OS update policy (`latest`/`pinned` targets), per-target `follow` (`tag:stable`/`tag:lts`/`track:…`/`version:…`) and release `ring` (`general`/`soak`/`lab`), legacy kernel/NVIDIA selectors or exact slot pins, and update window; confirmation binds `base_revision`, writes use `If-Match`, and full policy read-back is verified |
| `get_fleet_update_options` | Read-only approved OS release catalogue grouped by architecture, target and board |
| `update_device` | Name, notes, location, tags |
| `move_device_to_fleet` | Move a device; it takes the new fleet's configuration immediately. `wipe=true` (`wipe_images`, `wipe_volumes`, `wipe_secure`) first erases its payload data: irreversible, needs a higher device permission and an online device, aborts the move if the wipe fails |
| `get_device_configuration` | Inherited configuration, per-device override and the merged result |
| `set_device_configuration_override`, `clear_device_configuration_override` | Per-device override layered over the fleet configuration |
| `list_rollouts` | Compact rollout rows, filter by fleet/status/type |
| `preview_rollout` | Read-only plan: current vs target per fleet, spec diff, device impact, strategy, warnings, and the exact `create_rollout` call |
| `create_rollout` | `config` (default), `reboot`, `restart_workload`, `system_update` or `rollback` (`component=system\|agent`, optional `to_version`) over one or more fleets. `strategy.soak` keeps the canary running before the rest follow; `strategy.gates` are alert rules that must stay quiet on it |
| `get_rollout`, `list_rollout_devices`, `rollout_control`, `watch_rollout` | Inspect, pause/resume/cancel/rollback, and follow a rollout |

### Network, fleet policies, alerting, credentials, secret files

| Tool | Use |
|---|---|
| `get_network_configuration` | A device's own and effective network configuration (a device override replaces the fleet's, no merging) or a fleet's default. Wi-Fi passwords are never returned (`has_psk`) |
| `set_network_configuration` | Device override or fleet default, `mode=merge` (interfaces by MAC, networks by SSID, bridges by name are upserted) or `replace`; validated against the backend model; preview shows the effective diff and the risk of stranding devices |
| `clear_network_configuration` | Remove the device override (back to the fleet's) or the fleet default |
| `get_fleet_policies` | SSH, USB, registry proxy, security, custom-metrics and developer-session policy of a fleet in one call; unentitled features show as a 402 note |
| `set_fleet_ssh_access`, `set_fleet_custom_metrics` | On/off toggles |
| `set_fleet_dev_sessions` | Allow developer sessions (`admrl dev`) on a fleet and cap their life (`max_life_seconds`, 0 = unbounded); turning them off ends active sessions |
| `open_device_proxy`, `update_proxy`, `list_proxies`, `close_proxy` | HTTP proxy to a configured service of a device: returns a browser URL. `visibility` `private` (default, sign-in required) or `public` (anyone with the link, no sign-in; traffic counts towards the organisation's EdgeWire usage; needs the fleet setting), `expires_in` seconds (default 12 h, 0 = never), `idle_timeout` seconds (default 30 min, 0 = none), custom `name` (needs an organisation proxy prefix). `update_proxy` changes them on an open proxy; a platform without the proxy answers "not enabled" |
| `get_edgewire_status`, `enable_edgewire` | Whether EdgeWire is on (relay, included relay GB, sessions per device, whether the caller can turn it on) and turning it on for an organisation admin on the free allowance (confirmation required; relay traffic counts towards the allowance) |
| `list_edgewire_services` | Services configured across devices (name, protocol, port, online state, open proxies), optionally for one fleet |
| `get_proxy`, `get_proxy_usage`, `revoke_proxy_visitor` | One proxy with its signed-in visitors, its traffic (total, direct/relay per path, per day) and revoking one visitor of a private proxy. `list_proxies` also shows device name, owner, last request, `bytes_30d` and visitor count |
| `get_fleet_proxy_policy`, `set_fleet_proxy_policy` | Whether a fleet allows public proxies and their max life (`public_max_life_seconds`, 0 = unbounded); turning it off stops existing public proxies serving |
| `get_org_proxy_prefix`, `set_org_proxy_prefix` | Organisation proxy prefix (3-20 chars, unique) so proxies can have custom names (`<prefix>-<name>`); organisation admin to set; open proxies keep their names |
| `set_fleet_image_proxy`, `get_image_proxy_usage` | Registry proxy (mode auto or always; billed by data carried, needs the billing permission) and its usage |
| `set_fleet_security_policy` | TPM / secure boot / disk encryption / recovery-key escrow requirements; unchanged flags are re-sent. `attestation` (`off`, `report`, `enforce`; omitted keeps the current value) is whether the fleet's devices are asked to prove what booted: `report` only records a verdict, `enforce` gives a device whose boot did not verify a restricted credential at its next renew (it keeps running its workloads and is sent no configuration, secrets, SSH keys or EdgeWire sessions until its boot verifies or a waiver is set). A platform that has not enabled `enforce` refuses with its own message. The preview of a change to or from `enforce` carries the platform's device counts (`would_restrict`, `attested`, `waived`, `cannot_verify`, `unattestable`, `not_asked`, `restricted`); `get_fleet_policies` shows the setting and the counts per verdict |
| `waive_device_attestation` | Destructive: lets ONE device through boot attestation for `minutes` (default 60, at most 1440) with a required `reason`: the platform treats it as attested for the window, so on an enforcing fleet it gets its full credential at its next renew. Audited, time-boxed, replaces an earlier waiver, never covers a revoked or retired release; needs the recover permission on the device. Use only on an explicit request. Previews first, acts only with `confirm=true`, reads back |
| `end_device_attestation_waiver` | Ends a device's waiver early; the device is judged by its stored verdict again. Audited, reads back |
| `get_fleet_bootloader` | A fleet's bootloader setting (`grub`, `admiral-boot` or `none`), whether the platform has it enabled, and device counts per stage; `devices=true` also lists the devices with their stage and the reason a device is blocked or failed (`stage`, `search`, `page`, `limit`). A platform without the setting answers that it is not available. `get_device_state` shows a device's own `summary.bootloader` |
| `set_fleet_bootloader` | Destructive: `kind=grub`, `admiral-boot` (eligible devices move themselves off GRUB; each restarts once when its maintenance rules allow; devices that are not ready wait) or `none` (clears the setting). `finalize=true` (admiral-boot only) removes the firmware's own way back to GRUB and cannot be undone for those devices. Previews how many devices would move, finalize, return, wait or stay, acts only with `confirm=true`, reads back |
| `get_usb_policy`, `set_usb_policy`, `clear_usb_policy` | Fleet policy or per-device override (`off`, `block_storage_hid`, `allowlist` + rules); enterprise feature |
| `list_alert_rules`, `get_alert_rule`, `list_alerts` | Rules, one rule with its evaluation health, alert history |
| `preview_alert_rule` | Evaluates a rule definition without saving it (read-only POST) |
| `create_alert_rule`, `update_alert_rule`, `delete_alert_rule` | Manage rules (Telemetry add-on for writes) |
| `list_registry_credentials`, `get_registry_credential`, `delete_registry_credential` | Credentials never show secret values (`has_*` flags only); delete refuses while a configuration references it |
| `create_registry_credential`, `update_registry_credential` | Stdio only. The secret is read from `secret_file` (a local path) or `secret_env` (an environment variable of the MCP process); it is never an argument and never appears in output |
| `list_secret_files`, `delete_secret_file` | Secret file metadata of a configuration or device (path, mode, size, sha256, apply state); never contents |
| `upload_secret_file` | Stdio only. Uploads a local `source_path` (64 KiB max) to a configuration or device; the confirmed call pins the file's sha256 |

The stdio-only tools are excluded from the browser and hosted builds (`browser.EXCLUDED_TOOLS`,
`hosted.HOSTED_EXCLUDED_TOOLS`): those runtimes cannot read your files or environment.

**Applying a configuration change.** Saving a new version or assigning a configuration to a fleet pushes nothing: a
device reads its desired state when it (re)connects and when a rollout, fleet move or document push reaches it. A
fleet that follows `latest` therefore picks a new version up unevenly and without a canary. For fleets with running
devices use `edit_configuration` → `preview_rollout` → `create_rollout`.

## Run locally

```bash
cd /path/to/admrl-mcp
uv sync --extra dev
uv run pytest
```

Stdio server:

```bash
export ADMRL_API_TOKEN_ID=...
export ADMRL_API_SECRET_KEY=...
export ADMRL_ORG_ID=...   # optional
uv run admrl-mcp
```

## Hosted mode (remote connector, streamable HTTP + OAuth 2.1)

`admrl-mcp-http` serves the same tools (minus the SSE `watch_*` tools) as a stateless streamable-HTTP MCP
server at `/mcp`, acting as an OAuth 2.1 protected resource. It never holds a PAT or shared credential: every
request must carry `Authorization: Bearer admrl_mcp_at_...`, and that token is forwarded to the Admiral API
for that request only (the backend validates it, enforces scope and organisation).

```bash
ADMRL_API_BASE=https://api.admrl.co/v1 uv run admrl-mcp-http        # listens on :8080
curl localhost:8080/healthz
docker build -t admrl-mcp . && docker run --rm --read-only -p 8080:8080 admrl-mcp
```

Endpoints: `/mcp` (401 + `WWW-Authenticate: Bearer resource_metadata=..., scope="admrl:read"` without a valid-looking
bearer; a backend 401 during a tool call is returned the same way so the client refreshes), `/healthz`,
`/.well-known/oauth-protected-resource[/mcp]`, `/.well-known/oauth-authorization-server`.

| Env var | Default | Purpose |
|---|---|---|
| `ADMRL_MCP_RESOURCE_URL` | `https://mcp.admrl.co/mcp` | resource identifier; its host is the allowed `Host` |
| `ADMRL_MCP_ISSUER` | `https://mcp.admrl.co` | OAuth issuer |
| `ADMRL_MCP_AUTHORIZE_URL` | `https://app.admrl.co/oauth/authorize` | consent UI |
| `ADMRL_MCP_PUBLIC_API_BASE` | `https://api.admrl.co/v1` | token/registration/revocation endpoint base |
| `ADMRL_API_BASE` | `https://api.admrl.co/v1` | API the server calls (may be the in-cluster service) |
| `ADMRL_MCP_ALLOWED_HOSTS` | (none) | extra comma-separated `Host` values (DNS-rebinding allow-list); `host:*` allowed |
| `ADMRL_MCP_ALLOWED_ORIGINS` | claude.ai, claude.com, chatgpt.com, issuer | extra allowed `Origin`s |
| `ADMRL_MCP_DNS_REBINDING_PROTECTION` | `true` | set `false` only for local debugging |
| `ADMRL_MCP_MAX_BODY_BYTES` | `1048576` | request body limit (413 above) |
| `ADMRL_MCP_MAX_THREADS` | `64` | worker threads for sync tools |
| `ADMRL_MCP_HOST` / `ADMRL_MCP_PORT` | `0.0.0.0` / `8080` | bind address |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | unset | PEM files; also serve with TLS 1.3 on `TLS_PORT` (`8443`). A renewed certificate is read within a minute |
| `TLS_ONLY` | `false` | `true` closes the plain port |
| `ADMRL_MCP_LOG_LEVEL` | `INFO` | JSON logs on stderr; tokens are never logged |

Organisation: tools take `organization_id` as before; when omitted no `X-Organization-ID` is sent and the
backend uses the grant's organisation. The image is `ghcr.io/admrlos/admiral-mcp` (built by
`.github/workflows/image.yaml`: `:main`, `:vX.Y.Z`, `:X.Y`, `:sha-<short>`).

## Hermes

```bash
hermes mcp add admrl \
  --command uv \
  --args --directory /path/to/admrl-mcp run admrl-mcp \
  --env ADMRL_API_TOKEN_ID \
  --env ADMRL_API_SECRET_KEY \
  --env ADMRL_ORG_ID
```

Hermes prefixes tools as `mcp_admrl_*`. Restart the desktop app after adding.

## In the browser (Admiral dashboard assistant)

`admrl_mcp.browser` runs the same tools inside Pyodide in a Web Worker, authenticated with the
dashboard user's session token (`Authorization: Bearer` + `X-Organization-ID`) instead of a PAT.
HTTP goes through a synchronous-XHR httpx transport; `set_auth()` is called before every tool call.
Tools that cannot work there (`watch_*` SSE streams, and the stdio-only secret tools) are not offered
(`browser.EXCLUDED_TOOLS`). The PAT/stdio server is unchanged. The dashboard builds the wheel set
with `npm run mcp:bundle`; see `admiral-dashboard/src/lib/assistant/runtime/README.md`.

## Extensions

Extra tool packages can be plugged in without changing this package. An extension is an importable
module with `register(mcp: FastMCP) -> list[str]` that adds tools and returns their names. Every tool it
adds must set `ToolAnnotations(readOnlyHint=...)` explicitly, and a tool with `destructiveHint=True` must take a
`confirm: bool = False` parameter (see the two-step confirmation above), or the extension is rejected. Optional module
attributes: `INSTRUCTIONS` (text appended to the server instructions) and `BROWSER_EXCLUDED_TOOLS`
(`{tool: reason}`, tools the browser must not offer).

- Python: `admrl_mcp.extensions.register_extension(module_name, mcp) -> list[str]`.
- stdio: `ADMRL_MCP_EXTENSIONS=mod1,mod2 admrl-mcp`. A module that is not installed is logged to stderr
  and skipped; the server still starts.
- Browser (Pyodide): `admrl_mcp.browser.load_extension(module_name) -> str` (synchronous) registers the
  module on the browser server and returns `{"tools": [...]}`. The open in-memory MCP session sees the
  new tools on its next `list_tools`; call it before the host freezes its tool list. The module's wheel
  must already be installed (e.g. `micropip.install(..., deps=False)` from the Pyodide filesystem).
