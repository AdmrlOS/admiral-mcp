"""The confirmation gate: every destructive tool previews first and only mutates with confirm=true.

* schema test: every registered destructive tool has a boolean ``confirm`` parameter defaulting to false;
* table test: every destructive tool, called without confirm against a transport that records any
  non-GET request, answers ``confirmation_required`` and sent nothing but reads;
* the preview's ``next`` call carries resolved UUIDs and ``confirm: true``.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from admrl_mcp import ops, server

from test_ops_tools import CONFIG, CONFIG2, FLEET, FLEET2, ROLLOUT, cfg, details, fleet_cfg, fleet_row, ok, page, spec
from test_w1_tools import DEV, FakeAPI, install

CRED = "cccccccc-1111-2222-3333-444444444444"
RULE = "dddddddd-1111-2222-3333-444444444444"
FILE = "eeeeeeee-1111-2222-3333-444444444444"

# POSTs that only read (also what the hosted read scope has to allow).
READ_ONLY_POSTS = ("/rollouts/impact", "/alerting/rules/preview", "/metrics/logs/query")


# Bodies of the fleet bootloader routes, synthetic data, as the API answers (envelope included).
BL_GET_SET = '{"success":true,"msg":"Success","code":200,"data":{"enabled":true,"bootloader":"admiral-boot","finalize":false,"updated_at":"2026-12-10T00:00:00Z","updated_by":"user-1","counts":{"total":12,"grub":3,"unsupported":1,"blocked":2,"pending":1,"hop":1,"record":3,"finalized":1,"failed":0}}}'
BL_GET_UNSET = '{"success":true,"msg":"Success","code":200,"data":{"enabled":false,"bootloader":"","finalize":false,"counts":{"total":0,"grub":0,"unsupported":0,"blocked":0,"pending":0,"hop":0,"record":0,"finalized":0,"failed":0}}}'
BL_422 = '{"success":false,"msg":"this changes the boot path of the fleet\'s devices: send confirm true to apply it","code":422,"data":{"error_code":"confirmation_required","preview":{"total":12,"will_move":9,"will_finalize":0,"will_return":0,"blocked":2,"unsupported":1,"stays_finalized":0}}}'
BL_503 = '{"success":false,"msg":"the bootloader setting is not enabled on this platform","code":503,"data":{"error_code":"bootloader_policy_disabled"}}'


def raw(status: int, text: str) -> httpx.Response:
    return httpx.Response(status, content=text.encode(), headers={"Content-Type": "application/json"})


def _unconfirmed_bootloader_put(request: httpx.Request) -> bool:
    """The preview of the bootloader setting is a PUT without confirm: the platform answers 422 and changes nothing."""
    if request.method != "PUT" or not request.url.path.endswith("/bootloader"):
        return False
    body = json.loads(request.content or b"{}")
    return isinstance(body, dict) and body.get("confirm") is not True


class GuardedAPI(FakeAPI):
    """FakeAPI that answers unknown GETs with an empty body and records every request that could write."""

    def __init__(self) -> None:
        super().__init__()
        self.violations: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix("/v1")
        if request.method != "GET":
            read_only = (
                path in READ_ONLY_POSTS
                or path.startswith("/telemetry/")
                or path.endswith("/diagnostics/probe")
                or (path.endswith("/document:render") and request.url.params.get("dryRun") == "1")
                # compose: the translation persists nothing, the update only checks with dryRun=true
                or path == "/configurations:importCompose"
                or (path.endswith(":importCompose") and request.url.params.get("dryRun") == "true")
                or _unconfirmed_bootloader_put(request)
            )
            if not read_only:
                self.violations.append(f"{request.method} {path}")
        if request.method == "GET" and (request.method, path) not in self.routes:
            self.seen.append(request)
            return ok({})
        return super().__call__(request)


def device_cfg(**over: Any) -> dict[str, Any]:
    out = {
        "fleet_id": FLEET,
        "configuration_id": CONFIG,
        "config_version": 7,
        "is_pinned": False,
        "configuration_info": {"name": "kiosk"},
        "base_config": spec(),
        "merged_config": spec(),
        "has_override": True,
        "host_override": {"image": "registry.example.com/kiosk:2.0"},
    }
    out.update(over)
    return out


def net_cfg(**over: Any) -> dict[str, Any]:
    out = {
        "id": "n-1",
        "scope": "device",
        "host_id": DEV,
        "version": 3,
        "interfaces": [{"match_mac": "aa:bb:cc:00:00:01", "enabled": True, "type": "ethernet", "ethernet": {"ip": {"dhcp_v4": True}}}],
        "client_networks": [{"ssid": "shop-wifi", "has_psk": True, "priority": 1}],
        "nameservers": ["192.0.2.53"],
        "updated_at": "2026-01-01T00:00:00Z",
    }
    out.update(over)
    return out


def world() -> GuardedAPI:
    api = GuardedAPI()
    on = api.on
    on("GET", f"/devices/{DEV}", ok({"id": DEV, "name": "dan-qemu-3", "fleet": {"id": FLEET, "name": "shop"}, "isOnline": {"isOnline": True}}))
    on("GET", f"/devices/{DEV}/workload", ok({"state": "running"}))
    on("GET", f"/devices/{DEV}/state", ok({"state": {"boot": {"rollback": {"rootfs": {"available": True, "fromVersion": "2.0.0", "toVersion": "1.9.0", "slot": "b"}}}}}))
    on("GET", f"/devices/{DEV}/memory-test", ok({"supported": True, "status": {}}))
    on("GET", f"/devices/{DEV}/document", httpx.Response(200, json={"spec": {"system": {"screenshots": "enabled"}}, "status": {}}, headers={"ETag": '"v1"'}))
    on("POST", f"/devices/{DEV}/document:render", ok({"diff": [{"path": "spec.x", "from": 1, "to": 2}], "revision": "r1", "converged": False}))
    on("GET", f"/devices/{DEV}/configuration", ok(device_cfg()))
    on("GET", "/fleets", page([fleet_row(), fleet_row(FLEET2, "lab", cid=None)]))
    for fid, name in ((FLEET, "shop"), (FLEET2, "lab")):
        on("GET", f"/fleets/{fid}", ok(fleet_row(fid, name)))
        on("GET", f"/fleets/{fid}/update-policy", ok({"mode": "latest", "targets": []}))
    on("GET", f"/fleets/{FLEET}/configuration", fleet_cfg())
    on("GET", f"/fleets/{FLEET2}/configuration", fleet_cfg(None))
    on("GET", "/configurations", page([cfg(), cfg(5, id=CONFIG2, name="signage")]))
    on("GET", f"/configurations/{CONFIG}", ok(cfg()))
    on("GET", f"/configurations/{CONFIG}/details", details())
    on("POST", f"/configurations/{CONFIG}:importCompose", ok({"spec": spec(), "diff": [{"path": "services.app.image", "from": "registry.example.com/kiosk:1.0", "to": "registry.example.com/kiosk:2.0"}], "warnings": [], "errors": [], "carriedOver": [], "baseVersion": 7, "currentVersion": 7, "unchanged": False, "version": None}))
    on("GET", f"/configurations/{CONFIG2}", ok(cfg(5, id=CONFIG2, name="signage")))
    for cid in (CONFIG, CONFIG2):
        for v in range(1, 8):
            on("GET", f"/configurations/{cid}/versions/{v}", ok({"spec": spec(image=f"registry.example.com/kiosk:{v}")}))
    on("GET", "/rollouts", page([]))
    on("GET", f"/rollouts/{ROLLOUT}", ok({"id": ROLLOUT, "name": "r1", "status": "in_progress", "counts": {"targets": 4}}))
    on("POST", "/rollouts/impact", ok({"total_devices": 4, "online_count": 3}))
    on("GET", f"/devices/{DEV}/network/configuration", ok(net_cfg()))
    on("GET", f"/devices/{DEV}/network/effective-configuration", ok({"configuration": net_cfg(scope="fleet"), "source": "fleet"}))
    on("GET", f"/fleets/{FLEET}/network/configuration", ok(net_cfg(scope="fleet", interfaces=[{"match_mac": "aa:bb:cc:00:00:01", "enabled": True, "type": "ethernet", "ethernet": {"ip": {"proxy": {"server": "http://proxy.example.com:3128", "ignore_tls": False}}}}], client_networks=[])))
    on("GET", f"/fleets/{FLEET}/ssh", ok({"enabled": True}))
    on("GET", f"/fleets/{FLEET}/image-proxy", ok({"fleet_id": FLEET, "enabled": False}))
    on("GET", f"/fleets/{FLEET}/proxy-policy", ok({"publicProxiesAllowed": False, "publicProxyMaxLife": 0}))
    on("GET", "/edgewire/status", ok({"entitled": False, "relay": False, "included_relay_gb": 0, "max_sessions_per_device": 0, "can_enable": True, "enable_blocked": ""}))
    on("GET", f"/fleets/{FLEET}/custom-metrics", ok({"enabled": False}))
    on("GET", f"/fleets/{FLEET}/security-policy", ok({"fleet_id": FLEET, "require_tpm": False, "require_secure_boot": False, "require_disk_encryption": False, "require_recovery_key_escrow": False, "enforced": False, "devices_total": 4, "devices_noncompliant": 0, "devices_not_reported": 0, "can_manage": True}))
    on("GET", f"/fleets/{FLEET}/usb-policy", ok({"fleet_id": FLEET, "policy": None}))
    on("GET", f"/fleets/{FLEET}/bootloader", raw(200, BL_GET_UNSET.replace('"enabled":false', '"enabled":true')))
    on("PUT", f"/fleets/{FLEET}/bootloader", raw(422, BL_422))
    on("GET", f"/devices/{DEV}/usb-policy", ok({"deviceId": DEV, "fleet_id": FLEET, "device_override": {"mode": "off", "allow": []}, "fleet_policy": None, "effective": {"mode": "off", "allow": []}, "source": "device"}))
    rule = {"id": RULE, "name": "cpu high", "severity": "warning", "datasource": "metrics", "expr": "up == 0", "enabled": True, "interval_seconds": 60, "for_seconds": 0}
    on("GET", "/alerting/rules", ok([rule]))
    on("GET", f"/alerting/rules/{RULE}", ok(rule))
    on("GET", f"/alerting/rules/{RULE}/status", ok({"synced": True, "health": "ok", "active_alerts": 0}))
    cred = {"id": CRED, "name": "ghcr", "registry": "registry.example.com", "type": "basic", "username": "svc", "has_password": True}
    on("GET", "/registry-credentials", page([cred]))
    on("GET", f"/registry-credentials/{CRED}", ok(cred))
    files = {"enabled": True, "files": [{"id": FILE, "path": "/admrl/secrets/api.key", "mode": "0600", "uid": 0, "gid": 0, "size": 12, "sha256": "ab" * 32, "updated_at": "2026-01-01T00:00:00Z"}], "limits": {"max_file_bytes": 65536, "max_files_per_scope": 32, "max_total_bytes": 524288}}
    on("GET", f"/devices/{DEV}/secret-files", ok(files))
    on("GET", f"/configurations/{CONFIG}/secret-files", ok(files))
    return api


@pytest.fixture
def api(monkeypatch) -> GuardedAPI:
    fake = world()
    install(monkeypatch, fake)
    return fake


def _destructive_tools() -> dict[str, Any]:
    tools = asyncio.run(server.mcp.list_tools())
    return {t.name: t for t in tools if t.annotations and t.annotations.destructiveHint is True}


# --------------------------------------------------------------- schema ---


def test_every_destructive_tool_takes_confirm_defaulting_to_false():
    tools = _destructive_tools()
    assert len(tools) >= 30
    for name, tool in tools.items():
        props = tool.inputSchema["properties"]
        assert "confirm" in props, name
        assert props["confirm"]["type"] == "boolean" and props["confirm"]["default"] is False, name
        assert "confirm" not in tool.inputSchema.get("required", []), name
        assert list(props)[-1] == "confirm", f"{name}: confirm must be the last parameter"


def test_destructive_descriptions_mention_the_confirmation():
    for name, tool in _destructive_tools().items():
        assert "confirm" in (tool.description or "").lower(), name


# ---------------------------------------------------------------- table ---


def _cases(tmp_path) -> dict[str, dict[str, Any]]:
    secret = tmp_path / "token.txt"
    secret.write_text("S3CR3T-registry-token\n")
    payload = tmp_path / "key.pem"
    payload.write_text("-----BEGIN KEY-----\nabc\n")
    return {
        "reboot_device": {"device": "dan-qemu-3"},
        "rollback_device": {"device": "dan-qemu-3", "component": "system"},
        "change_workload_status": {"device": "dan-qemu-3", "action": "restart"},
        "patch_device_document": {"device": "dan-qemu-3", "merge_patch": {"spec": {"system": {"screenshots": "disabled"}}}},
        "render_device_document": {"device": "dan-qemu-3", "push": True},
        "adopt_local_override": {"device": "dan-qemu-3"},
        "discard_local_override": {"device": "dan-qemu-3"},
        "start_memory_test": {"device": "dan-qemu-3", "mode": "full_online"},
        "cancel_memory_test": {"device": "dan-qemu-3"},
        "create_rollout": {"fleet": FLEET, "configuration": CONFIG, "version": 6},
        "rollout_control": {"rollout_id": ROLLOUT, "action": "cancel"},
        "edit_configuration": {"configuration": CONFIG, "image_tag": "9", "change_reason": "bump"},
        "import_configuration_compose": {"compose": "services:\n  app:\n    image: registry.example.com/kiosk:2.0\n", "configuration": CONFIG, "base_version": 7, "dry_run": False},
        "rollback_configuration": {"configuration": CONFIG, "target_version": 5},
        "delete_configuration": {"configuration": CONFIG2},
        "assign_fleet_configuration": {"fleet": FLEET2, "configuration": CONFIG2, "version": 3},
        "set_fleet_update_policy": {"fleet": FLEET, "mode": "pinned", "targets": [{"architecture": "arm64"}]},
        "move_device_to_fleet": {"device": "dan-qemu-3", "fleet": FLEET2},
        "set_device_configuration_override": {"device": "dan-qemu-3", "override": {"image": "registry.example.com/kiosk:3"}},
        "reset_device_configuration_override": {"device": "dan-qemu-3", "paths": ["image"]},
        "clear_device_configuration_override": {"device": "dan-qemu-3"},
        "set_network_configuration": {"device": "dan-qemu-3", "configuration": {"nameservers": ["192.0.2.54"]}},
        "clear_network_configuration": {"fleet": FLEET},
        "set_fleet_ssh_access": {"fleet": FLEET, "enabled": False},
        "set_fleet_image_proxy": {"fleet": FLEET, "enabled": True},
        "set_fleet_custom_metrics": {"fleet": FLEET, "enabled": True},
        "set_fleet_dev_sessions": {"fleet": FLEET, "allowed": True, "max_life_seconds": 3600},
        "set_fleet_proxy_policy": {"fleet": FLEET, "public_allowed": True},
        "enable_edgewire": {},
        "set_fleet_security_policy": {"fleet": FLEET, "require_tpm": True},
        "set_fleet_bootloader": {"fleet": FLEET, "kind": "admiral-boot"},
        "waive_device_attestation": {"device": "dan-qemu-3", "reason": "known firmware update"},
        "set_usb_policy": {"fleet": FLEET, "mode": "block_storage_hid"},
        "clear_usb_policy": {"device": "dan-qemu-3"},
        "delete_alert_rule": {"rule": "cpu high"},
        "update_registry_credential": {"credential": "ghcr", "secret_file": str(secret)},
        "delete_registry_credential": {"credential": CRED},
        "delete_secret_file": {"file": "/admrl/secrets/api.key", "device": "dan-qemu-3"},
        "upload_secret_file": {"source_path": str(payload), "path": "/admrl/secrets/tls.key", "device": "dan-qemu-3"},
    }


CASE_NAMES = sorted(
    """reboot_device rollback_device change_workload_status patch_device_document render_device_document adopt_local_override
    discard_local_override start_memory_test cancel_memory_test create_rollout rollout_control edit_configuration import_configuration_compose
    rollback_configuration delete_configuration assign_fleet_configuration set_fleet_update_policy move_device_to_fleet
    set_device_configuration_override reset_device_configuration_override clear_device_configuration_override set_network_configuration
    clear_network_configuration set_fleet_ssh_access set_fleet_image_proxy set_fleet_custom_metrics set_fleet_dev_sessions set_fleet_proxy_policy enable_edgewire
    set_fleet_security_policy set_fleet_bootloader waive_device_attestation set_usb_policy clear_usb_policy delete_alert_rule update_registry_credential
    delete_registry_credential delete_secret_file upload_secret_file""".split()
)
IRREVERSIBLE = {"delete_configuration", "delete_alert_rule", "delete_registry_credential", "delete_secret_file", "rollout_control"}


def test_the_table_covers_every_destructive_tool(tmp_path):
    assert set(_cases(tmp_path)) == set(CASE_NAMES) == set(_destructive_tools()), "add new destructive tools to the confirmation table"


@pytest.mark.parametrize("name", CASE_NAMES)
def test_destructive_tool_without_confirm_only_reads(name, api, tmp_path):
    kwargs = _cases(tmp_path)[name]
    if name == "delete_configuration":
        api.on("GET", "/fleets", page([fleet_row(cid=None)]))
    out = json.loads(getattr(server, name)(**kwargs))
    assert out.get("confirmation_required") is True, out
    assert not api.violations, api.violations
    assert out["summary"].startswith("Not done yet: ")
    assert out["action"]["tool"] == name
    assert out["irreversible"] is (name in IRREVERSIBLE)
    assert out["instruction"] == ops.CONFIRM_INSTRUCTION
    nxt = out["next"]
    assert nxt["tool"] == name and nxt["arguments"]["confirm"] is True
    # the confirmed call is built from resolved UUIDs, not from the names the caller typed
    text = json.dumps(nxt["arguments"])
    for typed in ("dan-qemu-3", "cpu high", "ghcr"):
        assert typed not in text, (typed, nxt)
    # the confirmed call only uses parameters the tool really has
    props = _destructive_tools()[name].inputSchema["properties"]
    assert set(nxt["arguments"]) <= set(props), set(nxt["arguments"]) - set(props)


def test_confirm_must_be_literally_true(api):
    for bogus in (None, 0, "yes", "true"):
        out = json.loads(server.reboot_device("dan-qemu-3", confirm=bogus))  # type: ignore[arg-type]
        assert out["confirmation_required"] is True
    assert not api.violations


def test_nothing_is_sent_for_an_ambiguous_target(monkeypatch, api):
    candidates = {"match": None, "candidates": [{"id": DEV, "name": "a"}, {"id": "x", "name": "a"}], "organization_id": "org-1"}
    monkeypatch.setattr(server, "_resolve_device", lambda q, organization_id=None, fleet_id=None: dict(candidates))
    for fn, kw in (
        (server.reboot_device, {"device": "a"}),
        (server.set_network_configuration, {"device": "a", "configuration": {"nameservers": []}}),
        (server.upload_secret_file, {"source_path": "/nonexistent", "path": "/admrl/secrets/x", "device": "a"}),
    ):
        out = json.loads(fn(**kw, confirm=True))
        assert "confirmation_required" not in out
    assert not [r for r in api.seen if r.method != "GET"]


# ------------------------------------------------- targeted gate behaviour ---


def test_patch_document_preview_shows_the_diff_and_pins_the_version(api):
    out = json.loads(server.patch_device_document("dan-qemu-3", {"spec": {"system": {"screenshots": "disabled"}}}))
    assert out["preview"]["diff"] == [{"path": "spec.system.screenshots", "change": "changed", "old": "enabled", "new": "disabled"}]
    assert out["next"]["arguments"]["if_match"] == "v1" and not api.violations
    api.on("PATCH", f"/devices/{DEV}/document", httpx.Response(200, json={"spec": {}}, headers={"ETag": '"v2"', "X-Admrl-Push": "sent", "X-Admrl-Changed": "spec.system.screenshots"}))
    done = json.loads(server.patch_device_document(**out["next"]["arguments"]))
    patch = [r for r in api.seen if r.method == "PATCH"][0]
    assert patch.headers["If-Match"] == '"v1"' and done["push"] == "sent"


def test_every_memory_test_mode_is_gated(api):
    live = json.loads(server.start_memory_test("dan-qemu-3", mode="live"))
    assert live["confirmation_required"] is True and live["preview"]["workload_stopped"] is False
    assert "keeps running" in live["summary"] and not api.violations


def test_rollout_control_irreversibility_depends_on_the_action(api):
    flags = {a: json.loads(server.rollout_control(ROLLOUT, a))["irreversible"] for a in ("pause", "resume", "cancel", "rollback")}
    assert flags == {"pause": False, "resume": False, "cancel": True, "rollback": True}
    assert json.loads(server.rollout_control(ROLLOUT, "explode"))["error"].startswith("Unsupported action")


def test_create_rollout_preview_carries_impact_and_the_exact_request(api):
    out = json.loads(server.create_rollout(fleet="shop", configuration=CONFIG, version="latest", strategy={"canary": 2}))
    assert out["preview"]["impact"] == {"total_devices": 4, "online_count": 3}
    assert out["preview"]["request"]["config_spec"] == {"config_id": CONFIG, "config_version": 7}
    assert out["next"]["arguments"]["configuration"] == CONFIG and out["next"]["arguments"]["version"] == 7
    assert out["next"]["arguments"]["fleet"] == FLEET and out["next"]["arguments"]["strategy"] == {"canary": 2}
    assert [r.url.path for r in api.seen if r.method == "POST"] == ["/v1/rollouts/impact"]


def _moves(api: GuardedAPI) -> list[httpx.Request]:
    """Fleet moves: PUT /devices/{id}/fleet."""
    return [r for r in api.seen if r.method == "PUT" and r.url.path.endswith("/fleet")]


def test_move_with_wipe_states_the_data_loss_and_sends_the_wipe_options(api):
    moved = {"v": False}
    api.on("PUT", f"/devices/{DEV}/fleet", lambda r: (moved.update(v=True), ok({"id": DEV}))[1])
    api.on("GET", f"/devices/{DEV}", lambda r: ok({"id": DEV, "name": "dan-qemu-3", "fleet": {"id": FLEET2 if moved["v"] else FLEET, "name": "lab" if moved["v"] else "shop"}, "isOnline": {"isOnline": True}}))
    out = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", wipe=True, wipe_secure=True))
    assert out["irreversible"] is True and out["action"]["wipe"] == {"images": True, "volumes": True, "secure": True}
    assert "WIPE" in out["summary"] and "persistent volumes" in out["summary"]
    assert any("IRREVERSIBLE DATA LOSS" in w and "secure erase" in w for w in out["warnings"])
    assert any("higher device permission" in w for w in out["warnings"])
    assert not _moves(api)
    done = json.loads(server.move_device_to_fleet(**out["next"]["arguments"]))
    body = json.loads(_moves(api)[0].content)
    assert body == {"flotilla_id": FLEET2, "wipe": True, "wipe_options": {"images": True, "volumes": True, "secure": True}}
    assert done["read_back"]["confirmed"] is True and done["wiped"] == ["cached container images", "persistent volumes (application data)"]


def test_move_without_wipe_does_not_mention_or_send_a_wipe(api):
    api.on("PUT", f"/devices/{DEV}/fleet", ok({"id": DEV}))
    out = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab"))
    assert out["irreversible"] is False and out["action"]["wipe"] is False and "wipe" not in out["next"]["arguments"]
    json.loads(server.move_device_to_fleet(**out["next"]["arguments"]))
    assert json.loads(_moves(api)[0].content) == {"flotilla_id": FLEET2}


def test_move_with_wipe_needs_something_to_wipe_and_surfaces_403_504(api):
    assert "wipe needs" in json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", wipe=True, wipe_images=False, wipe_volumes=False))["error"]
    api.on("PUT", f"/devices/{DEV}/fleet", httpx.Response(403, json={"msg": "not allowed to wipe this device"}))
    assert "not allowed" in json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", wipe=True, confirm=True))["error"]
    api.on("PUT", f"/devices/{DEV}/fleet", httpx.Response(504, json={"msg": "Device is not contactable"}))
    assert "not contactable" in json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", wipe=True, confirm=True))["error"]


def test_confirmed_calls_still_surface_409_and_402(api):
    api.on("POST", f"/fleets/{FLEET2}/configuration", httpx.Response(402, json={"msg": "feature not enabled"}))
    out = json.loads(server.assign_fleet_configuration(fleet=FLEET2, configuration=CONFIG2, version=3, confirm=True))
    assert out["billing_gate"] is True
    api.on("PUT", f"/devices/{DEV}/document", httpx.Response(409, json={"msg": "stale"}))
    api.on("PATCH", f"/devices/{DEV}/document", httpx.Response(409, json={"msg": "precondition failed"}))
    out = json.loads(server.patch_device_document("dan-qemu-3", {"spec": {"a": 1}}, confirm=True))
    assert out["conflict"] is True


def test_the_server_instructions_describe_the_two_step_flow():
    text = server.INSTRUCTIONS
    assert "Two-step confirmation" in text and "confirm=true" in text and "next.arguments" in text
    assert "Never set" in text



def _guard_backend(api: GuardedAPI, preview: dict[str, Any], *, enforce: bool = False) -> dict[str, Any]:
    """A backend with the move preview (GET /devices/{id}/fleet/preview) and the move guard (acknowledge)."""
    state: dict[str, Any] = {"moved": False}

    def fleet(request: httpx.Request) -> httpx.Response:
        ack = json.loads(request.content).get("acknowledge") or []
        missing = [r for r in preview["reasons"] if r not in ack]
        if enforce and missing:
            return httpx.Response(409, json={"code": 409, "msg": "Move refused: the device would install an OS release older than the one it runs. Acknowledge to proceed.", "data": {"error": "fleet_move_unacknowledged", "reasons": missing, "preview": preview}})
        state["moved"] = True
        return ok({"id": DEV, "flotilla_id": FLEET2, **({"warnings": missing, "preview": preview} if missing else {})})

    api.on("PUT", f"/devices/{DEV}/fleet", fleet)
    api.on("GET", f"/devices/{DEV}/fleet/preview", lambda r: ok(preview) if r.url.params.get("fleet") == FLEET2 else httpx.Response(404, json={"msg": "Fleet not found"}))
    api.on("GET", f"/devices/{DEV}", lambda r: ok({"id": DEV, "name": "dan-qemu-3", "fleet": {"id": FLEET2, "name": "lab"} if state["moved"] else {"id": FLEET, "name": "shop"}, "isOnline": {"isOnline": True}}))
    return state


DOWNGRADE = {
    "device_id": DEV,
    "to_fleet": {"id": FLEET2, "name": "lab"},
    "configuration": {"from": {"name": "kiosk", "version": 7}, "to": None, "changed": True},
    "os": {"known": True, "current_version": "2026.12.1", "fleet_target_version": "2026.12.1", "target_version": "2026.11.4", "update": True, "agent_update": False, "reboot": True, "older": True, "train_changed": True, "from_train": {"tag": "stable", "next": True}, "to_train": {"tag": "stable", "next": False}},
    "changes": [{"setting": "policy.network.hubPQ", "from": "require", "to": "prefer", "security_downgrade": True}, {"setting": "updates.window", "from": None, "to": {"enabled": True}, "security_downgrade": False}],
    "reasons": ["os_downgrade", "security_downgrade"],
    "not_rendered": ["network"],
}


def test_move_preview_is_the_backend_preview_and_confirm_acknowledges_its_reasons(api):
    state = _guard_backend(api, DOWNGRADE)

    out = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab"))

    assert not api.violations and not state["moved"] and not _moves(api)
    assert [r.url.params["fleet"] for r in api.seen if r.url.path.endswith("/fleet/preview")] == [FLEET2]
    assert out["preview"]["move"]["os"]["target_version"] == "2026.11.4" and out["action"]["acknowledges"] == ["os_downgrade", "security_downgrade"]
    assert "OLDER OS release" in out["summary"] and "security settings get WEAKER" in out["summary"]
    assert any(w.startswith("OS DOWNGRADE") and "2026.11.4 over 2026.12.1" in w and "stable (next) -> stable" in w for w in out["warnings"])
    assert any(w.startswith("SECURITY DOWNGRADE") and "policy.network.hubPQ 'require' -> 'prefer'" in w for w in out["warnings"])
    assert "updates.window" not in " ".join(w for w in out["warnings"] if w.startswith("SECURITY"))
    assert any("Not previewed: network" in w for w in out["warnings"])
    assert out["next"]["arguments"]["acknowledge"] == ["os_downgrade", "security_downgrade"]

    done = json.loads(server.move_device_to_fleet(**out["next"]["arguments"]))

    assert json.loads(_moves(api)[0].content) == {"flotilla_id": FLEET2, "acknowledge": ["os_downgrade", "security_downgrade"]}
    assert done["read_back"]["confirmed"] is True and done["acknowledged"] == ["os_downgrade", "security_downgrade"] and "unacknowledged" not in done


def test_move_refused_409_returns_the_reasons_and_preview(api):
    state = _guard_backend(api, DOWNGRADE, enforce=True)

    out = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", confirm=True))

    assert not state["moved"] and out["reasons"] == ["os_downgrade", "security_downgrade"]
    assert "Move refused, nothing changed" in out["error"] and out["move"]["os"]["older"] is True
    assert any(w.startswith("OS DOWNGRADE") for w in out["warnings"])


def test_move_warn_only_backend_reports_unacknowledged_consequences(api):
    _guard_backend(api, DOWNGRADE)
    done = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", confirm=True))
    assert done["unacknowledged"] == ["os_downgrade", "security_downgrade"] and "NOT acknowledged" in done["summary"]
    assert any(w.startswith("OS DOWNGRADE") for w in done["warnings"])
    assert "acknowledge" not in json.loads(_moves(api)[0].content)


def test_move_acknowledge_takes_only_known_reasons(api):
    assert "acknowledge takes" in json.loads(server.move_device_to_fleet("dan-qemu-3", "lab", acknowledge=["everything"], confirm=True))["error"]
    assert not [r for r in api.seen if r.method == "PUT"]


@pytest.mark.parametrize("answer", [httpx.Response(404, json={"msg": "Not found"}), httpx.Response(405, json={"msg": "Method not allowed"})])
def test_move_preview_on_a_backend_without_it_says_so_and_sends_nothing(api, answer):
    api.on("GET", f"/devices/{DEV}/fleet/preview", answer)

    out = json.loads(server.move_device_to_fleet("dan-qemu-3", "lab"))

    assert not api.violations and not _moves(api)
    assert out["preview"]["move"] is None and "cannot preview a fleet move" in out["preview"]["move_preview_unavailable"]
    assert any(w.startswith("No move preview") for w in out["warnings"]) and "could not be previewed" in out["summary"]
    assert "acknowledge" not in out["next"]["arguments"]
