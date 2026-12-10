"""Fleet bootloader tools and the device bootloader summary (mocked transport, synthetic ids).

The response bodies are the ones the API sends, envelope included.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import httpx
import pytest
from test_confirmation import (
    BL_422,
    BL_503,
    BL_GET_SET,
    BL_GET_UNSET,
    FLEET,
    GuardedAPI,
    raw,
    world,
)
from test_ops_tools import FLEET2, fleet_row, ok, page
from test_w1_tools import DEV, install

from admrl_mcp import server
from admrl_mcp.watch import summarise_bootloader, summarise_state

PATH = f"/fleets/{FLEET}/bootloader"
DEVICES_PATH = f"{PATH}/devices"
BL_DEVICES = '{"success":true,"msg":"Success","code":200,"data":{"devices":[{"device_id":"d1","name":"edge-1","stage":"blocked","reason_code":"sealed_org","reason":"Disk key is sealed under organisation Secure Boot keys","agent_version":"1.0.0","loader_boots":0,"attempts":0,"retry_at":null,"last_error":""},{"device_id":"d2","name":"edge-2","stage":"failed","reason_code":"record_failed","reason":"Turning on the loader\'s own boot record failed","agent_version":"1.0.0","loader_boots":0,"attempts":3,"retry_at":"2026-12-11T01:00:00Z","last_error":"esp write failed"}],"total":2,"counts":{"total":2,"grub":0,"unsupported":0,"blocked":1,"pending":0,"hop":0,"record":0,"finalized":0,"failed":1}}}'
BL_403 = '{"success":false,"msg":"Access denied","code":403}'
BL_402 = '{"success":false,"msg":"This feature is not part of the plan","code":402}'
COUNTS = json.loads(BL_GET_SET)["data"]["counts"]


def j(text: str) -> dict[str, Any]:
    return json.loads(text)


@pytest.fixture
def api(monkeypatch) -> GuardedAPI:
    fake = world()
    install(monkeypatch, fake)
    return fake


def writes(api: GuardedAPI) -> list[httpx.Request]:
    return [r for r in api.seen if r.method != "GET"]


def bodies(api: GuardedAPI) -> list[dict[str, Any]]:
    return [json.loads(r.content) for r in writes(api)]


class Setting:
    """A stored bootloader setting behind the GET and PUT routes: the PUT applies only with confirm true."""

    def __init__(self, api: GuardedAPI, bootloader: str = "", finalize: bool = False, enabled: bool = True) -> None:
        self.data: dict[str, Any] = {"enabled": enabled, "bootloader": bootloader, "finalize": finalize, "counts": COUNTS}
        api.on("GET", PATH, lambda r: ok(dict(self.data)))
        api.on("PUT", PATH, self.put)

    def put(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if body.get("confirm") is not True:
            return raw(422, BL_422)
        self.data.update(bootloader=body["bootloader"], finalize=body["finalize"])
        return ok(dict(self.data))


# ------------------------------------------------------------------- get ---


def test_get_reads_the_setting_with_one_request(api):
    api.on("GET", PATH, raw(200, BL_GET_SET))
    out = j(server.get_fleet_bootloader("shop"))
    assert [(r.method, r.url.path) for r in api.seen if "bootloader" in r.url.path] == [("GET", f"/v1{PATH}")]
    assert (out["enabled"], out["bootloader"], out["finalize"], out["updated_by"]) == (True, "admiral-boot", False, "user-1")
    assert out["updated_at"] == "2026-12-10T00:00:00Z" and out["counts"] == COUNTS
    assert out["summary"].startswith("shop: bootloader admiral-boot; 12 devices (3 on GRUB, 1 unsupported, 2 blocked, 1 waiting for a restart")
    assert "devices" not in out and not writes(api)
    assert out["next"][0] == {"tool": "get_fleet_bootloader", "why": "List the devices with their stage and reason.", "arguments": {"fleet": FLEET, "devices": True}}


def test_get_a_fleet_that_never_set_it_says_none_and_a_disabled_platform(api):
    api.on("GET", PATH, raw(200, BL_GET_UNSET))
    out = j(server.get_fleet_bootloader(FLEET))
    assert out["bootloader"] == "none" and out["enabled"] is False and "updated_at" not in out
    assert "not enabled on this platform" in out["summary"]
    assert out["summary"].startswith("shop: bootloader none; 0 devices.")


def test_get_finalize_is_shown(api):
    Setting(api, "admiral-boot", True)
    out = j(server.get_fleet_bootloader("shop"))
    assert out["finalize"] is True and out["summary"].startswith("shop: bootloader admiral-boot with finalize;")


def test_get_devices_lists_the_rows_and_sends_the_filters(api):
    api.on("GET", PATH, raw(200, BL_GET_SET))
    api.on("GET", DEVICES_PATH, raw(200, BL_DEVICES))
    out = j(server.get_fleet_bootloader("shop", devices=True, stage="blocked", search="edge", page=1, limit=20))
    request = next(r for r in api.seen if r.url.path.endswith("/bootloader/devices"))
    assert dict(request.url.params) == {"page": "1", "limit": "20", "stage": "blocked", "search": "edge"}
    assert out["devices"]["total"] == 2 and [r["device_id"] for r in out["devices"]["items"]] == ["d1", "d2"]
    first, second = out["devices"]["items"]
    assert first["reason"] == "Disk key is sealed under organisation Secure Boot keys" and first["reason_code"] == "sealed_org"
    assert second["attempts"] == 3 and second["retry_at"] == "2026-12-11T01:00:00Z" and second["last_error"] == "esp write failed"
    assert out["counts"] == COUNTS  # the setting's counts, not the filtered list's
    assert all(n["tool"] != "get_fleet_bootloader" for n in out["next"])  # everything fits on one page
    assert not writes(api)


def test_get_devices_without_filters_sends_only_the_page(api):
    api.on("GET", PATH, raw(200, BL_GET_SET))
    api.on("GET", DEVICES_PATH, raw(200, BL_DEVICES))
    j(server.get_fleet_bootloader("shop", devices=True))
    request = next(r for r in api.seen if r.url.path.endswith("/bootloader/devices"))
    assert dict(request.url.params) == {"page": "1", "limit": "50"}


def test_get_devices_pages_and_clamps(api):
    api.on("GET", PATH, raw(200, BL_GET_SET))
    body = json.loads(BL_DEVICES)["data"]
    api.on("GET", DEVICES_PATH, ok({**body, "total": 120}))
    out = j(server.get_fleet_bootloader("shop", devices=True, stage="failed", page=2, limit=50))
    nxt = out["next"][0]
    assert nxt["tool"] == "get_fleet_bootloader"
    assert nxt["arguments"] == {"fleet": FLEET, "devices": True, "stage": "failed", "page": 3, "limit": 50}
    last = j(server.get_fleet_bootloader("shop", devices=True, page=3, limit=50))
    assert all(n["tool"] != "get_fleet_bootloader" for n in last["next"])  # 3 * 50 >= 120
    j(server.get_fleet_bootloader("shop", devices=True, page=0, limit=5000))
    request = [r for r in api.seen if r.url.path.endswith("/bootloader/devices")][-1]
    assert dict(request.url.params) == {"page": "1", "limit": "200"}


@pytest.mark.parametrize("status", [404, 503])
def test_get_on_a_platform_without_the_setting_is_a_plain_result(api, status):
    api.on("GET", PATH, httpx.Response(status, json={"success": False, "msg": "nope", "code": status}))
    out = j(server.get_fleet_bootloader("shop"))
    assert out["available"] is False and "not available on this platform" in out["summary"] and "error" not in out
    out = j(server.get_fleet_bootloader("shop", devices=True))
    assert out["available"] is False and "error" not in out
    assert [r for r in api.seen if r.url.path.endswith("/devices")] == []


def test_get_devices_route_missing_is_also_not_available(api):
    api.on("GET", PATH, raw(200, BL_GET_SET))
    api.on("GET", DEVICES_PATH, httpx.Response(404, json={"success": False, "msg": "Resource not found", "code": 404}))
    out = j(server.get_fleet_bootloader("shop", devices=True))
    assert out["available"] is False and "error" not in out


def test_get_surfaces_a_permission_error(api):
    api.on("GET", PATH, raw(403, BL_403))
    out = j(server.get_fleet_bootloader("shop"))
    assert out["permission_denied"] is True and "403" in out["error"]


# ------------------------------------------------------------------- set ---


@pytest.mark.parametrize(
    "kwargs, text",
    [
        ({"kind": "lilo"}, "kind must be one of grub, admiral-boot or none"),
        ({"kind": ""}, "kind must be one of grub, admiral-boot or none"),
        ({"kind": "GRUB"}, "kind must be one of grub, admiral-boot or none"),
        ({"kind": "grub", "finalize": True}, "finalize only applies with kind admiral-boot"),
        ({"kind": "none", "finalize": True}, "finalize only applies with kind admiral-boot"),
    ],
)
def test_set_refuses_bad_input_before_any_request(api, kwargs, text):
    for confirm in (False, True):
        out = j(server.set_fleet_bootloader("shop", confirm=confirm, **kwargs))
        assert text in out["error"]
    assert api.seen == []


def test_set_refuses_a_no_op_without_writing(api):
    for stored, kwargs in (
        (("admiral-boot", False), {"kind": "admiral-boot"}),
        (("admiral-boot", True), {"kind": "admiral-boot", "finalize": True}),
        (("grub", False), {"kind": "grub"}),
        (("", False), {"kind": "none"}),
    ):
        Setting(api, *stored)
        for confirm in (False, True):
            out = j(server.set_fleet_bootloader("shop", confirm=confirm, **kwargs))
            assert out["error"].startswith("No change: shop already has this bootloader setting"), (stored, kwargs, out)
    assert not writes(api)


def test_set_finalize_toggle_is_a_change_not_a_no_op(api):
    Setting(api, "admiral-boot", False)
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", finalize=True))
    assert out["confirmation_required"] is True and out["irreversible"] is True


def test_set_without_confirm_previews_from_the_422_and_changes_nothing(api):
    store = Setting(api)
    out = j(server.set_fleet_bootloader("shop", "admiral-boot"))
    assert bodies(api) == [{"bootloader": "admiral-boot", "finalize": False}]  # the PUT carries no confirm
    assert store.data["bootloader"] == ""
    assert out["confirmation_required"] is True and out["summary"].startswith("Not done yet: change the bootloader setting of fleet shop: none → admiral-boot.")
    assert out["preview"] == {
        "before": {"bootloader": "none", "finalize": False},
        "after": {"bootloader": "admiral-boot", "finalize": False},
        "devices": {"total": 12, "will_move": 9, "will_finalize": 0, "will_return": 0, "blocked": 2, "unsupported": 1, "stays_finalized": 0},
    }
    assert out["irreversible"] is False
    assert out["warnings"] == [
        "Devices that are not ready wait and are not changed.",
        "Each device that moves restarts once, when its maintenance rules allow a restart.",
    ]
    assert out["next"] == {"tool": "set_fleet_bootloader", "arguments": {"fleet": FLEET, "kind": "admiral-boot", "finalize": False, "organization_id": "org-1", "confirm": True}}
    assert out["action"]["fleet"] == {"id": FLEET, "name": "shop"}


def test_set_preview_with_finalize_is_irreversible_and_says_what_it_removes(api):
    Setting(api, "admiral-boot", False)
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", finalize=True))
    assert bodies(api) == [{"bootloader": "admiral-boot", "finalize": True}]
    assert out["irreversible"] is True
    finalize_warning = [w for w in out["warnings"] if w.startswith("Finalize removes the firmware's own way back to GRUB")]
    assert len(finalize_warning) == 1 and "stays on admiral-boot even if the fleet is set back to grub" in finalize_warning[0]
    assert out["next"]["arguments"]["finalize"] is True and out["next"]["arguments"]["confirm"] is True
    assert "with finalize" in out["summary"]
    plain = j(server.set_fleet_bootloader("shop", "grub"))
    assert plain["irreversible"] is False and not any("Finalize" in w for w in plain["warnings"])


def test_set_preview_for_grub_and_none_has_their_own_warnings(api):
    Setting(api, "admiral-boot", False)
    grub = j(server.set_fleet_bootloader("shop", "grub"))
    assert bodies(api)[-1] == {"bootloader": "grub", "finalize": False}
    assert grub["warnings"] == ["Devices that moved but are not finalized return to GRUB; finalized devices stay on admiral-boot."]
    none = j(server.set_fleet_bootloader("shop", "none"))
    assert bodies(api)[-1] == {"bootloader": "", "finalize": False}  # none clears the setting with an empty string
    assert none["warnings"] == ["This clears the setting: devices stay where they are and are sent nothing further."]
    assert none["preview"]["after"] == {"bootloader": "none", "finalize": False}


def test_set_next_arguments_confirm_with_the_resolved_fleet(api):
    store = Setting(api)
    preview = j(server.set_fleet_bootloader("shop", "admiral-boot", finalize=False))
    done = j(server.set_fleet_bootloader(**preview["next"]["arguments"]))
    assert store.data["bootloader"] == "admiral-boot"
    assert done["read_back"]["confirmed"] is True


def test_set_confirmed_sends_confirm_true_once_and_reads_back(api):
    store = Setting(api)
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
    assert bodies(api) == [{"bootloader": "admiral-boot", "finalize": False, "confirm": True}]  # no separate preview request
    assert [(r.method, r.url.path.removeprefix("/v1")) for r in api.seen if r.url.path.endswith("/bootloader")] == [("GET", PATH), ("PUT", PATH), ("GET", PATH)]
    assert out["read_back"] == {"confirmed": True}
    assert out["before"] == {"bootloader": "none", "finalize": False} and out["after"] == {"bootloader": "admiral-boot", "finalize": False}
    assert out["summary"] == "shop: bootloader none → admiral-boot."
    assert out["counts"] == COUNTS and store.data["bootloader"] == "admiral-boot"


def test_set_confirmed_finalize_and_back_to_grub(api):
    store = Setting(api, "admiral-boot", False)
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", finalize=True, confirm=True))
    assert bodies(api)[-1] == {"bootloader": "admiral-boot", "finalize": True, "confirm": True}
    assert out["after"] == {"bootloader": "admiral-boot", "finalize": True} and out["read_back"]["confirmed"] is True
    assert out["summary"] == "shop: bootloader admiral-boot → admiral-boot with finalize."
    assert store.data["finalize"] is True
    out = j(server.set_fleet_bootloader("shop", "grub", confirm=True))
    assert bodies(api)[-1] == {"bootloader": "grub", "finalize": False, "confirm": True}
    assert out["after"] == {"bootloader": "grub", "finalize": False}


def test_set_none_clears_the_setting_with_an_empty_string(api):
    store = Setting(api, "grub", False)
    out = j(server.set_fleet_bootloader("shop", "none", confirm=True))
    assert bodies(api) == [{"bootloader": "", "finalize": False, "confirm": True}]
    assert store.data["bootloader"] == "" and out["after"] == {"bootloader": "none", "finalize": False}
    assert out["read_back"]["confirmed"] is True and out["summary"] == "shop: bootloader grub → none."


def test_set_reports_a_read_back_that_does_not_match(api):
    api.on("GET", PATH, raw(200, BL_GET_UNSET))  # the platform keeps answering "never set"
    api.on("PUT", PATH, ok({"bootloader": "admiral-boot"}))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
    assert out["read_back"]["confirmed"] is False and "NOT confirmed by read-back" in out["summary"]
    # finalize is part of the read-back
    api.on("GET", PATH, ok({"bootloader": "admiral-boot", "finalize": False}))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", finalize=True, confirm=True))
    assert out["read_back"]["confirmed"] is False


def test_set_on_a_platform_that_has_not_enabled_it_refuses_in_words(api):
    api.on("GET", PATH, raw(200, BL_GET_UNSET))
    api.on("PUT", PATH, raw(503, BL_503))
    for confirm in (False, True):
        out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=confirm))
        assert out["error"] == "The admiral-boot setting is not enabled on this platform; nothing was changed."
        assert "permission_denied" not in out and "billing_gate" not in out
    assert all("confirm" not in b or b["confirm"] is True for b in bodies(api))
    assert len(writes(api)) == 2


def test_set_on_a_platform_without_the_route_refuses_without_writing(api):
    for status in (404, 503):
        api.on("GET", PATH, httpx.Response(status, json={"success": False, "msg": "nope", "code": status}))
        out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
        assert out["error"] == "The fleet bootloader setting is not available on this platform."
    assert not writes(api)


def test_set_surfaces_403_and_402_from_the_write(api):
    Setting(api)
    api.on("PUT", PATH, raw(403, BL_403))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot"))
    assert out["permission_denied"] is True and "403" in out["error"]
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
    assert out["permission_denied"] is True
    api.on("PUT", PATH, raw(402, BL_402))
    for confirm in (False, True):
        out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=confirm))
        assert out["billing_gate"] is True and "402" in out["error"]


def test_set_surfaces_a_403_on_the_read(api):
    api.on("GET", PATH, raw(403, BL_403))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot"))
    assert out["permission_denied"] is True and not writes(api)


def test_set_other_422_is_an_error_and_confirm_never_loops(api):
    Setting(api)
    api.on("PUT", PATH, raw(422, BL_422))  # the platform asks again even though confirm was sent
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
    assert "confirmation_required" not in out and "422" in out["error"]
    assert len(writes(api)) == 1
    api.on("PUT", PATH, raw(422, BL_422.replace("confirmation_required", "something_else")))
    assert "422" in j(server.set_fleet_bootloader("shop", "admiral-boot"))["error"]


def test_set_a_200_without_confirm_is_not_reported_as_a_preview(api):
    Setting(api)
    api.on("PUT", PATH, ok({"bootloader": "admiral-boot", "finalize": False}))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot"))
    assert out["error"].startswith("No change: the platform reports") and "confirmation_required" not in out


def test_set_with_a_preview_that_lacks_counts_still_previews(api):
    Setting(api)
    api.on("PUT", PATH, raw(422, '{"success":false,"msg":"x","code":422,"data":{"error_code":"confirmation_required"}}'))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot"))
    assert out["confirmation_required"] is True and out["preview"]["devices"] == {}


def test_set_ambiguous_fleet_sends_nothing(api):
    api.on("GET", "/fleets", page([fleet_row(name="shop-a"), fleet_row(FLEET2, "shop-b")]))
    out = j(server.set_fleet_bootloader("shop", "admiral-boot", confirm=True))
    assert len(out["candidates"]) == 2 and not writes(api)


# -------------------------------------------------------------- hygiene ---

# the words are split so that this file does not trip the repository's own wording scan
_WORDS = ("ad" + "min", "st" + "aff", "inter" + "nal", "/us" + "ers/", r"svc\.cluster", r"stg\.admrl", "prod" + "uction", "wa" + "ve", r"\b[RW]\d?-?D\d+\b")
FORBIDDEN = re.compile("|".join(_WORDS), re.IGNORECASE)


def test_tool_texts_carry_no_forbidden_wording(api):
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    texts = [tools[n].description or "" for n in ("get_fleet_bootloader", "set_fleet_bootloader")]
    texts += [line for line in server.INSTRUCTIONS.splitlines() if "get_fleet_bootloader" in line]
    assert len(texts) == 3 and "set_fleet_bootloader" in texts[2]  # one sentence in the instructions names both tools
    Setting(api, "admiral-boot", False)
    texts.append(server.set_fleet_bootloader("shop", "admiral-boot", finalize=True))
    texts.append(server.set_fleet_bootloader("shop", "grub", confirm=True))
    texts.append(server.get_fleet_bootloader("shop", devices=True))
    for text in texts:
        assert not FORBIDDEN.search(text), FORBIDDEN.search(text)
    assert tools["get_fleet_bootloader"].annotations.readOnlyHint is True
    assert tools["set_fleet_bootloader"].annotations.destructiveHint is True
    assert list(tools["get_fleet_bootloader"].inputSchema["properties"]) == ["fleet", "organization_id", "devices", "stage", "search", "page", "limit"]
    assert list(tools["set_fleet_bootloader"].inputSchema["properties"]) == ["fleet", "kind", "finalize", "organization_id", "confirm"]


# ------------------------------------------------- device state summary ---

FULL_LOADER = {
    "hopReady": False,
    "hopReason": "slot a refused",
    "slotA": 5,
    "slotB": 2,
    "digest": "ab" * 32,
    "sealed": True,
    "sealBranch": True,
    "current": True,
    "state": "blocked",
    "reasonCode": "sealed_record_unproven",
    "lastError": "boom",
    "loaderBoots": 1,
}


def test_summary_is_none_when_the_device_reports_no_loader():
    for state in (None, {}, {"trust": {}}, {"trust": {"loader": None}}, {"trust": []}, {"trust": {"loader": "x"}}, {"trust": {"loader": []}}):
        assert summarise_state(state)["bootloader"] is None, state
    assert summarise_bootloader(None) is None


def test_summary_blocked_with_a_reason():
    out = summarise_state({"trust": {"loader": FULL_LOADER}})["bootloader"]
    assert out == {"stage": "blocked", "reason_code": "sealed_record_unproven", "finalized": False}


def test_summary_pending_reboot_failed_and_finalized():
    assert summarise_bootloader({"hopReady": True, "state": "pending_reboot", "reasonCode": "reboot_refused"}) == {
        "stage": "pending_reboot",
        "reason_code": "reboot_refused",
        "finalized": False,
    }
    failed = summarise_bootloader({"state": "failed", "reasonCode": "record_failed", "attempts": 3, "retryAt": 1796947200})
    assert failed == {"stage": "failed", "reason_code": "record_failed", "attempts": 3, "retry_at": "2026-12-11T00:00:00Z", "finalized": False}
    assert summarise_bootloader({"state": "finalized", "finalized": True, "current": True}) == {"stage": "finalized", "finalized": True}
    # a device that reports a loader but nothing in progress
    assert summarise_bootloader({"hopReady": True}) == {"finalized": False}


def test_summary_unknown_or_odd_values_do_not_crash():
    out = summarise_bootloader({"state": "teleporting", "reasonCode": "new_code_from_a_newer_agent", "attempts": 2, "retryAt": 1})
    assert out["stage"] == "teleporting" and out["reason_code"] == "new_code_from_a_newer_agent" and out["attempts"] == 2
    odd = summarise_bootloader({"state": 7, "reasonCode": ["x"], "attempts": "3", "retryAt": "soon", "finalized": "yes"})
    assert odd == {"finalized": False}
    assert summarise_bootloader({"retryAt": 10**30, "attempts": True}) == {"finalized": False}
    assert summarise_bootloader({"retryAt": -5, "attempts": 0}) == {"finalized": False}
    wild = summarise_bootloader({"state": "a\x00b\nc" + "z" * 500})
    assert "\x00" not in wild["stage"] and "\n" not in wild["stage"] and len(wild["stage"]) == 200


def test_summary_never_copies_digests_slots_or_seal_details():
    loader = {**FULL_LOADER, "reasonCode": "loader_not_current", "finalized": True, "attempts": 2, "retryAt": 1796947200}
    out = summarise_state({"trust": {"loader": loader}})["bootloader"]
    assert set(out) <= {"stage", "reason_code", "attempts", "retry_at", "finalized"}
    text = json.dumps(out)
    assert "ab" * 32 not in text and "slot" not in text and "boom" not in text and "sealed" not in text


def test_get_device_state_carries_the_bootloader_summary(api):
    api.on("GET", f"/devices/{DEV}/state", ok({"state": {"trust": {"loader": FULL_LOADER}}}))
    out = j(server.get_device_state("dan-qemu-3"))
    assert out["summary"]["bootloader"] == {"stage": "blocked", "reason_code": "sealed_record_unproven", "finalized": False}
    api.on("GET", f"/devices/{DEV}/state", ok({"state": {"boot": {}}}))
    assert j(server.get_device_state("dan-qemu-3"))["summary"]["bootloader"] is None
