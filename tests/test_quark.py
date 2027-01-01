"""Quark (夸克网盘) adapter tests: wg masking, offline parse/submit/status, folders, QR login.

No real network calls: every HTTP interaction goes through ``httpx.MockTransport``.
"""

from __future__ import annotations

import json

import httpx
import pytest

from cinebridge import quark
from cinebridge.quark import (
    QuarkAuthError,
    QuarkDirect,
    QuarkTaskMissingError,
    wg_decrypt,
    wg_encrypt,
)

MAGNET = "magnet:?xt=urn:btih:" + "ab" * 20
INFO_HASH = "ab" * 20


def wg_json(obj: dict, status: int = 200) -> httpx.Response:
    body = wg_encrypt(json.dumps(obj, ensure_ascii=False).encode("utf-8"))
    return httpx.Response(status, content=body.encode(), headers={"X-U-Content-Encoding": "wg"})


def plain_json(obj: dict, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=obj)


def drive(handler, config: dict | None = None) -> QuarkDirect:
    cfg = {"cookie": "__pus=x; __uid=1", "root": "/Cue影音"}
    cfg.update(config or {})
    return QuarkDirect(cfg, http=httpx.Client(transport=httpx.MockTransport(handler)))


def listing(rows: list[dict]) -> httpx.Response:
    return plain_json(
        {"status": 200, "code": 0, "data": {"list": rows}, "metadata": {"_total": len(rows)}}
    )


# ── wg masking ───────────────────────────────────────────────────────────────


def test_wg_roundtrip_keeps_secure_no_prefix():
    plain = json.dumps({"url": MAGNET, "title": "沙丘2"}, ensure_ascii=False).encode("utf-8")
    cipher = wg_encrypt(plain)
    assert wg_decrypt(cipher) == plain

    import base64

    raw = base64.b64decode(cipher)
    assert int.from_bytes(raw[:2], "big") == quark.WG_DEFAULT_SECURE_NO


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 31, 32, 33, 4096])
def test_wg_padding_boundaries(size):
    payload = b"x" * size
    assert wg_decrypt(wg_encrypt(payload)) == payload


def test_wg_rejects_unknown_secure_no_and_bad_padding():
    with pytest.raises(ValueError):
        wg_encrypt(b"x", secure_no=999)
    with pytest.raises(ValueError):
        quark._pkcs7_unpad(b"\x00" * 16, 16)
    with pytest.raises(ValueError):
        wg_decrypt("AAAA")


def test_wg_key_override_is_honoured():
    overrides = {14100: "0123456789abcdef"}
    cipher = wg_encrypt(b"hello", overrides=overrides)
    assert wg_decrypt(cipher, overrides=overrides) == b"hello"
    # The built-in key must not decrypt an overridden payload.
    with pytest.raises(Exception):
        wg_decrypt(cipher)


def test_wg_response_header_detection():
    assert quark._is_wg_response(httpx.Headers({"X-U-Content-Encoding": "wg"}))
    assert quark._is_wg_response(httpx.Headers({"Content-Encoding": "WG"}))
    assert not quark._is_wg_response(httpx.Headers({"Content-Encoding": "gzip"}))


# ── envelope classification ──────────────────────────────────────────────────


def test_business_codes_are_classified():
    d = drive(lambda request: plain_json({}))
    assert d._check({"code": 0}, "操作") == {"code": 0}
    assert d._check({"code": 2000000}, "操作") == {"code": 2000000}

    with pytest.raises(QuarkAuthError):
        d._check({"code": 31001, "message": ""}, "操作")
    with pytest.raises(QuarkAuthError):
        d._check({"code": 0, "message": "请先登录"}, "操作")
    with pytest.raises(QuarkTaskMissingError):
        d._check({"code": 14013}, "操作")
    with pytest.raises(ValueError) as excinfo:
        d._check({"code": 32005, "message": "quota"}, "提交夸克离线任务")
    assert "配额" in str(excinfo.value)


# ── offline submit / status ──────────────────────────────────────────────────


def test_submit_parses_then_submits_with_masked_body():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/offline/download/parse"):
            seen["parse_headers"] = dict(request.headers)
            seen["parse_body"] = json.loads(wg_decrypt(request.content.decode()))
            seen["api_ver"] = request.url.params.get("api_ver")
            return wg_json(
                {
                    "status": 200,
                    "code": 0,
                    "data": {
                        "token": "tok-1",
                        "finished": True,
                        "title": "沙丘2",
                        "files": [
                            {"file_no": 1, "file_name": "a.mkv", "size": 100},
                            {"file_no": 2, "file_name": "b.nfo", "size": 1},
                        ],
                    },
                }
            )
        if path.endswith("/offline/download/submit"):
            seen["submit_body"] = json.loads(wg_decrypt(request.content.decode()))
            return wg_json(
                {"status": 200, "code": 0, "data": {"task_id": "task-1", "fid": "root-fid", "dir_fid": "dir-fid"}}
            )
        if path.endswith("/file/sort"):
            return listing([])
        if path.endswith("/file"):
            return plain_json({"status": 200, "code": 0, "data": {"fid": "new-fid"}})
        raise AssertionError(f"unexpected path {path}")

    d = drive(handler)
    task_id = d.submit(MAGNET, "/Cue影音/沙丘2 [abababab]")

    assert task_id == "task-1"
    assert seen["api_ver"] == quark.API_VERSION_OFFLINE
    assert seen["parse_headers"]["x-u-content-encoding"] == "wg"
    assert seen["parse_body"]["url"].startswith("magnet:?xt=urn:btih:")
    assert seen["parse_body"]["title"] == "沙丘2"  # hash suffix stripped
    assert seen["submit_body"]["token"] == "tok-1"
    assert seen["submit_body"]["selected_files"] == [1, 2]
    assert seen["submit_body"]["auto_select"] is False
    assert seen["submit_body"]["pdir_fid"] == "new-fid"


def test_submit_rejects_parse_without_files():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/offline/download/parse"):
            return wg_json({"status": 200, "code": 0, "data": {"token": "tok", "finished": True, "files": []}})
        if request.url.path.endswith("/file/sort"):
            return listing([])
        if request.url.path.endswith("/file"):
            return plain_json({"status": 200, "code": 0, "data": {"fid": "new-fid"}})
        raise AssertionError(request.url.path)

    with pytest.raises(ValueError):
        drive(handler).submit(MAGNET, "/Cue影音/片")


def test_submit_surfaces_quota_error():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/offline/download/parse"):
            return wg_json({"status": 200, "code": 0, "data": {"token": "tok", "finished": True,
                                                             "files": [{"file_no": 1, "file_name": "a.mkv", "size": 1}]}})
        if request.url.path.endswith("/offline/download/submit"):
            return wg_json({"status": 200, "code": 32005, "message": "quota exceeded"})
        if request.url.path.endswith("/file/sort"):
            return listing([])
        if request.url.path.endswith("/file"):
            return plain_json({"status": 200, "code": 0, "data": {"fid": "new-fid"}})
        raise AssertionError(request.url.path)

    with pytest.raises(ValueError) as excinfo:
        drive(handler).submit(MAGNET, "/Cue影音/片")
    assert "配额" in str(excinfo.value)


@pytest.mark.parametrize(
    "task_status,expected",
    [(0, "pending"), (1, "downloading"), (2, "finished"), (3, "error"), (4, "error")],
)
def test_status_maps_provider_states(task_status, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params.get("task_id") == "task-1"
        return plain_json(
            {
                "status": 200,
                "code": 0,
                "data": {
                    "task_id": "task-1",
                    "status": task_status,
                    "progress": 450,
                    "offdl_result": {"list": [{"fid": "f1", "file_name": "a.mkv", "pdir_fid": "root-fid"}]},
                },
            }
        )

    st = drive(handler).status(INFO_HASH, "/Cue影音/片", remote_id="task-1")
    assert st["status"] == expected
    if expected == "finished":
        assert st["progress"] == 100.0
        assert st["file_id"] == "root-fid"
    else:
        assert st["progress"] == 45.0


def test_status_falls_back_to_folder_when_task_missing():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/task"):
            return plain_json({"status": 200, "code": 14013, "message": "task not found"})
        if request.url.path.endswith("/file/sort"):
            fid = request.url.params.get("pdir_fid")
            if fid == "0":
                return listing([{"fid": "d1", "file_name": "Cue影音", "file": False}])
            return listing([{"fid": "f1", "file_name": "沙丘2.mkv", "file": True, "size": 2048}])
        raise AssertionError(request.url.path)

    st = drive(handler).status(INFO_HASH, "/Cue影音", remote_id="gone")
    assert st["status"] == "finished"


def test_status_unknown_without_task_id_or_files():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/file/sort"):
            return listing([])
        raise AssertionError(request.url.path)

    st = drive(handler).status(INFO_HASH, "/Cue影音")
    assert st["status"] == "unknown"


# ── folders / media verification ─────────────────────────────────────────────


def test_media_files_walks_nested_dirs_and_skips_empty_files():
    tree = {
        "0": [{"fid": "d1", "file_name": "Cue影音", "file": False}],
        "d1": [
            {"fid": "d2", "file_name": "沙丘2 [abababab]", "file": False},
            {"fid": "f0", "file_name": "readme.txt", "file": True, "size": 10},
        ],
        "d2": [
            {"fid": "d3", "file_name": "Disc", "file": False},
            {"fid": "f1", "file_name": "沙丘2.mkv", "file": True, "size": 1024},
            {"fid": "f2", "file_name": "empty.mkv", "file": True, "size": 0},
        ],
        "d3": [{"fid": "f3", "file_name": "sample.mp4", "file": True, "size": 5}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/file/sort")
        return listing(tree.get(request.url.params.get("pdir_fid"), []))

    files = drive(handler).media_files("/Cue影音")
    assert sorted(files) == sorted(
        [
            "/Cue影音/沙丘2 [abababab]/沙丘2.mkv",
            "/Cue影音/沙丘2 [abababab]/Disc/sample.mp4",
        ]
    )


def test_resolve_fid_creates_missing_directories():
    created: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/file/sort"):
            return listing([])
        if request.url.path.endswith("/file"):
            body = json.loads(request.content.decode())
            created.append(body)
            return plain_json({"status": 200, "code": 0, "data": {"fid": f"fid-{len(created)}"}})
        raise AssertionError(request.url.path)

    d = drive(handler)
    fid = d.prepare("/Cue影音/沙丘2 [abababab]")
    assert fid == "fid-2"
    assert [c["file_name"] for c in created] == ["Cue影音", "沙丘2 [abababab]"]
    assert created[0]["pdir_fid"] == "0"
    assert created[1]["pdir_fid"] == "fid-1"


def test_missing_directory_without_create_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/file/sort")
        return listing([])

    with pytest.raises(ValueError):
        drive(handler).ls_dirs("/不存在")


def test_media_files_by_cid_walks_from_fid():
    tree = {
        "root-fid": [
            {"fid": "f1", "file_name": "a.mkv", "file": True, "size": 10},
            {"fid": "d1", "file_name": "sub", "file": False},
        ],
        "d1": [{"fid": "f2", "file_name": "b.mp4", "file": True, "size": 20}],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return listing(tree.get(request.url.params.get("pdir_fid"), []))

    files = drive(handler).media_files_by_cid("root-fid", prefix="/Cue影音/片")
    assert sorted(files) == ["/Cue影音/片/a.mkv", "/Cue影音/片/sub/b.mp4"]


# ── transport behaviour ──────────────────────────────────────────────────────


def test_unauthorized_and_login_page_raise_auth_error():
    def unauthorized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"status": 401, "code": 401, "message": "未登录"})

    with pytest.raises(QuarkAuthError):
        drive(unauthorized).ls("/")

    def login_page(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>please login</html>")

    with pytest.raises(QuarkAuthError):
        drive(login_page).ls("/")


def test_host_fallback_is_sticky():
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.host == "drive-pc.quark.cn":
            return httpx.Response(404)
        return listing([])

    d = drive(handler)
    assert d.ls("/") == []
    assert hosts[0] == "drive-pc.quark.cn"
    assert "drive.quark.cn" in hosts
    assert d._bases[0].startswith("https://drive.quark.cn")


def test_wg_encrypted_response_is_decrypted():
    def handler(request: httpx.Request) -> httpx.Response:
        return wg_json({"status": 200, "code": 0, "data": {"list": [
            {"fid": "f1", "file_name": "a.mkv", "file": True, "size": 3}
        ]}, "metadata": {"_total": 1}})

    items = drive(handler).ls("/")
    assert [i["name"] for i in items] == ["a.mkv"]


# ── QR login ─────────────────────────────────────────────────────────────────


def _qr_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_qr_start_then_poll_confirmed(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("getTokenForQrcodeLogin"):
            return httpx.Response(
                200, json={"status": 2000000, "data": {"members": {"token": "token-abcdef12"}}}
            )
        if path.endswith("getServiceTicketByQrcodeToken"):
            return httpx.Response(
                200,
                json={"status": 2000000, "message": "ok", "data": {"members": {"service_ticket": "st-1"}}},
            )
        if path.endswith("/account/info"):
            return httpx.Response(
                200,
                json={"status": 200, "code": 0, "data": {"nick_name": "小明"}},
                headers={"Set-Cookie": "__pus=pus-value; Path=/; HttpOnly"},
            )
        raise AssertionError(path)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))

    tok = quark.qr_start()
    assert tok["token"] == "token-abcdef12"
    assert tok["qr_url"].startswith(quark.QR_BASE)

    res = quark.qr_poll(tok["token"])
    assert res["state"] == "confirmed"
    assert res["account"] == "小明"
    assert "__pus=pus-value" in res["cookie"]


@pytest.mark.parametrize(
    "status,expected",
    [(50004001, "waiting"), (50004002, "expired")],
)
def test_qr_poll_waiting_and_expired(monkeypatch, status, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": status, "message": ""})

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))
    assert quark.qr_poll("token-abcdef12")["state"] == expected


def test_qr_poll_keeps_waiting_on_transport_error(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))
    assert quark.qr_poll("token-abcdef12")["state"] == "waiting"


def test_qr_image_renders_svg_and_validates_token():
    svg = quark.qr_image("token-abcdef12")
    assert b"<svg" in svg[:400]

    with pytest.raises(ValueError):
        quark.qr_image("bad token!")
    with pytest.raises(ValueError):
        quark.qr_image("../etc/passwd")


# ── engine / store wiring ────────────────────────────────────────────────────


def test_engine_persists_and_reuses_provider_task_id(tmp_path):
    from cinebridge.core import Store
    from cinebridge.engine import Engine

    class Remote:
        def __init__(self):
            self.seen_remote_id = ""

        def prepare(self, folder):
            pass

        def submit(self, magnet, folder):
            return "task-xyz"

        def status(self, info_hash, folder, remote_id=""):
            self.seen_remote_id = remote_id
            return {"status": "downloading", "progress": 10}

        def media_files(self, folder):
            return []

        def close(self):
            pass

    store = Store(tmp_path)
    conn = store.save_connection(
        {"name": "夸克", "kind": "quark", "config": {"cookie": "x", "root": "/Cue影音"}, "enabled": True}
    )
    task = store.enqueue("沙丘2", MAGNET, conn["id"], "/Cue影音")
    remote = Remote()
    engine = Engine(store, downloader_factory=lambda connection: remote)

    engine.tick()
    assert store.task(task["id"])["status"] in ("submitted", "downloading")
    assert store.task(task["id"])["remote_id"] == "task-xyz"

    engine.tick()
    assert remote.seen_remote_id == "task-xyz"


def test_default_downloader_builds_quark_adapter():
    from cinebridge.engine import _default_downloader

    adapter = _default_downloader({"kind": "quark", "config": {"cookie": "__pus=x"}})
    try:
        assert isinstance(adapter, QuarkDirect)
    finally:
        adapter.close()


def test_unbind_quark_cancels_active_tasks(tmp_path):
    from cinebridge.core import Store

    store = Store(tmp_path)
    conn = store.save_connection(
        {"name": "夸克", "kind": "quark", "config": {"cookie": "x", "root": "/Cue影音"}, "enabled": True}
    )
    task = store.enqueue("沙丘2", MAGNET, conn["id"], "/Cue影音")

    assert store.unbind_quark() == [conn["id"]]
    assert store.task(task["id"])["status"] == "cancelled"
    assert not [c for c in store.connections() if c["kind"] == "quark"]


def test_three_mode_tabs_switch_and_unbind_reconcile(tmp_path):
    """mode is now 115 / quark / magnet: the selected tab drives which cloud is active."""
    from fastapi.testclient import TestClient

    from cinebridge.app import create_app
    from cinebridge.core import Store

    store = Store(tmp_path)
    store.save_connection(
        {
            "id": "p115-direct",
            "name": "115 · A",
            "kind": "p115",
            "config": {"cookie": "x", "account": "A", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    store.save_connection(
        {
            "id": "quark-direct",
            "name": "夸克 · B",
            "kind": "quark",
            "config": {"cookie": "y", "account": "B", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    client = TestClient(create_app(tmp_path, worker=False))

    # Switch to the quark tab -> active drive follows the mode.
    r = client.post("/api/cue/mode", json={"mode": "quark", "setup_done": True})
    assert r.status_code == 200
    st = r.json()
    assert st["mode"] == "quark"
    assert st["drive"]["kind"] == "quark"

    # Back to the 115 tab.
    st = client.post("/api/cue/mode", json={"mode": "115"}).json()
    assert st["mode"] == "115"
    assert st["drive"]["kind"] == "p115"

    # Still 115 mode after dropping quark; dropping 115 too falls back to magnet.
    assert client.delete("/api/cue/quark").json()["mode"] == "115"
    assert client.delete("/api/cue/115").json()["mode"] == "magnet"

    # Mode tabs are validated: unknown values are rejected.
    assert client.post("/api/cue/mode", json={"mode": "alist"}).status_code == 422


def test_unbind_active_mode_falls_back_to_remaining_drive(tmp_path):
    from fastapi.testclient import TestClient

    from cinebridge.app import create_app
    from cinebridge.core import Store

    store = Store(tmp_path)
    store.save_connection(
        {
            "id": "p115-direct",
            "name": "115 · A",
            "kind": "p115",
            "config": {"cookie": "x", "account": "A", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    store.save_connection(
        {
            "id": "quark-direct",
            "name": "夸克 · B",
            "kind": "quark",
            "config": {"cookie": "y", "account": "B", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    client = TestClient(create_app(tmp_path, worker=False))
    assert client.post("/api/cue/mode", json={"mode": "quark"}).json()["mode"] == "quark"

    # Unbinding quark while it is the active tab should switch over to 115, not magnet.
    st = client.delete("/api/cue/quark").json()
    assert st["mode"] == "115"
    assert st["drive"]["kind"] == "p115"


def test_qr_poll_survives_duplicate_cookie_names_and_keeps_poll_cookies(monkeypatch):
    """Quark sets the same _UP_* cookie under both uop.quark.cn and .quark.cn.

    Reading httpx's jar used to raise CookieConflict right after confirmation, which surfaced to
    the UI as "二维码已过期". The session must keep a plain cookie map instead.
    """
    seen_poll_cookie = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("getTokenForQrcodeLogin"):
            return httpx.Response(
                200,
                json={"status": 2000000, "data": {"members": {"token": "token-abcdef12"}}},
                headers={
                    "Set-Cookie": "_UP_28A_52_=532; Path=/; Domain=.quark.cn; HttpOnly",
                },
            )
        if path.endswith("getServiceTicketByQrcodeToken"):
            seen_poll_cookie["header"] = request.headers.get("cookie", "")
            return httpx.Response(
                200,
                json={"status": 2000000, "message": "ok", "data": {"members": {"service_ticket": "st-1"}}},
                headers={"Set-Cookie": "_UP_28A_52_=532; Path=/; Domain=uop.quark.cn"},
            )
        if path.endswith("/account/info"):
            return httpx.Response(
                200,
                json={"status": 200, "code": 0, "data": {"nick_name": "小明"}},
                headers={"Set-Cookie": "__pus=pus-value; Path=/; HttpOnly"},
            )
        raise AssertionError(path)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))

    tok = quark.qr_start()
    assert quark._QR_SESSIONS[tok["token"]]["cookies"]["_UP_28A_52_"] == "532"
    res = quark.qr_poll(tok["token"])
    assert res["state"] == "confirmed"
    assert res["account"] == "小明"
    assert "__pus=pus-value" in res["cookie"]
    assert "_UP_28A_52_=532" in seen_poll_cookie["header"]


def test_qr_poll_retries_ticket_exchange_instead_of_expiring(monkeypatch):
    """A failed account/info exchange must not be reported as an expired QR."""
    state = {"exchange_calls": 0, "uop_calls": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("getTokenForQrcodeLogin"):
            return httpx.Response(
                200, json={"status": 2000000, "data": {"members": {"token": "token-abcdef12"}}}
            )
        if path.endswith("getServiceTicketByQrcodeToken"):
            state["uop_calls"] += 1
            if state["uop_calls"] == 1:
                return httpx.Response(
                    200,
                    json={"status": 2000000, "data": {"members": {"service_ticket": "st-1"}}},
                )
            # Token is consumed after confirmation; the stored ticket must still finish the login.
            return httpx.Response(200, json={"status": 50004002, "message": "expired"})
        if path.endswith("/account/info"):
            state["exchange_calls"] += 1
            if state["exchange_calls"] <= 2:
                return httpx.Response(
                    200, json={"success": False, "data": None, "code": "AUTH_ERROR:50051", "msg": "Invalid service ticket"}
                )
            return httpx.Response(
                200,
                json={"success": True, "data": {"nick_name": "小明"}},
                headers={"Set-Cookie": "__pus=pus-value; Path=/; HttpOnly"},
            )
        raise AssertionError(path)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))

    tok = quark.qr_start()
    first = quark.qr_poll(tok["token"])
    assert first["state"] == "waiting"
    assert "正在获取登录凭证" in first["message"]

    second = quark.qr_poll(tok["token"])
    assert second["state"] == "confirmed"
    assert second["account"] == "小明"


def test_qr_exchange_uses_clean_client_and_trusts_cookies(monkeypatch):
    """account/info is fetched without uop cookies and login is proven by the cookies it sets."""
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("getTokenForQrcodeLogin"):
            return httpx.Response(
                200,
                json={"status": 2000000, "data": {"members": {"token": "token-abcdef12"}}},
                headers={"Set-Cookie": "_UP_28A_52_=532; Path=/; Domain=.quark.cn; HttpOnly"},
            )
        if path.endswith("getServiceTicketByQrcodeToken"):
            return httpx.Response(
                200,
                json={"status": 2000000, "data": {"members": {"service_ticket": "st-1"}}},
            )
        if path.endswith("/account/info"):
            seen["cookie"] = request.headers.get("cookie", "")
            return httpx.Response(
                200,
                json={"success": False, "code": "AUTH_ERROR:50051", "msg": "shape changed"},
                headers=[
                    ("Set-Cookie", "__pus=pus-value; Path=/; Domain=.quark.cn; HttpOnly"),
                    ("Set-Cookie", "__puus=puus-value; Path=/; Domain=.quark.cn; HttpOnly"),
                    ("Set-Cookie", "__uid=uid-value; Path=/; Domain=pan.quark.cn; HttpOnly"),
                ],
            )
        raise AssertionError(path)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))

    tok = quark.qr_start()
    res = quark.qr_poll(tok["token"])
    assert res["state"] == "confirmed"
    assert seen["cookie"] == ""
    assert "__pus=pus-value" in res["cookie"]
    assert "__puus=puus-value" in res["cookie"]
    assert "__uid=uid-value" in res["cookie"]
    assert res["user_id"] == "uid-value"


def test_parse_timeout_retries_same_host_but_submit_timeout_is_never_replayed():
    """A read timeout on parse is idempotent and retried; a timed-out submit may already exist
    server-side, so it is attempted once on one host and reported as an uncertain submission."""
    calls = {"parse": 0, "submit": 0, "submit_hosts": [], "timeouts": []}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls["timeouts"].append(request.extensions.get("timeout"))
        if path.endswith("/offline/download/parse"):
            calls["parse"] += 1
            if calls["parse"] == 1:
                raise httpx.ReadTimeout("The read operation timed out", request=request)
            return wg_json(
                {
                    "status": 200,
                    "code": 0,
                    "data": {
                        "token": "tok-1",
                        "finished": True,
                        "files": [{"file_no": 1, "file_name": "a.mkv", "size": 100}],
                    },
                }
            )
        if path.endswith("/offline/download/submit"):
            calls["submit"] += 1
            calls["submit_hosts"].append(request.url.host)
            raise httpx.ReadTimeout("The read operation timed out", request=request)
        if path.endswith("/file/sort"):
            return listing([])
        if path.endswith("/file"):
            return plain_json({"status": 200, "code": 0, "data": {"fid": "new-fid"}})
        raise AssertionError(f"unexpected path {path}")

    d = drive(handler, config={"bases": ["https://a.example/1/clouddrive", "https://b.example/1/clouddrive"]})
    with pytest.raises(quark.QuarkSubmitUncertain) as excinfo:
        d.submit(MAGNET, "/Cue影音/沙丘2 [abababab]")
    assert "提交夸克离线任务超时" in str(excinfo.value)
    assert calls["parse"] == 2  # one retry on the same host before it succeeded
    assert calls["submit"] == 1  # never replayed, not even on the fallback host
    assert calls["submit_hosts"] == ["a.example"]
    parse_timeouts = [t for t in calls["timeouts"] if t and t.get("read", 0) >= 60]
    assert parse_timeouts, calls["timeouts"]


def test_qr_exchange_reads_pan_nickname_field(monkeypatch):
    """pan.quark.cn/account/info returns "nickname" (no underscore), not "nick_name"."""
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("getTokenForQrcodeLogin"):
            return httpx.Response(
                200, json={"status": 2000000, "data": {"members": {"token": "token-abcdef12"}}}
            )
        if path.endswith("getServiceTicketByQrcodeToken"):
            return httpx.Response(
                200, json={"status": 2000000, "data": {"members": {"service_ticket": "st-1"}}}
            )
        if path.endswith("/account/info"):
            return httpx.Response(
                200,
                json={"success": True, "code": "OK", "data": {"nickname": "坚强的生菜"}},
                headers={"Set-Cookie": "__pus=pus-value; Path=/; Domain=.quark.cn; HttpOnly"},
            )
        raise AssertionError(path)

    monkeypatch.setattr(quark, "_http_client", lambda **kwargs: _qr_client(handler))
    tok = quark.qr_start()
    res = quark.qr_poll(tok["token"])
    assert res["state"] == "confirmed"
    assert res["account"] == "坚强的生菜"


def test_engine_parks_uncertain_quark_submit_in_needs_review_and_reconciles(tmp_path):
    """A timed-out submit must not become a hard failure (retrying it would duplicate the task):
    the engine parks it in needs_review and later completes it from the folder contents."""
    from cinebridge.core import Store
    from cinebridge.engine import Engine

    state = {"ready": False}

    class Remote:
        def prepare(self, folder):
            pass

        def submit(self, magnet, folder):
            raise quark.QuarkSubmitUncertain("提交夸克离线任务超时，结果待核对（The read operation timed out）")

        def status(self, info_hash, folder, remote_id=""):
            if state["ready"]:
                return {"status": "finished", "progress": 100.0}
            return {"status": "unknown", "progress": 0.0}

        def media_files(self, folder):
            return ["/Cue影音/沙丘2/a.mkv"] if state["ready"] else []

        def close(self):
            pass

    store = Store(tmp_path)
    conn = store.save_connection(
        {"name": "夸克", "kind": "quark", "config": {"cookie": "x", "root": "/Cue影音"}, "enabled": True}
    )
    task = store.enqueue("沙丘2", MAGNET, conn["id"], "/Cue影音")
    engine = Engine(store, downloader_factory=lambda connection: Remote())

    engine.tick()
    parked = store.task(task["id"])
    assert parked["status"] == "needs_review"
    assert "待核对" in parked["message"]

    state["ready"] = True
    engine.tick()
    done = store.task(task["id"])
    assert done["status"] == "completed"
    assert done["files"] == ["/Cue影音/沙丘2/a.mkv"]
