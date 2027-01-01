"""123 云盘 (123pan) adapter tests: offline parse/submit/status, folders, QR login.

No real network calls: every HTTP interaction goes through ``httpx.MockTransport``.
"""

from __future__ import annotations

import json

import httpx
import pytest

from cinebridge import p123
from cinebridge.p123 import P123AuthError, P123Direct, P123SubmitUncertain

MAGNET = "magnet:?xt=urn:btih:" + "cd" * 20
INFO_HASH = "cd" * 20


def plain_json(obj: dict, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=obj)


def listing(rows: list[dict], nxt: str = "-1", total: int | None = None) -> httpx.Response:
    data: dict = {"InfoList": rows, "Next": nxt}
    if total is not None:
        data["Total"] = total
    return plain_json({"code": 0, "data": data})


def drive(handler, config: dict | None = None) -> P123Direct:
    cfg = {"token": "jwt-token-1", "root": "/Cue影音"}
    cfg.update(config or {})
    return P123Direct(cfg, http=httpx.Client(transport=httpx.MockTransport(handler)))


def entry(fid: str, name: str, is_dir: bool = False, size: int = 0) -> dict:
    return {"FileId": fid, "FileName": name, "Type": 1 if is_dir else 2, "Size": size}


# ── id coercion ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value,expected",
    [("123", 123), (456, 456), ("0", 0), ("", ""), ("abc-1", "abc-1"), (None, "")],
)
def test_as_int_coerces_numeric_strings(value, expected):
    assert p123._as_int(value) == expected


def test_constructor_requires_token():
    with pytest.raises(ValueError) as excinfo:
        P123Direct({"root": "/Cue影音"})
    assert "扫码" in str(excinfo.value)


# ── offline submit ───────────────────────────────────────────────────────────


def test_submit_resolves_then_submits_with_numeric_ids():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/list/new"):
            return listing([])
        if path.endswith("/file/upload_request"):
            body = json.loads(request.content.decode())
            seen.setdefault("created", []).append(body)
            return plain_json({"code": 0, "data": {"Info": {"FileId": 777}}})
        if path.endswith("/offline_download/task/resolve"):
            seen["resolve_body"] = json.loads(request.content.decode())
            return plain_json(
                {
                    "code": 0,
                    "data": {
                        "list": [
                            {
                                "result": 0,
                                "id": "9",
                                "name": "沙丘2",
                                "files": [
                                    {"id": "11", "name": "沙丘2.mkv"},
                                    {"id": "12", "name": "cover.jpg"},
                                    {"id": "0", "name": "zero.nfo"},
                                ],
                            }
                        ]
                    },
                }
            )
        if path.endswith("/offline_download/task/submit"):
            seen["submit_body"] = json.loads(request.content.decode())
            return plain_json(
                {"code": 0, "data": {"task_list": [{"result": 0, "task_id": "task-42"}]}}
            )
        raise AssertionError(f"unexpected path {path}")

    d = drive(handler)
    task_id = d.submit(MAGNET, "/Cue影音/沙丘2 [cdcdcdcd]")

    assert task_id == "task-42"
    assert seen["resolve_body"] == {"urls": MAGNET}
    body = seen["submit_body"]
    assert body["resource_list"][0]["resource_id"] == 9  # numeric id kept as int
    # Only media files are selected; id "0" is dropped entirely.
    assert body["resource_list"][0]["select_file_id"] == [11]
    assert body["upload_dir"] == 777
    created = seen["created"]
    assert [c["fileName"] for c in created] == ["Cue影音", "沙丘2 [cdcdcdcd]"]
    assert created[0]["parentFileId"] == 0
    assert created[1]["parentFileId"] == 777  # parent dir id returned by the mock (both calls return 777)
    assert seen["submit_body"]["upload_dir"] == 777


def test_submit_selects_all_files_when_no_media_match():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/list/new"):
            return listing([])
        if path.endswith("/file/upload_request"):
            return plain_json({"code": 0, "data": {"Info": {"FileId": 5}}})
        if path.endswith("/offline_download/task/resolve"):
            return plain_json(
                {
                    "code": 0,
                    "data": {"list": [{"result": 0, "id": "3", "files": [{"id": "8", "name": "a.nfo"}]}]},
                }
            )
        if path.endswith("/offline_download/task/submit"):
            seen = json.loads(request.content.decode())
            assert seen["resource_list"][0]["select_file_id"] == [8]
            return plain_json({"code": 0, "data": {"task_list": [{"result": 0, "task_id": "t"}]}})
        raise AssertionError(path)

    assert drive(handler).submit(MAGNET, "/Cue影音/片") == "t"


def test_submit_surfaces_quota_error():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/list/new"):
            return listing([])
        if path.endswith("/file/upload_request"):
            return plain_json({"code": 0, "data": {"Info": {"FileId": 5}}})
        if path.endswith("/offline_download/task/resolve"):
            return plain_json(
                {"code": 0, "data": {"list": [{"result": 0, "id": "3", "files": [{"id": "8", "name": "a.mkv"}]}]}}
            )
        if path.endswith("/offline_download/task/submit"):
            return plain_json(
                {"code": 0, "data": {"task_list": [{"result": 1, "err_code": 41006, "err_msg": "quota"}]}}
            )
        raise AssertionError(path)

    with pytest.raises(ValueError) as excinfo:
        drive(handler).submit(MAGNET, "/Cue影音/片")
    assert "配额" in str(excinfo.value)


@pytest.mark.parametrize(
    "err_code,hint",
    [(1, "链接无法访问"), (2, "已失效"), (3, "限流"), (4, "格式错误"), (5, "已存在")],
)
def test_submit_rejects_unresolvable_resource(err_code, hint):
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/file/list/new"):
            return listing([])
        if path.endswith("/file/upload_request"):
            return plain_json({"code": 0, "data": {"Info": {"FileId": 5}}})
        if path.endswith("/offline_download/task/resolve"):
            return plain_json(
                {"code": 0, "data": {"list": [{"result": 1, "err_code": err_code, "err_msg": ""}]}}
            )
        raise AssertionError(path)

    with pytest.raises(ValueError) as excinfo:
        drive(handler).submit(MAGNET, "/Cue影音/片")
    assert hint in str(excinfo.value)


# ── status mapping ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "task_status,expected",
    [(0, "pending"), (1, "error"), (2, "finished"), (3, "downloading")],
)
def test_status_maps_provider_states(task_status, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/offline_download/task/list")
        body = json.loads(request.content.decode())
        assert body["status_arr"] == [0, 1, 2, 3]
        return plain_json(
            {
                "code": 0,
                "data": {
                    "list": [{"task_id": "task-42", "status": task_status, "progress": 45.0}],
                    "total": 1,
                },
            }
        )

    st = drive(handler).status(INFO_HASH, "/Cue影音/片", remote_id="task-42")
    assert st["status"] == expected
    if expected == "finished":
        assert st["progress"] == 100.0
    else:
        assert st["progress"] == 45.0


def test_status_falls_back_to_folder_when_task_missing():
    tree = {
        "0": [entry("d1", "Cue影音", is_dir=True)],
        "d1": [entry("f1", "沙丘2.mkv", size=2048)],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/offline_download/task/list"):
            return plain_json({"code": 0, "data": {"list": [], "total": 0}})
        return listing(tree.get(request.url.params.get("parentFileId"), []))

    st = drive(handler).status(INFO_HASH, "/Cue影音", remote_id="gone")
    assert st["status"] == "finished"


def test_status_unknown_without_task_or_files():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/offline_download/task/list"):
            return plain_json({"code": 0, "data": {"list": [], "total": 0}})
        return listing([])

    assert drive(handler).status(INFO_HASH, "/Cue影音")["status"] == "unknown"


def test_find_task_pages_until_match():
    pages = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        pages["n"] += 1
        if pages["n"] == 1:
            rows = [{"task_id": f"filler-{i}", "status": 0} for i in range(100)]
        else:
            rows = [{"task_id": "task-99", "status": 2, "progress": 100}]
        return plain_json({"code": 0, "data": {"list": rows, "total": 150}})

    task = drive(handler)._find_task("task-99")
    assert task["task_id"] == "task-99"
    assert pages["n"] == 2


# ── folders / media verification ─────────────────────────────────────────────


def test_media_files_walks_nested_dirs_and_skips_empty_files():
    tree = {
        "0": [entry("d1", "Cue影音", is_dir=True)],
        "d1": [
            entry("d2", "沙丘2 [cdcdcdcd]", is_dir=True),
            entry("f0", "readme.txt", size=10),
        ],
        "d2": [
            entry("d3", "BDMV", is_dir=True),
            entry("f1", "沙丘2.mkv", size=1024),
            entry("f2", "empty.mkv", size=0),
        ],
        "d3": [
            entry("d4", "STREAM", is_dir=True),
        ],
        "d4": [entry("f3", "00000.m2ts", size=5)],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/file/list/new")
        return listing(tree.get(request.url.params.get("parentFileId"), []))

    files = drive(handler).media_files("/Cue影音")
    assert sorted(files) == sorted(
        [
            "/Cue影音/沙丘2 [cdcdcdcd]/沙丘2.mkv",
            "/Cue影音/沙丘2 [cdcdcdcd]/BDMV/STREAM/00000.m2ts",
        ]
    )


def test_resolve_fid_creates_missing_directories():
    created: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/file/list/new"):
            return listing([])
        if request.url.path.endswith("/file/upload_request"):
            body = json.loads(request.content.decode())
            created.append(body)
            return plain_json({"code": 0, "data": {"Info": {"FileId": 100 + len(created)}}})
        raise AssertionError(request.url.path)

    d = drive(handler)
    fid = d.prepare("/Cue影音/沙丘2 [cdcdcdcd]")
    assert fid == "102"
    assert [c["fileName"] for c in created] == ["Cue影音", "沙丘2 [cdcdcdcd]"]
    assert created[0]["parentFileId"] == 0
    assert created[1]["parentFileId"] == 101
    assert all(c["type"] == 1 for c in created)


def test_missing_directory_without_create_raises():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/file/list/new")
        return listing([])

    with pytest.raises(ValueError) as excinfo:
        drive(handler).ls_dirs("/不存在")
    assert "找不到目录" in str(excinfo.value)


def test_media_files_by_cid_walks_from_fid():
    tree = {
        "root-fid": [
            entry("f1", "a.mkv", size=10),
            entry("d1", "sub", is_dir=True),
        ],
        "d1": [entry("f2", "b.mp4", size=20)],
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return listing(tree.get(request.url.params.get("parentFileId"), []))

    files = drive(handler).media_files_by_cid("root-fid", prefix="/Cue影音/片")
    assert sorted(files) == ["/Cue影音/片/a.mkv", "/Cue影音/片/sub/b.mp4"]


# ── transport behaviour ──────────────────────────────────────────────────────


def test_unauthorized_raises_auth_error():
    def unauthorized(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"code": 401, "message": "未登录"})

    with pytest.raises(P123AuthError):
        drive(unauthorized).ls("/")

    def body_401(request: httpx.Request) -> httpx.Response:
        return plain_json({"code": 401, "message": "token expired"})

    with pytest.raises(P123AuthError):
        drive(body_401).ls("/")

    def login_page(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>passport login</html>")

    with pytest.raises(P123AuthError):
        drive(login_page).ls("/")


def test_host_fallback_is_sticky():
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        if request.url.host == "api.123278.com":
            return httpx.Response(404)
        return listing([])

    cfg = {
        "bases": [
            "https://api.123278.com/b/api",
            "https://yun.123pan.cn/b/api",
        ]
    }
    d = drive(handler, config=cfg)
    assert d.ls("/") == []
    assert hosts[0] == "api.123278.com"
    assert "yun.123pan.cn" in hosts
    assert d._bases[0].startswith("https://yun.123pan.cn")


def test_resolve_timeout_retries_same_host_but_submit_timeout_is_never_replayed():
    """Resolve is idempotent and retried once; a timed-out submit must not be replayed
    on either host — it is reported as an uncertain submission instead."""
    calls = {"resolve": 0, "submit": 0, "submit_hosts": [], "timeouts": []}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls["timeouts"].append(request.extensions.get("timeout"))
        if path.endswith("/offline_download/task/resolve"):
            calls["resolve"] += 1
            if calls["resolve"] == 1:
                raise httpx.ReadTimeout("The read operation timed out", request=request)
            return plain_json(
                {"code": 0, "data": {"list": [{"result": 0, "id": "3", "files": [{"id": "8", "name": "a.mkv"}]}]}}
            )
        if path.endswith("/offline_download/task/submit"):
            calls["submit"] += 1
            calls["submit_hosts"].append(request.url.host)
            raise httpx.ReadTimeout("The read operation timed out", request=request)
        if path.endswith("/file/list/new"):
            return listing([])
        if path.endswith("/file/upload_request"):
            return plain_json({"code": 0, "data": {"Info": {"FileId": 5}}})
        raise AssertionError(f"unexpected path {path}")

    d = drive(
        handler,
        config={
            "bases": [
                "https://a.example/b/api",
                "https://b.example/b/api",
            ]
        },
    )
    with pytest.raises(P123SubmitUncertain) as excinfo:
        d.submit(MAGNET, "/Cue影音/沙丘2 [cdcdcdcd]")
    assert "提交 123 云盘离线任务超时" in str(excinfo.value)
    assert calls["resolve"] == 2  # one retry on the same host before it succeeded
    assert calls["submit"] == 1  # never replayed, not even on the fallback host
    assert calls["submit_hosts"] == ["a.example"]
    offline_timeouts = [t for t in calls["timeouts"] if t and t.get("read", 0) >= 60]
    assert offline_timeouts, calls["timeouts"]


def test_user_info_reads_nickname_and_space():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/user/info")
        return plain_json(
            {
                "code": 0,
                "data": {
                    "Nickname": "测试君",
                    "UID": "123456",
                    "UsedSpace": 2 * 1024**3,
                    "TotalCapacity": 12 * 1024**3,
                },
            }
        )

    info = drive(handler).user_info()
    assert info == {"ok": True, "account": "测试君", "uid": "123456", "space_remain": "10.0 GB"}


def test_user_info_falls_back_to_config_account():
    def handler(request: httpx.Request) -> httpx.Response:
        return plain_json({"code": 0, "data": {}})

    info = drive(handler, config={"account": "备用名", "uid": "42"}).user_info()
    assert info["account"] == "备用名"
    assert info["uid"] == "42"
    assert info["space_remain"] == ""


# ── QR login ─────────────────────────────────────────────────────────────────


def _qr_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_qr_start_returns_uni_id_and_url(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "login.123pan.com"
        assert request.url.path.endswith("/qr-code/generate")
        return plain_json({"code": 0, "data": {"uniID": "uni-12345678", "url": "https://yun.123pan.cn/wx-app-login.html"}})

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    tok = p123.qr_start()
    assert tok["token"] == "uni-12345678"
    assert "uniID=uni-12345678" in tok["qr_url"]
    assert "source=123pan" in tok["qr_url"]
    assert p123._QR_SESSIONS["uni-12345678"]["url"].endswith("wx-app-login.html")


def test_qr_start_rejects_bad_response(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return plain_json({"code": 1, "message": "busy"})

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    with pytest.raises(ValueError):
        p123.qr_start()


def test_qr_poll_confirmed_with_code_200_and_token(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.params.get("uniID") == "uni-12345678"
        return plain_json(
            {
                "code": 200,
                "data": {
                    "loginStatus": 3,
                    "token": "jwt-web-token",
                    "nickname": "小明",
                    "uid": "8888",
                },
            }
        )

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    res = p123.qr_poll("uni-12345678")
    assert res["state"] == "confirmed"
    assert res["token"] == "jwt-web-token"
    assert res["account"] == "小明"
    assert res["user_id"] == "8888"
    assert "uni-12345678" not in p123._QR_SESSIONS  # session consumed


def test_qr_poll_confirmed_with_code_0_status_3(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return plain_json(
            {
                "code": 0,
                "data": {"loginStatus": 3, "accessToken": "alt-token"},
            }
        )

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    res = p123.qr_poll("uni-12345678")
    assert res["state"] == "confirmed"
    assert res["token"] == "alt-token"
    assert res["account"] == "我的123云盘"  # nickname fallback


@pytest.mark.parametrize(
    "login_status,expected,marker",
    [(0, "waiting", "扫一扫"), (1, "waiting", "已扫码"), (3, "waiting", "获取登录凭证")],
)
def test_qr_poll_waiting_states(monkeypatch, login_status, expected, marker):
    def handler(request: httpx.Request) -> httpx.Response:
        return plain_json({"code": 0, "data": {"loginStatus": login_status}})

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    res = p123.qr_poll("uni-12345678")
    assert res["state"] == expected
    assert marker in res["message"]


@pytest.mark.parametrize(
    "payload,expected",
    [
        ({"code": 0, "data": {"loginStatus": 2}}, "cancelled"),
        ({"code": 0, "data": {"loginStatus": 4}}, "expired"),
        ({"code": 401, "message": "expired"}, "expired"),
    ],
)
def test_qr_poll_cancelled_and_expired(monkeypatch, payload, expected):
    def handler(request: httpx.Request) -> httpx.Response:
        return plain_json(payload)

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    assert p123.qr_poll("uni-12345678")["state"] == expected


def test_qr_poll_survives_transport_error(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("boom", request=request)

    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    assert p123.qr_poll("uni-12345678")["state"] == "waiting"


def test_qr_image_renders_svg_and_validates_token():
    p123._QR_SESSIONS["uni-12345678"] = {"ts": 0.0, "url": "https://yun.123pan.cn/wx-app-login.html"}
    svg = p123.qr_image("uni-12345678")
    assert b"<svg" in svg[:400]

    with pytest.raises(ValueError):
        p123.qr_image("bad token!")
    with pytest.raises(ValueError):
        p123.qr_image("../etc/passwd")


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
        {"name": "123 云盘", "kind": "p123", "config": {"token": "t", "root": "/Cue影音"}, "enabled": True}
    )
    task = store.enqueue("沙丘2", MAGNET, conn["id"], "/Cue影音")
    remote = Remote()
    engine = Engine(store, downloader_factory=lambda connection: remote)

    engine.tick()
    assert store.task(task["id"])["status"] in ("submitted", "downloading")
    assert store.task(task["id"])["remote_id"] == "task-xyz"

    engine.tick()
    assert remote.seen_remote_id == "task-xyz"


def test_default_downloader_builds_p123_adapter():
    from cinebridge.engine import _default_downloader

    adapter = _default_downloader({"kind": "p123", "config": {"token": "t"}})
    try:
        assert isinstance(adapter, P123Direct)
    finally:
        adapter.close()


def test_unbind_p123_cancels_active_tasks(tmp_path):
    from cinebridge.core import Store

    store = Store(tmp_path)
    conn = store.save_connection(
        {"name": "123 云盘", "kind": "p123", "config": {"token": "t", "root": "/Cue影音"}, "enabled": True}
    )
    task = store.enqueue("沙丘2", MAGNET, conn["id"], "/Cue影音")

    assert store.unbind_p123() == [conn["id"]]
    assert store.task(task["id"])["status"] == "cancelled"
    assert not [c for c in store.connections() if c["kind"] == "p123"]


def test_engine_parks_uncertain_p123_submit_in_needs_review_and_reconciles(tmp_path):
    """A timed-out submit must not become a hard failure (retrying it would duplicate the task):
    the engine parks it in needs_review and later completes it from the folder contents."""
    from cinebridge.core import Store
    from cinebridge.engine import Engine

    state = {"ready": False}

    class Remote:
        def prepare(self, folder):
            pass

        def submit(self, magnet, folder):
            raise P123SubmitUncertain("提交 123 云盘离线任务超时，结果待核对（The read operation timed out）")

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
        {"name": "123 云盘", "kind": "p123", "config": {"token": "t", "root": "/Cue影音"}, "enabled": True}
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


# ── four-mode tabs via API ───────────────────────────────────────────────────


def test_four_mode_tabs_switch_and_unbind_reconcile(tmp_path):
    """mode is 115 / quark / p123 / magnet: the selected tab drives which cloud is active."""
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
    store.save_connection(
        {
            "id": "p123-direct",
            "name": "123 云盘 · C",
            "kind": "p123",
            "config": {"token": "t", "account": "C", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    client = TestClient(create_app(tmp_path, worker=False))

    st = client.post("/api/cue/mode", json={"mode": "p123", "setup_done": True}).json()
    assert st["mode"] == "p123"
    assert st["drive"]["kind"] == "p123"

    st = client.post("/api/cue/mode", json={"mode": "quark"}).json()
    assert st["mode"] == "quark"
    assert st["drive"]["kind"] == "quark"

    st = client.post("/api/cue/mode", json={"mode": "115"}).json()
    assert st["mode"] == "115"
    assert st["drive"]["kind"] == "p115"

    # Unbind chain follows the remaining drives: 123 -> 115 (still bound) -> quark -> magnet.
    assert client.delete("/api/cue/p123").json()["mode"] == "115"
    assert client.delete("/api/cue/115").json()["mode"] == "quark"
    assert client.delete("/api/cue/quark").json()["mode"] == "magnet"

    # Mode tabs are validated: unknown values are rejected.
    assert client.post("/api/cue/mode", json={"mode": "alist"}).status_code == 422


def test_unbind_active_p123_falls_back_to_remaining_drive(tmp_path):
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
            "id": "p123-direct",
            "name": "123 云盘 · C",
            "kind": "p123",
            "config": {"token": "t", "account": "C", "root": "/Cue影音"},
            "enabled": True,
        }
    )
    client = TestClient(create_app(tmp_path, worker=False))
    assert client.post("/api/cue/mode", json={"mode": "p123"}).json()["mode"] == "p123"

    # Unbinding 123 while it is the active tab should switch over to 115, not magnet.
    st = client.delete("/api/cue/p123").json()
    assert st["mode"] == "115"
    assert st["drive"]["kind"] == "p115"


def test_p123_qr_endpoints_start_image_and_poll(tmp_path, monkeypatch):
    """The full p123 QR flow through the HTTP API: start -> image -> poll -> saved connection."""
    from fastapi.testclient import TestClient

    from cinebridge import app as app_module
    from cinebridge.app import create_app

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/qr-code/generate"):
            return plain_json({"code": 0, "data": {"uniID": "uni-87654321", "url": "https://yun.123pan.cn/wx-app-login.html"}})
        if path.endswith("/qr-code/result"):
            return plain_json(
                {
                    "code": 200,
                    "data": {"loginStatus": 3, "token": "jwt-from-qr", "nickname": "扫码侠", "uid": "77"},
                }
            )
        if path.endswith("/user/info"):
            return plain_json(
                {"code": 0, "data": {"Nickname": "扫码侠", "UID": "77"}}
            )
        raise AssertionError(path)

    orig_client = p123._http_client
    monkeypatch.setattr(p123, "_http_client", lambda **kwargs: _qr_client(handler))
    # P123Direct built inside the endpoint also goes through _http_client; patch at app level too.
    monkeypatch.setattr(app_module, "P123Direct", p123.P123Direct)

    client = TestClient(create_app(tmp_path, worker=False))

    r = client.post("/api/p123/qr/start")
    assert r.status_code == 200
    tok = r.json()
    assert tok["token"] == "uni-87654321"
    assert tok["image_url"].startswith("/api/p123/qr/image?token=")

    img = client.get(tok["image_url"])
    assert img.status_code == 200
    assert img.headers["content-type"].startswith("image/svg+xml")
    assert b"<svg" in img.content[:400]

    r = client.post("/api/p123/qr/poll", json={"token": "uni-87654321", "root": "/Cue影音"})
    assert r.status_code == 200
    res = r.json()
    assert res["state"] == "confirmed"
    assert res["account"] == "扫码侠"

    conns = [c for c in app_module.Store(tmp_path).connections(private=True) if c["kind"] == "p123"]
    assert conns and conns[0]["config"]["token"] == "jwt-from-qr"
    assert conns[0]["name"] == "123 云盘 · 扫码侠"
    assert conns[0]["enabled"] in (True, 1)  # SQLite stores booleans as ints

    # The connection must survive a real adapter round-trip (user_info).
    info = p123.P123Direct(conns[0]["config"], http=httpx.Client(transport=httpx.MockTransport(handler))).user_info()
    assert info["account"] == "扫码侠"
