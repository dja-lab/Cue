"""Direct 123 云盘 (123pan) adapter with native QR login, folder browsing, and cloud offline magnet submission.

Mirrors the ``p115`` / ``quark`` downloader contract (prepare / submit / status / media_files /
ls / ls_dirs / user_info / close) so the engine can treat every drive interchangeably.

Facts this module is built on (all observed against the web session API):

* API base ``https://api.123278.com/b/api`` (a second host, ``https://yun.123pan.cn/b/api``,
  serves the same routes and is used as a fallback). Auth is the web JWT: ``Authorization: Bearer
  <authorToken>`` plus ``platform: web`` and ``app-version: 3``.
* QR login lives on a different host, ``https://login.123pan.com``:
  ``GET /api/user/qr-code/generate`` → ``data.uniID`` / ``data.url``; the scanned URL is
  ``{url}?env=production&uniID=<uniID>&source=123pan&type=login``; ``GET /api/user/qr-code/result``
  reports ``data.loginStatus`` (0 waiting, 1 scanned, 2 cancelled, 3 logged in, 4 expired) and, once
  logged in, ``data.token`` (also ``code == 200``).
* Offline magnet flow: ``POST /v2/offline_download/task/resolve`` → resource id + file ids;
  ``POST /v2/offline_download/task/submit`` (with ``upload_dir``) → ``task_list[0].task_id``;
  ``POST /offline_download/task/list`` pages tasks with ``status`` 0 downloading, 1 failed,
  2 succeeded.
"""

from __future__ import annotations

import io
import json
import posixpath
import re
import time
from urllib.parse import urlencode

import httpx

from .connectors import _TLS_CTX, _classify_resolved_ip, _discover_system_http_proxy
from .core import normalize_cloud_path, normalize_magnet
from .p115 import MEDIA_EXTS


class P123AuthError(ValueError):
    """Raised when the 123 云盘 token is missing, rejected (code 401), or redirected to login."""


class P123SubmitUncertain(RuntimeError):
    """Raised when an offline submit timed out mid-flight: 123 云盘 may or may not have accepted it.

    Deliberately *not* a ValueError: the engine parks non-user errors in ``needs_review`` and
    reconciles them from the target folder, instead of reporting a hard failure the user would
    retry (which could queue the same torrent twice).
    """


class _HostFallback(Exception):
    """Internal: the current API host is unusable, try the next one."""


class _TransportFailure(_HostFallback):
    """Internal: the current API host timed out or dropped the connection."""


# ── Hosts / headers ──────────────────────────────────────────────────────────

API_BASES = (
    "https://api.123278.com/b/api",
    "https://yun.123pan.cn/b/api",
)
LOGIN_BASE = "https://login.123pan.com"
WEB_ORIGIN = "https://yun.123pan.cn"
QR_DEFAULT_URL = "https://yun.123pan.cn/wx-app-login.html"

WEB_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# Offline resolve / submit do server-side torrent parsing; a short read timeout would abort a
# submission that 123 云盘 may well accept. Give those calls room (same policy as Quark).
OFFLINE_TIMEOUT = httpx.Timeout(90.0, connect=8.0)

_AUTH_CODES = {401, 403}
_AUTH_HINTS = ("登录", "未登录", "token", "unauthorized", "login")

_OFFLINE_RESOLVE_ERRORS = {
    1: "链接无法访问或不受支持",
    2: "链接已失效",
    3: "服务繁忙（限流），请稍后再试",
    4: "链接格式错误",
    5: "链接已存在",
}
_OFFLINE_SUBMIT_ERRORS = {
    41006: "云下载配额不足，请升级会员",
}


def _http_client(token: str = "", ua: str = WEB_UA) -> httpx.Client:
    headers = {
        "User-Agent": ua,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Origin": WEB_ORIGIN,
        "Referer": f"{WEB_ORIGIN}/",
        "platform": "web",
        "app-version": "3",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    proxy_url = ""
    if _classify_resolved_ip("api.123278.com") == "fake_ip":
        proxy_url = _discover_system_http_proxy(allow_port_probe=True)
    return httpx.Client(
        verify=_TLS_CTX,
        timeout=httpx.Timeout(30.0, connect=8.0),
        follow_redirects=True,
        trust_env=False,
        proxy=proxy_url or None,
        headers=headers,
    )


# ── QR login ─────────────────────────────────────────────────────────────────

_QR_SESSIONS: dict[str, dict] = {}
QR_SESSION_TTL = 600.0


def _qr_log(msg: str) -> None:
    print(f"[p123-qr] {msg}", flush=True)


def _prune_qr_sessions(now: float) -> None:
    for tok in [t for t, v in _QR_SESSIONS.items() if now - v.get("ts", 0) > QR_SESSION_TTL]:
        _QR_SESSIONS.pop(tok, None)


def _valid_uni_id(token: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", token or ""):
        raise ValueError("无效的二维码标识")
    return token


def _qr_url(token: str) -> str:
    base = str((_QR_SESSIONS.get(token) or {}).get("url") or QR_DEFAULT_URL)
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}" + urlencode(
        {"env": "production", "uniID": token, "source": "123pan", "type": "login"}
    )


def qr_start() -> dict:
    """Fetch a QR login id and the URL the 123 云盘 app (or WeChat) scans."""
    now = time.time()
    _prune_qr_sessions(now)
    with _http_client() as http:
        r = http.get(f"{LOGIN_BASE}/api/user/qr-code/generate")
        r.raise_for_status()
        obj = r.json()
        data = obj.get("data") if isinstance(obj, dict) else None
        data = data if isinstance(data, dict) else {}
        uni_id = str(data.get("uniID") or "")
        if int(obj.get("code") or 0) != 0 or not uni_id:
            raise ValueError("无法获取 123 云盘登录二维码，请稍后重试")
        _QR_SESSIONS[uni_id] = {"ts": now, "url": str(data.get("url") or QR_DEFAULT_URL)}
    return {"token": uni_id, "qr_url": _qr_url(uni_id)}


def qr_image(token: str) -> bytes:
    """Render the login QR as SVG bytes (no Pillow needed)."""
    _valid_uni_id(token)
    try:
        import qrcode
        from qrcode.image.svg import SvgImage
    except ImportError as exc:  # pragma: no cover - dependency guard
        raise ValueError("缺少 qrcode 依赖，请先安装 qrcode") from exc
    img = qrcode.make(_qr_url(token), image_factory=SvgImage, box_size=10, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue()


def _extract_login_token(data: dict) -> str:
    for key in ("token", "accessToken", "access_token", "authorToken", "author_token", "loginToken"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().strip('"')
    return ""


def _qr_account(data: dict) -> str:
    for key in ("nickname", "nickName", "Nickname", "name", "userName", "username"):
        val = data.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return "我的123云盘"


def qr_poll(token: str) -> dict:
    """Poll the QR login state; once logged in, return the web token and account name."""
    _valid_uni_id(token)
    try:
        with _http_client() as http:
            r = http.get(f"{LOGIN_BASE}/api/user/qr-code/result", params={"uniID": token})
            r.raise_for_status()
            obj = r.json()
    except (httpx.HTTPError, json.JSONDecodeError) as exc:
        _qr_log(f"result transport error: {type(exc).__name__}: {str(exc)[:120]}")
        return {"state": "waiting", "message": "等待手机扫码"}
    if not isinstance(obj, dict):
        return {"state": "waiting", "message": "等待手机扫码"}
    code = int(obj.get("code") or 0)
    data = obj.get("data") if isinstance(obj.get("data"), dict) else {}
    login_status = data.get("loginStatus")
    try:
        login_status = int(login_status)
    except (TypeError, ValueError):
        login_status = -1
    _qr_log(f"result code={code} loginStatus={login_status} keys={sorted(data)}")

    if code == 200 or (code == 0 and login_status == 3 and _extract_login_token(data)):
        login_token = _extract_login_token(data)
        if not login_token:
            return {"state": "waiting", "message": "已确认登录，正在获取登录凭证..."}
        _QR_SESSIONS.pop(token, None)
        return {
            "state": "confirmed",
            "token": login_token,
            "account": _qr_account(data),
            "user_id": str(data.get("uid") or data.get("UID") or data.get("passportId") or ""),
        }
    if code in (401, 403):
        return {"state": "expired", "message": "二维码已过期，请点击刷新"}
    if code != 0:
        # 123 云盘 uses code 200 for a successful login; anything else non-zero reports the state
        # in ``message``. Keep polling on unknown/transient codes.
        msg = str(obj.get("message") or "")
        if "过期" in msg or "invalid" in msg.lower() or "expire" in msg.lower():
            return {"state": "expired", "message": "二维码已过期，请点击刷新"}
        return {"state": "waiting", "message": msg or "等待手机扫码"}
    if login_status == 0:
        return {"state": "waiting", "message": "打开手机 123 云盘 App 扫一扫"}
    if login_status == 1:
        return {"state": "waiting", "message": "已扫码，请在手机上确认登录"}
    if login_status == 2:
        _QR_SESSIONS.pop(token, None)
        return {"state": "cancelled", "message": "已取消登录，请点击刷新二维码"}
    if login_status == 3:
        return {"state": "waiting", "message": "已确认登录，正在获取登录凭证..."}
    if login_status == 4:
        _QR_SESSIONS.pop(token, None)
        return {"state": "expired", "message": "二维码已过期，请点击刷新"}
    return {"state": "waiting", "message": "等待手机扫码"}


# ── Drive adapter ────────────────────────────────────────────────────────────


def _as_int(value):
    """123 ids are integers; keep them numeric when they look like one (the API wants numbers)."""
    text = str(value or "").strip()
    if text.isdigit():
        return int(text)
    return text


class P123Direct:
    """Native 123 云盘 adapter implementing prepare / submit / status / media_files / ls / user_info."""

    PAGE_SIZE = 100

    def __init__(self, config: dict, http: httpx.Client | None = None):
        self.config = dict(config or {})
        self.token = str(self.config.get("token") or "").strip()
        if not self.token:
            raise ValueError("尚未扫码登录 123 云盘")
        self.http = http or _http_client(self.token)
        self._own_http = http is None
        self._bases = list(self.config.get("bases") or API_BASES)
        self._fid_cache: dict[str, str] = {"/": "0"}
        self._task_ids: dict[str, str] = {}
        self._root_fids: dict[str, str] = {}

    def close(self):
        if self._own_http:
            self.http.close()

    # ── transport ────────────────────────────────────────────────────────────

    def _do_request(
        self,
        base: str,
        method: str,
        path: str,
        query: dict | None,
        body: dict | None,
        timeout: httpx.Timeout | None,
    ) -> dict:
        url = f"{base}{path}"
        params = {k: str(v) for k, v in (query or {}).items()} or None
        extra: dict = {}
        if timeout is not None:
            extra["timeout"] = timeout
        try:
            if method == "GET":
                r = self.http.request("GET", url, params=params, **extra)
            else:
                r = self.http.request("POST", url, params=params, json=body or {}, **extra)
        except httpx.TransportError as exc:
            raise _TransportFailure(str(exc)) from exc
        if r.status_code in (404, 405):
            raise _HostFallback(f"HTTP {r.status_code}")
        if r.status_code in (401, 403):
            raise P123AuthError("123 云盘登录态已过期，请重新扫码绑定")
        try:
            obj = r.json()
        except (json.JSONDecodeError, ValueError):
            text = r.text[:400].lower()
            if any(h in text for h in ("login", "passport", "user.123pan", "登录")):
                raise P123AuthError("123 云盘登录态已过期，请重新扫码绑定") from None
            raise ValueError("123 云盘接口返回了非 JSON 内容") from None
        if not isinstance(obj, dict):
            raise ValueError("123 云盘接口返回格式异常")
        # HTTP-level code 401 is also used with status 200 by this API.
        code = obj.get("code")
        if code is not None and str(code).isdigit() and int(code) in (401, 403):
            raise P123AuthError("123 云盘登录态已过期，请重新扫码绑定")
        return obj

    def _request(
        self,
        method: str,
        path: str,
        query: dict | None = None,
        body: dict | None = None,
        action: str = "请求 123 云盘接口",
        timeout: httpx.Timeout | None = None,
        retries: int = 0,
        fallback: bool = True,
        uncertain: bool = False,
    ) -> dict:
        """Call an API path, falling back across hosts on failure.

        ``retries`` repeats the *same* host after a transport hiccup and is only for idempotent
        calls. ``fallback=False`` forbids switching hosts after a transport failure (the first host
        may have accepted the request before the read timed out); ``uncertain=True`` turns that
        case into :class:`P123SubmitUncertain`.
        """
        last_exc: Exception | None = None
        for base in list(self._bases):
            attempt = 0
            obj = None
            while True:
                try:
                    obj = self._do_request(base, method, path, query, body, timeout)
                    break
                except _TransportFailure as exc:
                    last_exc = exc
                    if attempt < retries:
                        attempt += 1
                        time.sleep(0.6 * attempt)
                        continue
                    break
                except _HostFallback as exc:
                    last_exc = exc
                    break
            if obj is None:
                if fallback:
                    continue
                break
            if self._bases[0] != base:
                self._bases.remove(base)
                self._bases.insert(0, base)
            return self._check(obj, action)
        if uncertain and isinstance(last_exc, _TransportFailure):
            raise P123SubmitUncertain(f"{action}超时，结果待核对（{last_exc}）")
        raise ValueError(f"{action}失败：123 云盘接口不可达（{last_exc}）")

    @staticmethod
    def _data(obj: dict) -> dict:
        data = obj.get("data")
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _check(obj: dict, action: str) -> dict:
        code = obj.get("code")
        if code is None:
            return obj
        try:
            ival = int(code)
        except (TypeError, ValueError):
            return obj
        if ival == 0:
            return obj
        if ival in _AUTH_CODES:
            raise P123AuthError("123 云盘登录态已过期，请重新扫码绑定")
        message = str(obj.get("message") or obj.get("msg") or "").strip()
        if ival == 429 or "频繁" in message:
            raise ValueError(f"{action}失败：请求过于频繁，请稍后再试")
        raise ValueError(f"{action}失败：{message or f'错误码 {ival}'}")

    # ── account ──────────────────────────────────────────────────────────────

    @staticmethod
    def _space_numbers(data: dict) -> tuple[int, int]:
        """Return (used, total) bytes from whatever space fields /user/info carries."""
        def find(d: dict) -> tuple[int, int]:
            used = total = 0
            for key, val in d.items():
                low = str(key).lower()
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    continue
                if "space" not in low and "capacity" not in low:
                    continue
                if any(w in low for w in ("used", "remain")):
                    used = max(used, int(val))
                elif any(w in low for w in ("permanent", "total", "all", "cap", "size")):
                    total = max(total, int(val))
            return used, total

        used, total = find(data)
        if total or used:
            return used, total
        # Fall back to a nested SpaceInfo-like dict if present.
        for val in data.values():
            if isinstance(val, dict):
                u, t = find(val)
                if u or t:
                    return u, t
        return 0, 0

    def user_info(self) -> dict:
        obj = self._request("GET", "/user/info", action="读取 123 云盘账号信息")
        data = self._data(obj)
        account = str(
            data.get("Nickname")
            or data.get("nickname")
            or data.get("NickName")
            or self.config.get("account")
            or "我的123云盘"
        )
        uid = str(data.get("UID") or data.get("uid") or data.get("Passport") or self.config.get("uid") or "")
        remain = ""
        try:
            used, total = self._space_numbers(data)
            if total:
                remain = f"{max(total - used, 0) / 1024 ** 3:.1f} GB"
        except Exception:
            remain = ""
        return {"ok": True, "account": account, "uid": uid, "space_remain": remain}

    # ── directories ──────────────────────────────────────────────────────────

    def _list_by_fid(self, fid: str, limit: int = PAGE_SIZE, max_pages: int = 50) -> list[dict]:
        rows: list[dict] = []
        cursor = "0"
        page = 1
        while page <= max_pages:
            obj = self._request(
                "GET",
                "/file/list/new",
                query={
                    "driveId": 0,
                    "limit": limit,
                    "next": cursor,
                    "orderBy": "update_time",
                    "orderDirection": "desc",
                    "parentFileId": fid,
                    "trashed": "false",
                    "SearchData": "",
                    "Page": page,
                    "OnlyLookAbnormalFile": 0,
                    "event": "homeListFile",
                    "operateType": 1,
                    "inDirectSpace": "false",
                    "fileCategory": 0,
                    "isSearchOrder": "false",
                },
                action="读取 123 云盘目录",
            )
            data = self._data(obj)
            batch = [x for x in (data.get("InfoList") or []) if isinstance(x, dict)]
            rows.extend(batch)
            cursor = str(data.get("Next", "-1"))
            total = 0
            try:
                total = int(data.get("Total") or 0)
            except (TypeError, ValueError):
                total = 0
            if cursor in ("-1", "", "0") or (total and len(rows) >= total) or not batch:
                break
            if len(batch) < limit and not total:
                break
            page += 1
        return rows

    @staticmethod
    def _entry_is_dir(entry: dict) -> bool:
        try:
            return int(entry.get("Type") or 0) == 1
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _entry_size(entry: dict) -> int:
        for key in ("Size", "size"):
            try:
                return int(entry.get(key) or 0)
            except (TypeError, ValueError):
                continue
        return 0

    @staticmethod
    def _entry_name(entry: dict) -> str:
        return str(entry.get("FileName") or entry.get("fileName") or "")

    @staticmethod
    def _entry_fid(entry: dict) -> str:
        return str(entry.get("FileId") or entry.get("fileId") or "")

    def _resolve_fid(self, path: str, create: bool = False) -> str:
        norm = normalize_cloud_path(path or "/", default="/")
        if norm in self._fid_cache:
            return self._fid_cache[norm]
        fid = "0"
        cur_path = ""
        for part in [p for p in norm.split("/") if p]:
            cur_path = cur_path + "/" + part
            if cur_path in self._fid_cache:
                fid = self._fid_cache[cur_path]
                continue
            found = ""
            for entry in self._list_by_fid(fid):
                if self._entry_is_dir(entry) and self._entry_name(entry) == part:
                    found = self._entry_fid(entry)
                    break
            if not found:
                if not create:
                    raise ValueError(f"123 云盘中找不到目录 {cur_path}")
                obj = self._request(
                    "POST",
                    "/file/upload_request",
                    body={
                        "driveId": 0,
                        "etag": "",
                        "fileName": part,
                        "parentFileId": _as_int(fid),
                        "size": 0,
                        "type": 1,
                        "duplicate": 2,
                        "RequestSource": None,
                    },
                    action="创建 123 云盘目录",
                )
                info = self._data(obj).get("Info")
                info = info if isinstance(info, dict) else {}
                found = str(info.get("FileId") or self._data(obj).get("FileId") or "")
                if not found or found == "0":
                    # Listing may be eventually consistent; re-list before giving up.
                    for entry in self._list_by_fid(fid):
                        if self._entry_is_dir(entry) and self._entry_name(entry) == part:
                            found = self._entry_fid(entry)
                            break
                if not found or found == "0":
                    raise ValueError(f"无法在 123 云盘创建目录 {cur_path}")
            fid = found
            self._fid_cache[cur_path] = fid
        return fid

    def ls(self, path: str = "/", only_dirs: bool = False) -> list[dict]:
        norm = normalize_cloud_path(path or "/", default="/")
        fid = self._resolve_fid(norm, create=False)
        out = []
        for entry in self._list_by_fid(fid):
            name = self._entry_name(entry)
            if not name:
                continue
            is_dir = self._entry_is_dir(entry)
            if only_dirs and not is_dir:
                continue
            full = (norm.rstrip("/") + "/" + name) if norm != "/" else ("/" + name)
            item = {
                "name": name,
                "path": full,
                "is_dir": is_dir,
                "size": self._entry_size(entry),
            }
            if is_dir:
                item["cid"] = self._entry_fid(entry)
                if item["cid"]:
                    self._fid_cache[full] = item["cid"]
            out.append(item)
        return out

    def ls_dirs(self, path: str = "/") -> list[dict]:
        return self.ls(path, only_dirs=True)

    def prepare(self, folder: str) -> str:
        return self._resolve_fid(normalize_cloud_path(folder, default="/"), create=True)

    # ── offline download ─────────────────────────────────────────────────────

    @staticmethod
    def _clean_title(folder: str) -> str:
        base = posixpath.basename((folder or "").rstrip("/"))
        return re.sub(r"\s*\[[0-9a-fA-F]{8}\]$", "", base).strip()

    @staticmethod
    def _resolve_files(first: dict) -> list[dict]:
        files = first.get("files")
        return [f for f in files if isinstance(f, dict)] if isinstance(files, list) else []

    def _resolve_offline(self, magnet: str) -> dict:
        obj = self._request(
            "POST",
            "/v2/offline_download/task/resolve",
            body={"urls": magnet},
            action="解析 123 云盘离线资源",
            timeout=OFFLINE_TIMEOUT,
            retries=1,
        )
        data = self._data(obj)
        items = data.get("list") if isinstance(data.get("list"), list) else []
        first = items[0] if items and isinstance(items[0], dict) else {}
        if not first:
            raise ValueError("解析 123 云盘离线资源失败：无解析结果")
        result = first.get("result")
        try:
            ok = int(result or 0) == 0
        except (TypeError, ValueError):
            ok = False
        if not ok:
            try:
                err_code = int(first.get("err_code") or 0)
            except (TypeError, ValueError):
                err_code = 0
            hint = (
                _OFFLINE_RESOLVE_ERRORS.get(err_code)
                or str(first.get("err_msg") or "").strip()
                or (f"错误码 {err_code}" if err_code else "无法解析该资源")
            )
            raise ValueError(f"解析 123 云盘离线资源失败：{hint}")
        resource_id = str(first.get("id") or "")
        files = self._resolve_files(first)
        if not resource_id or not files:
            raise ValueError("123 云盘未能解析出可下载的文件")
        return {"resource_id": resource_id, "files": files, "name": str(first.get("name") or "")}

    @staticmethod
    def _select_file_ids(files: list[dict]) -> list:
        """Pick the torrent's real payload files (media first, everything if nothing matches)."""
        media, every = [], []
        for f in files:
            fid = str(f.get("id") or "")
            if not fid or fid == "0":
                continue
            every.append(_as_int(fid))
            ext = posixpath.splitext(str(f.get("name") or ""))[1].lower()
            if ext in MEDIA_EXTS:
                media.append(_as_int(fid))
        return media or every

    def submit(self, magnet: str, folder: str) -> str:
        """Resolve + submit an offline task; returns the provider task id."""
        canonical_magnet, info_hash = normalize_magnet(magnet)
        norm_folder = normalize_cloud_path(folder, default="/")
        title = self._clean_title(norm_folder)
        upload_dir = self._resolve_fid(norm_folder, create=True)

        parsed = self._resolve_offline(canonical_magnet)
        file_ids = self._select_file_ids(parsed["files"])
        if not file_ids:
            raise ValueError("123 云盘解析结果缺少文件编号")

        obj = self._request(
            "POST",
            "/v2/offline_download/task/submit",
            body={
                "resource_list": [
                    {
                        "resource_id": _as_int(parsed["resource_id"]),
                        "select_file_id": file_ids,
                    }
                ],
                "upload_dir": _as_int(upload_dir),
            },
            action="提交 123 云盘离线任务",
            timeout=OFFLINE_TIMEOUT,
            fallback=False,
            uncertain=True,
        )
        data = self._data(obj)
        task_list = data.get("task_list") if isinstance(data.get("task_list"), list) else []
        first = task_list[0] if task_list and isinstance(task_list[0], dict) else {}
        if not first and data.get("task_id"):
            first = data  # flat response shape
        try:
            ok = int(first.get("result") or 0) == 0
        except (TypeError, ValueError):
            ok = False
        if not ok:
            try:
                err_code = int(first.get("err_code") or 0)
            except (TypeError, ValueError):
                err_code = 0
            hint = (
                _OFFLINE_SUBMIT_ERRORS.get(err_code)
                or str(first.get("err_msg") or "").strip()
                or (f"错误码 {err_code}" if err_code else "提交未成功")
            )
            raise ValueError(f"提交 123 云盘离线任务失败：{hint}")
        task_id = str(first.get("task_id") or "")
        if not task_id:
            raise ValueError("123 云盘未返回离线任务编号")
        if info_hash:
            self._task_ids[info_hash] = task_id
            self._root_fids[info_hash] = upload_dir
        return task_id

    def _find_task(self, task_id: str, max_pages: int = 5) -> dict | None:
        if not task_id:
            return None
        page = 1
        while page <= max_pages:
            obj = self._request(
                "POST",
                "/offline_download/task/list",
                body={
                    "current_page": page,
                    "page_size": self.PAGE_SIZE,
                    "status_arr": [0, 1, 2, 3],
                },
                action="查询 123 云盘离线进度",
                retries=1,
            )
            data = self._data(obj)
            rows = data.get("list") if isinstance(data.get("list"), list) else []
            for row in rows:
                if isinstance(row, dict) and str(row.get("task_id") or "") == task_id:
                    return row
            total = 0
            try:
                total = int(data.get("total") or 0)
            except (TypeError, ValueError):
                total = 0
            if not rows or (total and page * self.PAGE_SIZE >= total):
                break
            page += 1
        return None

    def status(self, info_hash: str, folder: str = "", remote_id: str = "") -> dict:
        key = (info_hash or "").lower()
        task_id = remote_id or self._task_ids.get(key, "")
        if task_id:
            task = self._find_task(task_id)
            if task:
                try:
                    st = int(task.get("status") or 0)
                except (TypeError, ValueError):
                    st = 0
                try:
                    pct = float(task.get("progress") or 0)
                except (TypeError, ValueError):
                    pct = 0.0
                pct = max(0.0, min(100.0, pct))
                if st == 2:
                    return {
                        "status": "finished",
                        "progress": 100.0,
                        "file_id": self._root_fids.get(key, ""),
                        "task_id": task_id,
                    }
                if st == 1:
                    return {"status": "error", "progress": pct, "task_id": task_id}
                if st == 0:
                    return {"status": "pending", "progress": pct, "task_id": task_id}
                return {"status": "downloading", "progress": pct, "task_id": task_id}
        if folder and self.media_files(folder):
            return {"status": "finished", "progress": 100.0}
        return {"status": "unknown", "progress": 0.0}

    # ── media verification ───────────────────────────────────────────────────

    def media_files_by_cid(self, fid: str, prefix: str = "") -> list[str]:
        """Walk a directory by fid. Named for drop-in compatibility with the Quark/115 adapters."""
        if not fid or fid == "0":
            return []
        found: list[str] = []

        def walk(cur_fid: str, rel_prefix: str, depth: int):
            if depth > 5:
                return
            try:
                rows = self._list_by_fid(cur_fid, max_pages=5)
            except P123AuthError:
                raise
            except Exception:
                return
            for entry in rows:
                name = self._entry_name(entry)
                if not name:
                    continue
                full = f"{rel_prefix}/{name}" if rel_prefix else name
                if self._entry_is_dir(entry):
                    walk(self._entry_fid(entry), full, depth + 1)
                else:
                    ext = posixpath.splitext(name)[1].lower()
                    if ext in MEDIA_EXTS and self._entry_size(entry) > 0:
                        found.append(full)

        walk(str(fid), prefix.rstrip("/"), 0)
        return found

    def media_files(self, folder: str) -> list[str]:
        found: list[str] = []

        def walk(path: str, depth: int):
            if depth > 5:
                return
            try:
                items = self.ls(path)
            except P123AuthError:
                raise
            except Exception:
                return
            for item in items:
                if item["is_dir"]:
                    walk(item["path"], depth + 1)
                else:
                    ext = posixpath.splitext(item["name"])[1].lower()
                    if ext in MEDIA_EXTS and int(item.get("size") or 0) > 0:
                        found.append(item["path"])

        walk(normalize_cloud_path(folder, default="/"), 0)
        return found
