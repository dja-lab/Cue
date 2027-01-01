"""Direct Quark (夸克网盘) adapter with native QR login, folder browsing, and cloud offline magnet submission.

Mirrors the ``p115`` downloader contract (prepare / submit / status / media_files / ls / user_info)
so the engine can treat both drives interchangeably.

Two things differ from 115 and drive the design here:

* Offline requests are masked with Quark's "wg" scheme: a 2-byte big-endian secureNo prefix
  followed by AES-128-CBC(PKCS7) ciphertext, base64 encoded, sent with ``X-U-Content-Encoding: wg``.
  Responses carrying the same header are encrypted the same way.
* Progress is observed by ``task_id``, not by info_hash. The engine therefore persists the id
  returned by :meth:`QuarkDirect.submit` as the task's ``remote_id``.
"""

from __future__ import annotations

import base64
import copy
import io
import json
import os
import posixpath
import re
import time
import uuid
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .connectors import _TLS_CTX, _classify_resolved_ip, _discover_system_http_proxy
from .core import normalize_cloud_path, normalize_magnet
from .p115 import MEDIA_EXTS


class QuarkAuthError(ValueError):
    """Raised when the Quark cookie/session is invalid, expired, or redirected to a login page."""


class QuarkTaskMissingError(ValueError):
    """Raised when the provider no longer knows the offline task id we stored."""


class QuarkSubmitUncertain(RuntimeError):
    """Raised when an offline submit timed out mid-flight: Quark may or may not have accepted it.

    Deliberately *not* a ValueError: the engine treats non-user errors as ``needs_review`` and
    reconciles from the target folder, instead of showing a hard failure the user would retry
    (which would create the same task twice).
    """


class _HostFallback(Exception):
    """Internal: the current API host is unusable, try the next one."""


class _TransportFailure(_HostFallback):
    """Internal: the current API host timed out or dropped the connection."""


# ── Hosts / headers ──────────────────────────────────────────────────────────

DRIVE_BASES = (
    "https://drive-pc.quark.cn/1/clouddrive",
    "https://drive.quark.cn/1/clouddrive",
)
PAN_DOMAIN = "https://pan.quark.cn"
UOP_DOMAIN = "https://uop.quark.cn"
QR_BASE = "https://su.quark.cn/4_eMHBJ"
QR_CLIENT_ID = "532"
QR_SESSION_TTL = 600.0

# The desktop client UA: the offline endpoints are part of that client's API surface.
CLIENT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 "
    "Safari/537.36 Channel/pckk_other_ch"
)
WEB_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/139.0.0.0 Safari/537.36"
)

BASE_QUERY = {"pr": "ucpro", "fr": "pc"}

# ── wg ("secure") request masking ────────────────────────────────────────────

WG_DEFAULT_SECURE_NO = 14100
# Per-secureNo 16-byte data keys. 14100 is the production value used by the client;
# both the AES key and the IV are the same 16 bytes.
WG_DATA_KEYS: dict[int, bytes] = {14100: b"e21247a68938d36f"}

API_VERSION_OFFLINE = "2"
PARSE_MODE_NORMAL = 0

# ── Error classification ─────────────────────────────────────────────────────

_AUTH_CODES = {31001, 31004, 43004, 401}
_AUTH_HINTS = ("登录", "未登录", "login", "unauthorized", "会话已过期")

_CODE_MESSAGES = {
    32005: "夸克离线下载配额不足（普通用户几乎无额度，需超级会员）",
    32006: "夸克离线下载配额不足（普通用户几乎无额度，需超级会员）",
    32018: "夸克离线下载配额不足（普通用户几乎无额度，需超级会员）",
    32022: "夸克离线下载配额不足（普通用户几乎无额度，需超级会员）",
    25005: "夸克无法解析该资源",
    14014: "夸克禁止下载该资源",
    14016: "夸克禁止下载该资源",
    22001: "夸克禁止下载该资源",
    32003: "夸克网盘剩余空间不足",
    32004: "文件体积超出夸克离线下载限制",
    25003: "文件体积超出夸克离线下载限制",
    25004: "文件体积超出夸克离线下载限制",
    32007: "该资源已在夸克离线队列中",
    14013: "夸克离线任务不存在或已失效",
    15000: "夸克离线服务暂时不可用，请稍后重试",
    31007: "夸克加密参数已变更（wg secureNo 需更新）",
}
_TASK_MISSING_CODE = 14013


def _http_client(cookie: str = "", host_hint: str = "drive-pc.quark.cn", ua: str = CLIENT_UA) -> httpx.Client:
    headers = {
        "User-Agent": ua,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Origin": PAN_DOMAIN,
        "Referer": f"{PAN_DOMAIN}/list",
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }
    if cookie:
        headers["Cookie"] = cookie
    proxy_url = ""
    if _classify_resolved_ip(host_hint) == "fake_ip":
        proxy_url = _discover_system_http_proxy(allow_port_probe=True)
    return httpx.Client(
        verify=_TLS_CTX,
        timeout=httpx.Timeout(30.0, connect=8.0),
        follow_redirects=True,
        trust_env=False,
        proxy=proxy_url or None,
        headers=headers,
    )


# Server-side magnet parsing / task creation is much slower than a plain API read, and a read
# timeout here aborts a submission that Quark may well have accepted. Give those calls room.
OFFLINE_TIMEOUT = httpx.Timeout(90.0, connect=8.0)


# ── wg crypto ────────────────────────────────────────────────────────────────


def _pkcs7_pad(data: bytes, block_size: int) -> bytes:
    pad = block_size - len(data) % block_size
    return data + bytes([pad]) * pad


def _pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("wg 明文长度不是分组长度的整数倍")
    pad = data[-1]
    if pad == 0 or pad > block_size or pad > len(data):
        raise ValueError("wg 明文填充无效")
    if any(b != pad for b in data[len(data) - pad:]):
        raise ValueError("wg 明文填充无效")
    return data[: len(data) - pad]


def _wg_key(secure_no: int, overrides: dict | None = None) -> bytes:
    if overrides:
        raw = overrides.get(secure_no) or overrides.get(str(secure_no))
        if raw:
            key = raw.encode() if isinstance(raw, str) else bytes(raw)
            if len(key) == 16:
                return key
            raise ValueError(f"wg 密钥覆盖值长度必须为 16 字节（secureNo={secure_no}）")
    key = WG_DATA_KEYS.get(secure_no)
    if not key:
        raise ValueError(f"缺少 secureNo={secure_no} 的 wg 数据密钥，请在配置中提供 wg_keys")
    return key


def _aes_cbc(key: bytes, data: bytes, encrypt: bool) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(key))
    ctx = cipher.encryptor() if encrypt else cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def wg_encrypt(plain: bytes, secure_no: int = WG_DEFAULT_SECURE_NO, overrides: dict | None = None) -> str:
    """Mask a JSON payload the way the Quark client does; returns the base64 body to send."""
    key = _wg_key(secure_no, overrides)
    body = _aes_cbc(key, _pkcs7_pad(plain, 16), encrypt=True)
    return base64.b64encode(secure_no.to_bytes(2, "big") + body).decode()


def wg_decrypt(cipher_b64: str, overrides: dict | None = None) -> bytes:
    """Reverse :func:`wg_encrypt` for a wg-marked response body."""
    raw = base64.b64decode(cipher_b64.strip())
    if len(raw) < 2 + 16:
        raise ValueError("wg 响应过短")
    secure_no = int.from_bytes(raw[:2], "big")
    key = _wg_key(secure_no, overrides)
    body = raw[2:]
    if len(body) % 16 != 0:
        raise ValueError("wg 响应不是分组对齐的")
    return _pkcs7_unpad(_aes_cbc(key, body, encrypt=False), 16)


def _is_wg_response(headers) -> bool:
    for key in ("X-U-Content-Encoding", "Content-Encoding"):
        if str(headers.get(key) or "").strip().lower() == "wg":
            return True
    return False


# ── QR login ─────────────────────────────────────────────────────────────────

_QR_SESSIONS: dict[str, dict] = {}
QR_TICKET_MAX_ATTEMPTS = 5


def _qr_log(msg: str) -> None:
    print(f"[quark-qr] {msg}", flush=True)


def _prune_qr_sessions(now: float) -> None:
    for tok in [t for t, v in _QR_SESSIONS.items() if now - v.get("ts", 0) > QR_SESSION_TTL]:
        _QR_SESSIONS.pop(tok, None)


def _collect_qr_cookies(session: dict, response: httpx.Response) -> None:
    """Fold Set-Cookie headers into a plain name->value map.

    We cannot rely on httpx's cookie jar here: Quark sets the same ``_UP_*`` cookie name under
    both ``uop.quark.cn`` and ``.quark.cn``, and iterating a jar with duplicate names raises
    ``httpx.CookieConflict`` (which used to blow up right after a successful phone confirmation).
    """
    jar = session.setdefault("cookies", {})
    for raw in response.headers.get_list("set-cookie"):
        head = raw.split(";", 1)[0]
        if "=" not in head:
            continue
        name, value = head.split("=", 1)
        name = name.strip()
        if name:
            jar[name] = value.strip()


def _qr_cookie_header(session: dict) -> dict:
    jar = session.get("cookies") or {}
    if not jar:
        return {}
    return {"Cookie": "; ".join(f"{name}={value}" for name, value in jar.items())}


def _qr_url(token: str) -> str:
    return QR_BASE + "?" + urlencode(
        {
            "token": token,
            "client_id": QR_CLIENT_ID,
            "ssb": "weblogin",
            "uc_param_str": "",
            "uc_biz_str": "S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1|OPT:BACK_BTN_STYLE@0",
        }
    )


def _valid_token(token: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{8,256}", token or ""):
        raise ValueError("无效的二维码标识")
    return token


def qr_start() -> dict:
    """Fetch a QR login token and the URL the Quark app scans."""
    now = time.time()
    _prune_qr_sessions(now)
    with _http_client(ua=WEB_UA) as http:
        r = http.get(
            f"{UOP_DOMAIN}/cas/ajax/getTokenForQrcodeLogin",
            params={"client_id": QR_CLIENT_ID, "v": "1.2", "request_id": uuid.uuid4().hex},
        )
        r.raise_for_status()
        obj = r.json()
        token = str(((obj.get("data") or {}).get("members") or {}).get("token") or "")
        if int(obj.get("status") or 0) != 2000000 or not token:
            raise ValueError("无法获取夸克登录二维码，请稍后重试")
        session: dict = {"ts": now, "cookies": {}}
        _collect_qr_cookies(session, r)
        _QR_SESSIONS[token] = session
    return {"token": token, "qr_url": _qr_url(token)}


def qr_image(token: str) -> bytes:
    """Render the login QR as SVG bytes (no Pillow needed)."""
    _valid_token(token)
    try:
        import qrcode
        from qrcode.image.svg import SvgImage
    except ImportError as exc:  # pragma: no cover - dependency guard
        raise ValueError("缺少 qrcode 依赖，请先安装 qrcode") from exc
    img = qrcode.make(_qr_url(token), image_factory=SvgImage, box_size=10, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue()


def _collect_quark_cookies(http: httpx.Client) -> dict:
    """Cookies set for any quark.cn host across a client's response chain, as name -> value."""
    jar: dict[str, str] = {}
    for cookie in http.cookies.jar:
        domain = (cookie.domain or "").lstrip(".").lower()
        if domain == "quark.cn" or domain.endswith(".quark.cn"):
            jar[cookie.name] = cookie.value
    return jar


def _exchange_ticket(ticket: str) -> dict | None:
    """Trade a service_ticket for pan.quark.cn cookies on a *clean* cookie jar.

    Mirrors the reference client (qrypt): the exchange is sent without the uop login cookies and
    only the cookies that pan.quark.cn itself sets count. The JSON body is informational only —
    the login is proven by the cookies landing in the jar, so a body shape change (or a
    ``{"success": false}`` envelope) no longer breaks the login.
    """
    for attempt in range(2):
        try:
            with _http_client(ua=WEB_UA) as http:
                info_r = http.get(
                    f"{PAN_DOMAIN}/account/info",
                    params={"st": ticket, "lw": "scan"},
                    headers={
                        "Accept": "application/json, text/plain, */*",
                        "Accept-Language": "zh-CN,zh;q=0.9",
                    },
                )
                jar = _collect_quark_cookies(http)
                body_text = info_r.text
                body_head = body_text[:240]
                status_code = info_r.status_code
                history = [h.status_code for h in info_r.history]
                set_cookies = [c.split("=", 1)[0] for c in info_r.headers.get_list("set-cookie")]
            _qr_log(
                f"account/info http={status_code} history={history} "
                f"set-cookie={set_cookies} jar={sorted(jar)} body={body_head!r}"
            )
            if not 200 <= status_code < 300:
                raise httpx.HTTPStatusError(
                    f"HTTP {status_code}", request=info_r.request, response=info_r
                )
            try:
                info = json.loads(body_text) if body_text.strip() else {}
            except json.JSONDecodeError:
                info = {}
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            _qr_log(f"account/info error: {type(exc).__name__}: {str(exc)[:160]}")
            if attempt == 0:
                time.sleep(0.4)
                continue
            return None
        if not jar:
            _qr_log("account/info returned no quark cookies")
            if attempt == 0:
                time.sleep(0.4)
                continue
            return None
        cookie_str = "; ".join(f"{name}={jar[name]}" for name in sorted(jar))
        data = info.get("data") if isinstance(info, dict) else {}
        data = data if isinstance(data, dict) else {}
        return {
            "cookie": cookie_str,
            "account": str(data.get("nick_name") or data.get("nickname") or "我的夸克"),
            "user_id": str(jar.get("__uid") or data.get("user_id") or ""),
        }
    return None


def qr_poll(token: str) -> dict:
    """Poll the QR login state; on confirmation exchange the ticket for a cookie."""
    _valid_token(token)
    now = time.time()
    session = _QR_SESSIONS.get(token)
    if session is None:
        session = {"ts": now, "cookies": {}}
        _QR_SESSIONS[token] = session
    with _http_client(ua=WEB_UA) as http:
        try:
            r = http.get(
                f"{UOP_DOMAIN}/cas/ajax/getServiceTicketByQrcodeToken",
                params={
                    "client_id": QR_CLIENT_ID,
                    "v": "1.2",
                    "token": token,
                    "request_id": uuid.uuid4().hex,
                },
                headers=_qr_cookie_header(session) or None,
            )
            r.raise_for_status()
            obj = r.json()
        except (httpx.HTTPError, json.JSONDecodeError):
            return {"state": "waiting", "message": "等待手机扫码"}
        _collect_qr_cookies(session, r)

        status = int(obj.get("status") or 0)
        _qr_log(f"uop status={status} ticket={'yes' if session.get('ticket') else 'no'}")
        ticket = str(session.get("ticket") or "")
        if status == 2000000:
            fresh = str(((obj.get("data") or {}).get("members") or {}).get("service_ticket") or "")
            if fresh:
                ticket = fresh
                session["ticket"] = ticket
        elif status == 50004002:
            # The token is consumed once the phone confirms. If a ticket was already captured,
            # keep finishing the login instead of showing "expired".
            if not ticket:
                _QR_SESSIONS.pop(token, None)
                return {"state": "expired", "message": "二维码已过期，请点击刷新"}
        else:
            return {
                "state": "waiting",
                "message": "打开夸克 App 扫一扫" if status == 50004001 else "等待手机确认",
            }

        if not ticket:
            return {"state": "waiting", "message": "等待确认"}

        exchanged = _exchange_ticket(ticket)
        if not exchanged:
            attempts = int(session.get("attempts") or 0) + 1
            session["attempts"] = attempts
            if attempts >= QR_TICKET_MAX_ATTEMPTS:
                _QR_SESSIONS.pop(token, None)
                return {"state": "expired", "message": "未能取得夸克登录凭证，请点击刷新重试"}
            return {"state": "waiting", "message": "已确认登录，正在获取登录凭证..."}

        _QR_SESSIONS.pop(token, None)
        return {"state": "confirmed", **exchanged}


# ── Drive adapter ────────────────────────────────────────────────────────────


def _env_wg_keys() -> dict:
    """Optional ``CUE_QUARK_WG_KEYS='{"14100": "..."}'`` override for rotated data keys."""
    raw = (os.environ.get("CUE_QUARK_WG_KEYS") or "").strip()
    if not raw:
        return {}
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    if not isinstance(obj, dict):
        return {}
    out = {}
    for k, v in obj.items():
        try:
            out[int(k)] = str(v)
        except (TypeError, ValueError):
            continue
    return out


class QuarkDirect:
    """Native Quark adapter implementing prepare / submit / status / media_files / ls / user_info."""

    def __init__(self, config: dict, http: httpx.Client | None = None):
        self.config = dict(config or {})
        self.cookie = str(self.config.get("cookie") or "").strip()
        if not self.cookie:
            raise ValueError("尚未扫码登录夸克网盘")
        self.http = http or _http_client(self.cookie)
        self._own_http = http is None
        self._bases = list(self.config.get("bases") or DRIVE_BASES)
        self._wg_overrides = self.config.get("wg_keys") or _env_wg_keys()
        self._secure_no = int(
            self.config.get("secure_no") or os.environ.get("CUE_QUARK_SECURE_NO") or WG_DEFAULT_SECURE_NO
        )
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
        wg: bool,
        timeout: httpx.Timeout | None = None,
    ) -> dict:
        params = dict(BASE_QUERY)
        if query:
            params.update({k: str(v) for k, v in query.items()})
        url = f"{base}{path}?{urlencode(params)}"
        headers = {}
        content = None
        if body is not None:
            plain = json.dumps(body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json;charset=UTF-8"
            if wg:
                content = wg_encrypt(plain, self._secure_no, self._wg_overrides).encode()
                headers["X-U-Content-Encoding"] = "wg"
            else:
                content = plain
        extra = {"timeout": timeout} if timeout is not None else {}
        try:
            r = self.http.request(method, url, content=content, headers=headers, **extra)
        except httpx.TransportError as exc:
            raise _TransportFailure(str(exc)) from exc
        if r.status_code in (404, 405):
            raise _HostFallback(f"HTTP {r.status_code}")
        if r.status_code == 401:
            raise QuarkAuthError("夸克登录态已过期，请重新扫码绑定")

        raw = r.content
        if _is_wg_response(r.headers):
            try:
                raw = wg_decrypt(raw.decode("utf-8", "replace"), self._wg_overrides)
            except Exception as exc:
                raise ValueError(f"夸克加密响应解析失败：{exc}") from exc
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            text = raw[:400].decode("utf-8", "replace").lower()
            if any(h in text for h in ("login", "passport", "uop.quark.cn", "登录")):
                raise QuarkAuthError("夸克登录态已过期，请重新扫码绑定") from None
            raise ValueError("夸克接口返回了非 JSON 内容") from None
        if not isinstance(obj, dict):
            raise ValueError("夸克接口返回格式异常")
        return obj

    def _request(self, method: str, path: str, query: dict | None = None, body: dict | None = None,
                 wg: bool = False, action: str = "请求夸克接口", timeout: httpx.Timeout | None = None,
                 retries: int = 0, fallback: bool = True, uncertain: bool = False) -> dict:
        """Call an API path, falling back across hosts on failure.

        ``retries`` repeats the *same* host after a transport hiccup. Only pass it for idempotent
        calls: a timed-out submit may already have created the task, so it is never replayed.

        ``fallback=False`` forbids switching hosts after a transport failure for the same reason —
        the first host may have accepted the request before the read timed out. With ``uncertain``
        that failure is raised as :class:`QuarkSubmitUncertain` so the engine parks the task in
        ``needs_review`` and reconciles it from the folder instead of reporting a hard failure.
        """
        last_exc: Exception | None = None
        for base in list(self._bases):
            attempt = 0
            obj = None
            while True:
                try:
                    obj = self._do_request(base, method, path, query, body, wg, timeout=timeout)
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
            # Sticky: keep the host that worked at the front of the list.
            if self._bases[0] != base:
                self._bases.remove(base)
                self._bases.insert(0, base)
            return self._check(obj, action)
        if uncertain and isinstance(last_exc, _TransportFailure):
            raise QuarkSubmitUncertain(f"{action}超时，结果待核对（{last_exc}）")
        raise ValueError(f"{action}失败：夸克接口不可达（{last_exc}）")

    @staticmethod
    def _code(obj: dict) -> int:
        for key in ("code", "errno", "errcode"):
            val = obj.get(key)
            if val is not None and str(val).lstrip("-").isdigit():
                return int(val)
        return 0

    def _check(self, obj: dict, action: str) -> dict:
        code = self._code(obj)
        message = str(obj.get("message") or obj.get("msg") or "").strip()
        # An expired session can come back with a success code and a login hint in the message.
        lowered = message.lower()
        login_hint = any(h in lowered for h in _AUTH_HINTS) and "成功" not in message and "success" not in lowered
        if code in _AUTH_CODES or login_hint:
            raise QuarkAuthError("夸克登录态已过期，请重新扫码绑定")
        if code in (0, 2000000):
            return obj
        if code == _TASK_MISSING_CODE:
            raise QuarkTaskMissingError(_CODE_MESSAGES[code])
        hint = _CODE_MESSAGES.get(code) or message or f"错误码 {code}"
        raise ValueError(f"{action}失败：{hint}")

    @staticmethod
    def _data(obj: dict) -> dict:
        data = obj.get("data")
        return data if isinstance(data, dict) else {}

    # ── account ──────────────────────────────────────────────────────────────

    def user_info(self) -> dict:
        r = self.http.get(f"{PAN_DOMAIN}/account/info", params=dict(BASE_QUERY))
        if r.status_code == 401:
            raise QuarkAuthError("夸克登录态已过期，请重新扫码绑定")
        try:
            obj = r.json()
        except json.JSONDecodeError:
            raise QuarkAuthError("夸克登录态已过期，请重新扫码绑定") from None
        data = self._data(obj) if isinstance(obj, dict) else {}
        account = str(data.get("nick_name") or data.get("nickname") or self.config.get("account") or "我的夸克")
        remain = ""
        try:
            member = self._data(self._request("GET", "/member", action="读取夸克账号状态"))
            total = int(member.get("total_capacity") or 0)
            used = int(member.get("used_capacity") or 0)
            if total:
                remain = f"{max(total - used, 0) / 1024 ** 3:.1f} GB"
        except QuarkAuthError:
            raise
        except Exception:
            remain = ""
        return {
            "ok": True,
            "account": account,
            "uid": str(data.get("user_id") or self.config.get("uid") or ""),
            "space_remain": remain,
        }

    # ── directories ──────────────────────────────────────────────────────────

    def _list_by_fid(self, fid: str, size: int = 100, max_pages: int = 20) -> list[dict]:
        rows: list[dict] = []
        page = 1
        while page <= max_pages:
            obj = self._request(
                "GET",
                "/file/sort",
                query={
                    "pdir_fid": fid,
                    "_page": page,
                    "_size": size,
                    "_sort": "file_type:asc,file_name:asc",
                    "_fetch_total": 1,
                },
                action="读取夸克目录",
            )
            data = self._data(obj)
            batch = data.get("list") or []
            rows.extend(x for x in batch if isinstance(x, dict))
            total = int(((obj.get("metadata") or {}).get("_total")) or 0)
            if not batch or (total and len(rows) >= total) or len(batch) < size:
                break
            page += 1
        return rows

    @staticmethod
    def _entry_is_dir(entry: dict) -> bool:
        return not bool(entry.get("file"))

    @staticmethod
    def _entry_size(entry: dict) -> int:
        for key in ("size", "file_size"):
            try:
                return int(entry.get(key) or 0)
            except (TypeError, ValueError):
                continue
        return 0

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
            for entry in self._list_by_fid(fid, size=200):
                if self._entry_is_dir(entry) and str(entry.get("file_name") or "") == part:
                    found = str(entry.get("fid") or "")
                    break
            if not found:
                if not create:
                    raise ValueError(f"夸克中找不到目录 {cur_path}")
                obj = self._request(
                    "POST",
                    "/file",
                    body={
                        "pdir_fid": fid,
                        "file_name": part,
                        "dir_path": "",
                        "dir_init_lock": False,
                    },
                    action="创建夸克目录",
                )
                found = str(self._data(obj).get("fid") or "")
                if not found:
                    # Listing may be eventually consistent; re-list before giving up.
                    for entry in self._list_by_fid(fid, size=200):
                        if self._entry_is_dir(entry) and str(entry.get("file_name") or "") == part:
                            found = str(entry.get("fid") or "")
                            break
                if not found:
                    raise ValueError(f"无法在夸克创建目录 {cur_path}")
            fid = found
            self._fid_cache[cur_path] = fid
        return fid

    def ls(self, path: str = "/", only_dirs: bool = False) -> list[dict]:
        norm = normalize_cloud_path(path or "/", default="/")
        fid = self._resolve_fid(norm, create=False)
        out = []
        for entry in self._list_by_fid(fid, size=200):
            name = str(entry.get("file_name") or "")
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
                item["cid"] = str(entry.get("fid") or "")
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

    def _parse_offline(self, magnet: str, title: str) -> dict:
        body = {
            "url": magnet,
            "fid": "",
            "title": title,
            "parse_mode": PARSE_MODE_NORMAL,
            "cookie": "",
            "referer": "",
            "page_url": "",
            "entry": "download",
            "req_info": {"method": "", "body": "", "is_multipart": False},
            "conflict_mode": 4,
            "save_path": "",
            "auto_download": False,
            "support_v2_play": True,
        }
        for attempt in range(3):
            obj = self._request(
                "POST",
                "/offline/download/parse",
                query={"api_ver": API_VERSION_OFFLINE},
                body=body,
                wg=True,
                action="解析夸克离线资源",
                timeout=OFFLINE_TIMEOUT,
                retries=1,
            )
            data = self._data(obj)
            if not data.get("token") and not data.get("files") and obj.get("token"):
                data = obj  # flat response shape
            if data.get("finished") or data.get("token"):
                return data
            if attempt < 2:
                time.sleep(1.5)
        raise ValueError("夸克解析该资源超时，请稍后重试")

    def submit(self, magnet: str, folder: str) -> str:
        """Parse + submit an offline task; returns the provider task id."""
        canonical_magnet, info_hash = normalize_magnet(magnet)
        norm_folder = normalize_cloud_path(folder, default="/")
        title = self._clean_title(norm_folder)
        pdir_fid = self._resolve_fid(norm_folder, create=True)

        parsed = self._parse_offline(canonical_magnet, title)
        token = str(parsed.get("token") or "")
        files = [f for f in (parsed.get("files") or []) if isinstance(f, dict)]
        if not token or not files:
            raise ValueError("夸克未能解析出可下载的文件")

        selected = []
        for f in files:
            try:
                selected.append(int(f.get("file_no")))
            except (TypeError, ValueError):
                continue
        if not selected:
            raise ValueError("夸克解析结果缺少文件编号")

        obj = self._request(
            "POST",
            "/offline/download/submit",
            body={
                "token": token,
                "entry": "download",
                "parse_mode": PARSE_MODE_NORMAL,
                "pdir_fid": pdir_fid,
                "auto_select": False,
                "selected_files": selected,
                "title": str(parsed.get("title") or title),
            },
            wg=True,
            action="提交夸克离线任务",
            timeout=OFFLINE_TIMEOUT,
            fallback=False,
            uncertain=True,
        )
        data = self._data(obj)
        if not data.get("task_id") and obj.get("task_id"):
            data = obj
        task_id = str(data.get("task_id") or "")
        if not task_id:
            raise ValueError("夸克未返回离线任务编号")

        root_fid = str(data.get("fid") or data.get("dir_fid") or "")
        if info_hash:
            self._task_ids[info_hash] = task_id
            if root_fid:
                self._root_fids[info_hash] = root_fid
        return task_id

    def _task(self, task_id: str) -> dict:
        obj = self._request(
            "GET", "/task", query={"task_id": task_id}, action="查询夸克离线进度", retries=1
        )
        data = self._data(obj)
        if not data.get("task_id") and obj.get("task_id"):
            data = obj
        return data

    def status(self, info_hash: str, folder: str = "", remote_id: str = "") -> dict:
        key = (info_hash or "").lower()
        task_id = remote_id or self._task_ids.get(key, "")
        if task_id:
            try:
                task = self._task(task_id)
            except QuarkTaskMissingError:
                task = None
            if task:
                st = int(task.get("status") or 0)
                try:
                    pct = float(task.get("progress") or 0) / 10.0
                except (TypeError, ValueError):
                    pct = 0.0
                file_id = self._root_fids.get(key, "")
                if not file_id:
                    results = ((task.get("offdl_result") or {}).get("list")) or []
                    if results and isinstance(results[0], dict):
                        file_id = str(results[0].get("pdir_fid") or "")
                if st == 2:
                    return {"status": "finished", "progress": 100.0, "file_id": file_id, "task_id": task_id}
                if st in (3, 4):
                    return {"status": "error", "progress": pct, "task_id": task_id}
                if st == 0:
                    return {"status": "pending", "progress": pct, "task_id": task_id}
                return {"status": "downloading", "progress": pct, "task_id": task_id}
        if folder and self.media_files(folder):
            return {"status": "finished", "progress": 100.0}
        return {"status": "unknown", "progress": 0.0}

    # ── media verification ───────────────────────────────────────────────────

    def media_files_by_cid(self, fid: str, prefix: str = "") -> list[str]:
        """Walk a directory by fid. Named for drop-in compatibility with the 115 adapter."""
        if not fid or fid == "0":
            return []
        found: list[str] = []

        def walk(cur_fid: str, rel_prefix: str, depth: int):
            if depth > 5:
                return
            try:
                rows = self._list_by_fid(cur_fid, size=200)
            except QuarkAuthError:
                raise
            except Exception:
                return
            for entry in rows:
                name = str(entry.get("file_name") or "")
                if not name:
                    continue
                full = f"{rel_prefix}/{name}" if rel_prefix else name
                if self._entry_is_dir(entry):
                    walk(str(entry.get("fid") or ""), full, depth + 1)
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
            except QuarkAuthError:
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
