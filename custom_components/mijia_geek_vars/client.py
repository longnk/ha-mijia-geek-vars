"""极客版变量的高层同步客户端。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from .protocol import MijiaGateway

_LOGGER = logging.getLogger(__name__)

# 极客版端口判定（参考 EzMiGeek）：8086 是惯例端口，80 是部分固件实际端口；
# 仅凭 TCP 端口通会认错（路由器管理页也常占 8086），需校验页面标题「米家自动化极客版」。
_GEEK_PORTS = (8086, 80)
_HUB_TITLE = "米家自动化极客版"


def parse_host_port(value: str) -> tuple[str, int | None]:
    """把用户输入解析为 (host, port)。支持 '192.168.1.25'、'192.168.1.25:80'、
    'http://192.168.1.25:8086/'、'[fe80::1]:80'。未写端口返回 (host, None)。"""
    text = str(value or "").strip()
    if not text:
        return "", None
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].strip()
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            host = text[1:end]
            rest = text[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if text.count(":") == 1:
        host, _, port_s = text.rpartition(":")
        if port_s.isdigit():
            p = int(port_s)
            if 0 < p < 65536:
                return host.strip(), p
            return host.strip(), None
        return text, None
    if text.count(":") > 1:
        return text, None  # 裸 IPv6，不支持附带端口
    return text, None


def _probe_tcp(host: str, port: int, timeout: float = 1.5) -> bool:
    """只做 TCP 连接探测，判断端口是否在监听。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except OSError:
            pass


def _http_get_prefix(host: str, port: int, timeout: float = 2.5, max_bytes: int = 64 * 1024) -> tuple[int, bytes]:
    """直连 GET http://host:port/，最多读 max_bytes（禁用环境代理）。返回 (status, bytes)。"""
    url = f"http://{host}:{int(port)}/"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "HomeAssistant-MijiaGeek/1.0", "Accept": "text/html,*/*"},
        method="GET",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    status = 0
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
        status = getattr(e, "code", 0) or 0
    else:
        status = getattr(resp, "status", 0) or 0
    try:
        chunks: list[bytes] = []
        total = 0
        deadline = time.monotonic() + 3.0
        while total < max_bytes:
            chunk = resp.read(min(8192, max_bytes - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if time.monotonic() > deadline:
                break
        return status, b"".join(chunks)
    finally:
        try:
            resp.close()
        except Exception:  # noqa: BLE001
            pass


def _verify_hub_once(host: str, port: int) -> bool:
    try:
        _status, raw = _http_get_prefix(host, port)
    except Exception:  # noqa: BLE001
        return False
    return _HUB_TITLE in raw.decode("utf-8", errors="replace")


def _verify_hub(host: str, port: int, attempts: int = 3, delay: float = 0.3) -> bool:
    """身份校验（最多重试 3 次）：页面含「米家自动化极客版」才算中枢。"""
    for i in range(attempts):
        if _verify_hub_once(host, port):
            return True
        if i < attempts - 1:
            time.sleep(delay)
    return False


def resolve_port_candidates(host: str) -> list[int]:
    """给 WebSocket 连接用的候选端口顺序：先身份确认过的端口，再未确认的候选端口。"""
    verified = [
        port for port in _GEEK_PORTS
        if _probe_tcp(host, port) and _verify_hub(host, port)
    ]
    return verified + [p for p in _GEEK_PORTS if p not in verified]

# 小米账号登录态失效后的冷却（按 userId 复用，避免反复请求换票接口触发风控）
# key: userId；value: {"fail_until": ts, "last_error": str}
_AUTH_FAILURE_STATE: dict[str, dict] = {}

# 账号登录态定期校验间隔（秒）：即使长连接一直不断，也定期确认 passToken 仍有效，
# 失效则弹出持久提示，提醒用户重新登录。
ACCOUNT_CHECK_INTERVAL = 6 * 3600


class _PassTokenRejected(RuntimeError):
    """小米 passToken 已被账号服务拒绝（需要重新登录）。"""

UA = "Android-7.1.1-1.0.0-ONEPLUS A3010-136-ABCDEFABCDEF0 APP/xiaomi.smarthome APPV/62830"
RPC_BASE = "https://core.api.mijia.tech/app/home/rpc/"
ACCESS_KEY = "IOS00026747c5acafc2"

# 小米云 /app/home/device_list（RC4 加签），用于自动找出主中枢 DID（参考 EzMiGeek）
XIAOMI_API = "https://api.io.mi.com"
DEVICE_LIST_PATH = "/app/home/device_list"
DEVICE_LIST_SIGN = "/home/device_list"
DEVICE_LIST_DATA = (
    '{"getVirtualModel":true,"getHuamiDevices":1,'
    '"get_split_device":false,"support_smart_home":true}'
)
# 支持米家「自动化极客版」的中枢设备判定（区别于多模网关/从网关/普通路由器）：
# 1) 独立中枢网关型号前缀（如 Xiaomi 中枢网关 xiaomi.gateway.hub1）
CENTRAL_HUB_MODEL_PREFIXES = (
    "xiaomi.gateway.hub",
    "xiaomi.central.",
)
# 2) 内置中枢网关的路由器精确型号（普通 xiaomi.router.* 大多没有中枢能力，不做整前缀放行）
CENTRAL_ROUTER_MODELS = frozenset({
    "xiaomi.router.rd08",  # Xiaomi 路由器 BE6500 Pro
    "xiaomi.router.rn04",  # Xiaomi 全屋路由 BE3600 Pro 套装
    "xiaomi.router.rp09",  # Xiaomi 路由器 BE7200 Pro
})


def is_central_hub_model(model: str) -> bool:
    """判断设备型号是否属于可提供「米家自动化极客版」的中枢设备。

    排除 lumi.gateway.*（如多模网关 lumi.gateway.mcn001，仅作从网关/多模网关，
    不提供极客版中枢功能）以及普通非中枢路由器。
    """
    m = str(model or "").strip().lower()
    if not m:
        return False
    if m.startswith("lumi."):
        return False
    if m in CENTRAL_ROUTER_MODELS:
        return True
    return any(m.startswith(p) for p in CENTRAL_HUB_MODEL_PREFIXES)
_AUTH_REJECT_CODES = (401, 426, 70016)


def _rc4(key: bytes, data: bytes, skip: int = 1024) -> bytes:
    """RC4（跳过前 1024 字节密钥流），与小米云 App 协议一致。"""
    s = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + s[i] + key[i % klen]) & 255
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = 0
    j = 0
    for c in range(skip + len(data)):
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        k = s[(s[i] + s[j]) & 255]
        if c >= skip:
            out[c - skip] = data[c - skip] ^ k
    return bytes(out)


def _device_online(d: dict) -> bool:
    v = d.get("isOnline")
    return v is True or str(v).lower() == "true"


def _device_list_auth_failed(res) -> bool:
    if not isinstance(res, dict):
        return False
    try:
        code = int(res.get("code"))
    except Exception:  # noqa: BLE001
        code = None
    if code in _AUTH_REJECT_CODES:
        return True
    msg = f"{res.get('message') or res.get('desc') or ''}".lower()
    return any(k in msg for k in ("auth", "login", "token", "登录", "授权"))


def _gen_nonce() -> str:
    millis = int(time.time() * 1000)
    b = (int.from_bytes(os.urandom(8), "big", signed=False) - 2**63).to_bytes(8, "big", signed=True)
    part2 = millis // 60000
    p2b = part2.to_bytes(max(1, (part2.bit_length() + 7) // 8), "big")
    return base64.b64encode(b + p2b).decode("utf-8")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _http_request(url, method="GET", headers=None, body=None, timeout=25):
    """返回 (status, headers, text)，不自动跟随重定向。"""
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        resp = _opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        resp = e
    raw = resp.read()
    # 保留全部 Set-Cookie（HTTPMessage.get_all）
    set_cookies = resp.headers.get_all("Set-Cookie") or []
    text = raw.decode("utf-8", errors="replace")
    return resp.status, resp.headers, set_cookies, text


class PasscodeProvider:
    """
    自动获取极客版登录码（免手机抓包）。
    凭据只来自集成条目配置（user_id / pass_token），不读取任何外部文件或 CLI 配置。
    """

    def __init__(
        self,
        user_id=None,
        pass_token=None,
        device_id=None,
        cuser_id=None,
        on_auth_failure=None,
        on_auth_recovered=None,
    ):
        self.user_id = user_id
        self.pass_token = pass_token
        self.device_id = device_id
        self.cuser_id = cuser_id
        self._on_auth_failure = on_auth_failure
        self._on_auth_recovered = on_auth_recovered
        self._auth_notified = False
        self._last_auth_error = None
        self._cred_cache = {}  # sid -> {serviceToken, ssecurity, userId, cUserId, ts}
        self._lock = threading.Lock()

    @property
    def last_auth_error(self):
        """最近一次账号登录态失效的原因（正常时为 None）。"""
        return self._last_auth_error

    def _report_auth_failure(self, msg):
        """记录账号失效原因并只通知一次（持久提示由 HA 侧回调负责创建）。"""
        self._last_auth_error = msg
        if self._auth_notified:
            return
        self._auth_notified = True
        if self._on_auth_failure:
            try:
                self._on_auth_failure(msg)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("通知小米账号登录失效回调失败")

    def _report_auth_recovered(self):
        """换票恢复正常时回调 HA 移除之前的失效持久提示。"""
        if self._on_auth_recovered:
            try:
                self._on_auth_recovered()
            except Exception:  # noqa: BLE001
                _LOGGER.exception("账号恢复回调执行失败")

    def _load_account_cfg(self):
        user_id = self.user_id
        pass_token = self.pass_token
        device_id = self.device_id or ""
        cuser_id = self.cuser_id or ""
        if not user_id or not pass_token:
            raise RuntimeError("缺少小米账号登录态（userId / passToken），请重新登录小米账号。")
        return {"userId": str(user_id), "passToken": pass_token, "deviceId": device_id, "cUserId": cuser_id}

    def _request_service_token(self, sid):
        """用当前 passToken 向小米账号服务换一次 serviceToken（不读写缓存）。"""
        cfg = self._load_account_cfg()
        cookie_parts = [
            f"userId={cfg['userId']}",
            f"passToken={cfg['passToken']}",
            f"deviceId={cfg['deviceId']}",
        ]
        if cfg.get("cUserId"):
            cookie_parts.append(f"cUserId={cfg['cUserId']}")
        login_url = f"https://account.xiaomi.com/pass/serviceLogin?sid={sid}&_json=true&_locale=zh_CN"
        status, _, _, text = _http_request(login_url, headers={"User-Agent": UA, "Cookie": "; ".join(cookie_parts)})
        text = text.strip()
        if text.startswith("&&&START&&&"):
            text = text[len("&&&START&&&"):].strip()
        j = json.loads(text)
        if j.get("result") != "ok" or not j.get("location"):
            raise _PassTokenRejected(
                f"小米 passToken 登录已失效或触发风控（result={j.get('result')}）"
            )

        # 手动跟随 302 跳转链，从中间响应的 Set-Cookie 中提取 serviceToken
        tok = ""
        next_url = j["location"]
        for _ in range(6):
            if not next_url.lower().startswith("https://"):
                raise RuntimeError(f"拒绝非 HTTPS 换票跳转: {next_url}")
            status, hdrs, cookies, _ = _http_request(next_url, headers={"User-Agent": UA})
            for sc in cookies:
                if sc.startswith("serviceToken="):
                    tok = sc.split(";", 1)[0][len("serviceToken="):]
            if tok:
                break
            loc = hdrs.get("Location") if hdrs else None
            if not loc:
                break
            next_url = urllib.parse.urljoin(next_url, loc)

        if not tok:
            raise RuntimeError("serviceLogin 换票成功但未在跳转链中拿到 serviceToken")

        return {
            "serviceToken": tok,
            "ssecurity": j.get("ssecurity") or "",
            "userId": str(j.get("userId") or cfg["userId"]),
            "cUserId": str(j.get("cUserId") or cfg.get("cUserId") or ""),
            "ts": time.time(),
        }

    def _mint_service_token(self, sid="mijia", force_refresh=False):
        """用 passToken 换指定 sid 的 serviceToken（带 4 小时内存缓存）。

        - 缓存命中直接复用；serviceToken 被云端拒绝时调用方会传 force_refresh=True 重新签发；
        - passToken 本身失效（需要图形验证码/短信二次验证才能重新登录）时不尝试自动登录，
          而是进入冷却并触发持久提示，由用户在集成「配置 → 选项」中重新登录。
        """
        with self._lock:
            cached = self._cred_cache.get(sid)
            if cached and not force_refresh and (time.time() - cached["ts"] < 4 * 3600):
                return cached

            key = str(self.user_id or "default")
            fail_state = _AUTH_FAILURE_STATE.get(key) or {}
            if fail_state.get("fail_until", 0.0) > time.time() and fail_state.get("last_error"):
                msg = str(fail_state["last_error"])
                self._report_auth_failure(msg)
                raise RuntimeError(msg)

            try:
                cred = self._request_service_token(sid)
            except _PassTokenRejected as err:
                self._handle_pass_token_rejected(str(err))

            self._cred_cache[sid] = cred
            _AUTH_FAILURE_STATE.pop(key, None)
            if self._last_auth_error is not None:
                self._last_auth_error = None
                self._auth_notified = False
                self._report_auth_recovered()
            return cred

    def _handle_pass_token_rejected(self, reason):
        """passToken 被拒：记录失效并通知 HA 弹出持久提示（不自动重新登录）。"""
        key = str(self.user_id or "default")
        now = time.time()
        state = _AUTH_FAILURE_STATE.get(key) or {}
        if state.get("fail_until", 0.0) > now and state.get("last_error"):
            msg = str(state["last_error"])
            self._report_auth_failure(msg)
            raise RuntimeError(msg)

        msg = f"小米账号登录态已失效（{reason}），请在集成「配置 → 选项」中重新登录小米账号"
        _AUTH_FAILURE_STATE[key] = {
            "fail_until": now + 1800,
            "last_error": msg,
        }
        _LOGGER.warning("%s（30 分钟内不再重复请求小米账号换票）", msg)
        self._report_auth_failure(msg)
        raise RuntimeError(msg)

    # ---------- 小米云设备列表（找主中枢 DID / 中枢 IP 提示，参考 EzMiGeek） ----------
    def _call_rc4(self, cred, path, sign_path, data):
        nonce = _gen_nonce()
        sn = base64.b64encode(
            hashlib.sha256(base64.b64decode(cred["ssecurity"]) + base64.b64decode(nonce)).digest()
        ).decode("utf-8")
        key = base64.b64decode(sn)
        enc_data = base64.b64encode(_rc4(key, data.encode("utf-8"))).decode("utf-8")
        h1 = base64.b64encode(
            hashlib.sha1("&".join(["POST", sign_path, "data=" + data, sn]).encode("utf-8")).digest()
        ).decode("utf-8")
        enc_hash = base64.b64encode(_rc4(key, h1.encode("utf-8"))).decode("utf-8")
        sig = base64.b64encode(
            hashlib.sha1(
                "&".join(["POST", sign_path, "data=" + enc_data, "rc4_hash__=" + enc_hash, sn]).encode("utf-8")
            ).digest()
        ).decode("utf-8")
        body = urllib.parse.urlencode(
            {
                "data": enc_data,
                "rc4_hash__": enc_hash,
                "signature": sig,
                "ssecurity": cred["ssecurity"],
                "_nonce": nonce,
            }
        )
        cookie = (
            f"userId={cred['userId']}; yetAnotherServiceToken={cred['serviceToken']}; "
            f"serviceToken={cred['serviceToken']}; locale=zh_CN; timezone=GMT+8:00; "
            "is_daylight=0; dst_offset=0; channel=MI_APP_STORE"
        )
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept-Encoding": "identity",
            "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2",
            "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4",
            "User-Agent": UA,
            "Cookie": cookie,
        }
        status, _, _, text = _http_request(
            XIAOMI_API + path, method="POST", headers=headers, body=body, timeout=30
        )
        text = (text or "").strip()
        if not text:
            return {}
        try:
            plain = _rc4(key, base64.b64decode(text)).decode("utf-8", errors="replace")
            j = json.loads(plain)
            if isinstance(j, dict):
                return j
            return {"raw": plain}
        except Exception:  # noqa: BLE001
            return {"raw": text}

    def list_devices(self):
        """拉取米家账号下的设备列表（含 did / model / localip / isOnline）。失败抛 RuntimeError。"""
        last_err = None
        for attempt in range(2):
            try:
                cred = self._mint_service_token(sid="xiaomiio", force_refresh=(attempt == 1))
                res = self._call_rc4(cred, DEVICE_LIST_PATH, DEVICE_LIST_SIGN, DEVICE_LIST_DATA)
            except Exception as e:  # noqa: BLE001
                last_err = e
                continue
            if _device_list_auth_failed(res):
                last_err = RuntimeError(
                    f"米家云端设备列表拒绝访问: code={res.get('code')} "
                    f"message={res.get('message') or res.get('desc')}"
                )
                self._cred_cache.pop("xiaomiio", None)
                continue
            result = res.get("result")
            if isinstance(result, dict) and isinstance(result.get("list"), list):
                return [d for d in result["list"] if isinstance(d, dict)]
            last_err = RuntimeError(f"设备列表响应异常: {str(res)[:200]}")
        raise RuntimeError(f"获取米家设备列表失败：{last_err}")

    def candidate_hub_dids(self, hub_ip):
        """按「最可能是主中枢」排序的 did 列表：
        1) localip == hub_ip 的设备（唯一可靠的「这台就是网页主机」判据）排最前；
        2) 其余在线的中枢型号设备（见 is_central_hub_model，.1 结尾的优先）。
        """
        devices = self.list_devices()
        hit, hubs = [], []
        for d in devices:
            model = str(d.get("model") or "")
            if str(d.get("localip") or "") == str(hub_ip or ""):
                hit.append(d)
            elif _device_online(d) and is_central_hub_model(model):
                hubs.append(d)
        def is_hub_model(d):
            return is_central_hub_model(d.get("model") or "")

        # localip 命中的设备：中枢型号在线者排最前，其次中枢型号离线，最后其它型号
        hit.sort(key=lambda d: (0 if is_hub_model(d) else 1, 0 if _device_online(d) else 1))
        hubs.sort(key=lambda d: 0 if str(d.get("localip") or "").endswith(".1") else 1)
        out = []
        for d in hit + hubs:
            did = str(d.get("did") or "").strip()
            if did and did not in out:
                out.append(did)
        return out

    def hub_ip_hints(self):
        """云端设备列表里在线中枢型号设备的 localip（局域网扫描失败时的兜底提示）。"""
        try:
            devices = self.list_devices()
        except Exception:  # noqa: BLE001
            return []
        ips = []
        for d in devices:
            model = str(d.get("model") or "")
            ip = str(d.get("localip") or "").strip()
            if _device_online(d) and ip and is_central_hub_model(model):
                if ip not in ips:
                    ips.append(ip)
        return ips

    def check_account(self):
        """确认当前小米账号登录态仍有效（供保活线程定期调用）。

        passToken 失效时不会自动登录，而是触发持久提示回调，由用户重新登录。
        """
        self._mint_service_token("mijia")
        return True

    def fetch_passcode(self, hub_did: str) -> str:
        """调用 miIO.get_central_link_passcode 获取 6 位登录码。hub_did 为主中枢网关 did。"""
        last_err = None
        for attempt in range(2):
            cred = self._mint_service_token(sid="mijia", force_refresh=(attempt == 1))
            data_str = json.dumps(
                {"id": 2, "method": "miIO.get_central_link_passcode", "accessKey": ACCESS_KEY, "params": {}},
                separators=(",", ":"),
            )
            nonce = _gen_nonce()
            signed = base64.b64encode(
                hashlib.sha256(base64.b64decode(cred["ssecurity"]) + base64.b64decode(nonce)).digest()
            ).decode("utf-8")
            key = base64.b64decode(signed)
            sign_str = f"/home/rpc/{hub_did}&{signed}&{nonce}&data={data_str}"
            signature = base64.b64encode(
                hmac.new(key, sign_str.encode("utf-8"), hashlib.sha256).digest()
            ).decode("utf-8")
            body = urllib.parse.urlencode({"_nonce": nonce, "data": data_str, "signature": signature})

            cookie = f"serviceToken={cred['serviceToken']}; userId={cred['userId']}"
            if cred.get("cUserId"):
                cookie += f"; cUserId={cred['cUserId']}"
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": UA,
                "X-XIAOMI-PROTOCAL-FLAG-CLI": "PROTOCAL-HTTP2",
                "domain-refer": "core.api.mijia.tech",
                "miot-request-model": "xiaomi.gateway.hub1",
                "Accept": "*/*",
                "Cookie": cookie,
            }
            try:
                status, _, _, text = _http_request(
                    RPC_BASE + str(hub_did), method="POST", headers=headers, body=body, timeout=30
                )
                if status != 200:
                    last_err = RuntimeError(f"取登录码 HTTP {status}: {text[:200]}")
                    continue
                j = json.loads(text)
            except Exception as e:
                last_err = e
                continue

            if j.get("code") == 0 and isinstance(j.get("result"), dict) and j["result"].get("passcode"):
                return str(j["result"]["passcode"])
            last_err = RuntimeError(f"取登录码被拒: code={j.get('code')} message={j.get('message') or j.get('desc')}")
            # 鉴权类错误在下一轮强制刷新 serviceToken 重试一次
        raise RuntimeError(f"自动获取登录码失败：{last_err}")


class GeekVarClient:
    """极客版变量客户端（线程安全，断线自动重连，支持按变量显示名或内部 ID 操作）。"""

    def __init__(self, host, port="auto", passcode=None, scope="global",
                 auto_code=False, hub_did=None, passcode_provider=None, timeout=15):
        self.host = host
        # 端口支持 "auto"/None/0：先用 HTTP 页面身份校验（EzMiGeek 判据）确定端口，
        # 未确认时按 [8086, 80] 顺序 TCP 探测；也可显式指定单端口
        self.auto_port = port in (None, "", "auto", 0, "0")
        if self.auto_port:
            self.port_candidates = [8086, 80]
        else:
            self.port_candidates = [int(port)]
        self.port = self.port_candidates[0]
        self._auto_verified_port = None  # auto 模式下最近一次探测/验证成功的端口
        self._used_manual_code = False
        self.passcode = str(passcode) if passcode else None
        self.default_scope = scope
        self.auto_code = auto_code
        self.hub_did = str(hub_did) if hub_did else None
        self.provider = passcode_provider or (PasscodeProvider() if auto_code else None)
        self.timeout = timeout

        self._gw = None
        self._lock = threading.RLock()
        self._var_cache = {}  # scope -> (ts, list_of_vars)
        # 重连退避状态：避免连接断开后，每个 HTTP 请求都去撞一次网关握手（会触发 ECJPAKE 限流）
        self._connect_fail_streak = 0
        self._backoff_until = 0.0
        self._last_connect_error = None
        self._ka_thread = None
        self._ka_stop = None
        self.last_list_errors = []

        # 最近一次主动领取、且未被本集成连接消耗的 6 位登录码（供 HA 登录码传感器展示与手动使用）
        self._last_passcode = self.passcode
        self._passcode_fetched_at = time.time() if self.passcode else None
        self._passcode_error = None
        self._passcode_listeners = []

    def add_passcode_listener(self, cb):
        """注册登录码变更回调（回调可能在后台重连线程中触发）。"""
        if cb not in self._passcode_listeners:
            self._passcode_listeners.append(cb)

    def remove_passcode_listener(self, cb):
        if cb in self._passcode_listeners:
            self._passcode_listeners.remove(cb)

    def _notify_passcode_listeners(self):
        for cb in list(self._passcode_listeners):
            try:
                cb()
            except Exception:  # noqa: BLE001 - 单个监听器异常不影响其余
                pass

    def refresh_passcode(self):
        """主动向小米云端领取一个“未被本集成使用”的新登录码并更新传感器缓存。

        只领取票据并写入内存缓存供展示/外部手动登录使用，不会用于集成自身的长连接握手，
        也不会断开当前已建立的正常长连接。
        """
        with self._lock:
            if not self.auto_code or not self.provider:
                raise RuntimeError("当前未开启自动取码（缺少小米账号登录态），无法在线刷新登录码")
            if not self.hub_did:
                raise RuntimeError("未配置中枢 DID（hub_did），无法在线领取登录码")
            try:
                code = str(self.provider.fetch_passcode(self.hub_did))
            except Exception as err:
                self._passcode_error = str(err)
                self._notify_passcode_listeners()
                raise
            self._last_passcode = code
            self._passcode_fetched_at = time.time()
            self._passcode_error = None
            self._notify_passcode_listeners()
            return code

    def _refresh_display_passcode_after_connect(self):
        """建连成功后另领一个未使用的登录码供传感器展示（不用于本集成的连接）。

        失败不影响已建立的长连接：清空展示缓存并记录错误，用户仍可手动刷新重试。
        调用方须持有 self._lock。
        """
        try:
            if not self.provider or not self.hub_did:
                raise RuntimeError("缺少自动取码所需的账号登录态或中枢 DID")
            code = str(self.provider.fetch_passcode(self.hub_did))
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("极客版已建连，但领取展示用登录码失败: %s", err)
            self._last_passcode = None
            self._passcode_fetched_at = None
            self._passcode_error = str(err)
            self._notify_passcode_listeners()
            return
        self._last_passcode = code
        self._passcode_fetched_at = time.time()
        self._passcode_error = None
        self._notify_passcode_listeners()

    def passcode_status(self):
        """返回当前缓存的登录码状态（纯内存读取，不发网络请求）。"""
        ts = self._passcode_fetched_at
        return {
            "passcode": self._last_passcode,
            "fetched_at_ts": ts,
            "last_fetch_error": self._passcode_error,
            "auto_code": self.auto_code,
        }

    def _note_connect_failure(self, err):
        """记录一次握手失败并计算退避时长（30s→60s→120s→240s→300s 上限）。"""
        self._connect_fail_streak += 1
        delay = min(300, 30 * (2 ** (self._connect_fail_streak - 1)))
        self._backoff_until = time.time() + delay
        self._last_connect_error = str(err)
        return delay

    def _next_passcode(self):
        """取本次握手要用的登录码。

        自动取码模式下每次都向云端领取新码；这个码会被本集成的网关握手消耗，
        因此不写入传感器展示缓存（展示用码在连接成功后单独领取）。
        """
        if self.auto_code:
            if not self.provider:
                raise RuntimeError("当前未开启自动取码（缺少小米账号登录态）")
            if not self.hub_did:
                raise RuntimeError("未配置中枢 DID（hub_did），无法在线领取登录码")
            try:
                return str(self.provider.fetch_passcode(self.hub_did))
            except Exception as err:
                self._passcode_error = str(err)
                raise
        if not self.passcode:
            raise RuntimeError("未提供 6 位登录码（passcode），也未开启自动取码")
        return self.passcode

    def _close_locked(self):
        if self._gw is not None:
            try:
                self._gw.ws.close()
            except Exception:
                pass
            self._gw = None

    def _candidates_now(self):
        """本次连接要尝试的端口顺序（auto 模式）。
        先按 EzMiGeek 判据校验 http://host:port/ 页面标题「米家自动化极客版」，
        通过身份校验的端口排最前（路由器管理页占着 8086 时不会误连、也不会浪费一次握手）；
        已确认过的端口优先复用，其余候选端口留作兜底。"""
        if not self.auto_port:
            return list(self.port_candidates)
        if self._auto_verified_port:
            first = self._auto_verified_port
            return [first] + [p for p in self.port_candidates if p != first]
        try:
            cands = resolve_port_candidates(self.host)
        except Exception:  # noqa: BLE001
            cands = []
        cands = [p for p in (cands or []) if isinstance(p, int)]
        return cands or list(self.port_candidates)

    def connect(self, force_new_code=False, fetch_display_passcode=True):
        """建立加密会话。端口为 auto 时先按页面身份校验确定端口（8086 优先，其次 80），
        TCP 被拒绝的候选端口会被跳过（不消耗登录码）。

        fetch_display_passcode=False 用于配置校验等临时连接，建连后不再额外领取
        一个只给传感器展示用的登录码。
        """
        with self._lock:
            now = time.time()
            if now < self._backoff_until:
                remain = max(1, int(self._backoff_until - now + 0.999))
                raise ConnectionError(
                    f"重连退避中，约 {remain} 秒后再自动尝试（避免连续握手触发网关限流）。"
                    f"上次错误：{self._last_connect_error}"
                )
            self._close_locked()
            # 自动取码握手会消耗一个新码，且可能使旧码失效：
            # 先清空展示缓存（暂不通知，避免成功重连时闪烁），
            # 建连成功后另领一个未使用的码给传感器；失败时再通知传感器清空。
            if self.auto_code:
                self._last_passcode = None
                self._passcode_fetched_at = None
            try:
                code = self._next_passcode()
            except Exception as err:
                # 取码失败（账号登录态失效/云端异常/未配置凭据）同样进入退避，
                # 避免保活线程每 20 秒反复请求小米云端。
                delay = self._note_connect_failure(err)
                if self.auto_code:
                    self._notify_passcode_listeners()
                _LOGGER.warning("领取极客版登录码失败，%s 秒内不重试：%s", delay, err)
                raise
            last_err = None
            candidates = self._candidates_now()
            for cand in candidates:
                gw = None
                try:
                    gw = MijiaGateway(self.host, cand, code)
                    gw.connect()
                except ConnectionRefusedError as e:
                    # 端口没监听（WinError 10061）：换下一个候选端口
                    if gw is not None:
                        try:
                            gw.ws.close()
                        except Exception:
                            pass
                    last_err = e
                    continue
                except ConnectionError as e:
                    # 注意 ConnectionRefusedError 已在上面单独处理；这里多为网关返回 ERROR 帧
                    if gw is not None:
                        try:
                            gw.ws.close()
                        except Exception:
                            pass
                    delay = self._note_connect_failure(e)
                    if self.auto_code:
                        self._notify_passcode_listeners()
                    raise ConnectionError(
                        f"网关在握手阶段返回错误帧（常见原因：登录码已失效/被刷新，"
                        f"或短时间内重复连接触发了网关 ECJPAKE 握手限流）。"
                        f"请等待 2~3 分钟，或在米家 App 里重新打开极客版页面获取新的 6 位登录码后再试"
                        f"（或用 --auto-code 自动领取新码）。已进入退避：{delay} 秒内不会自动重试。"
                        f"原始信息：{e}"
                    ) from e
                except Exception as e:
                    if gw is not None:
                        try:
                            gw.ws.close()
                        except Exception:
                            pass
                    self._note_connect_failure(e)
                    if self.auto_code:
                        self._notify_passcode_listeners()
                    raise
                self.port = cand
                if self.auto_port:
                    self._auto_verified_port = cand
                self._gw = gw
                self._connect_fail_streak = 0
                self._backoff_until = 0.0
                self._last_connect_error = None
                if not self.auto_code:
                    # 手动登录码记录已使用
                    self._used_manual_code = True
                elif fetch_display_passcode:
                    # 本次握手已用掉刚领取的码；再领一个未使用的码供传感器展示
                    self._refresh_display_passcode_after_connect()
                return True
            if self.auto_port:
                self._auto_verified_port = None  # 端口可能变了，下次重新做身份校验
            if self.auto_code:
                self._notify_passcode_listeners()
            tried = ", ".join(str(p) for p in candidates)
            raise ConnectionRefusedError(
                f"无法连接极客版网关 {self.host}（已尝试 TCP 端口 {tried} 均被拒绝，WinError 10061）。"
                f"请确认：1) 网关 IP 是否正确（可在米家 App 网关详情查看）；"
                f"2) 极客版 WebSocket 端口——多数固件是 80 或 8086，可省略 --port 自动探测；"
                f"3) 电脑与网关是否在同一局域网且未被防火墙拦截。"
            ) from last_err

    def call_api(self, method, params=None, timeout=15, _retried=False):
        with self._lock:
            if self._gw is None:
                # 首次连接失败（端口拒绝/握手被拒等）直接抛出原始异常，不包装
                self.connect()
            try:
                return self._gw.call_api(method, params or {}, timeout=timeout)
            except RuntimeError:
                # JSON-RPC 业务错误（如 Invalid scope / 变量不存在）：连接本身正常，不重连不重试
                raise
            except Exception as e:
                self._close_locked()
                if _retried:
                    raise
                # 会话中途断开（网关空闲踢线/重启等）：自动重连一次；重连失败则把原因原样抛出
                self.connect()
                return self.call_api(method, params, timeout, _retried=True)

    def list_scopes(self):
        res = self.call_api("getVarScopeList", {})
        return res.get("scopes", res) if isinstance(res, dict) else res

    def list_graphs(self):
        """列出所有自动化规则，并附上该规则的局部变量作用域（scope = "R"+规则id）及局部变量清单。"""
        rules = self.call_api("getGraphList") or []
        out = []
        for cfg in rules:
            if not isinstance(cfg, dict):
                continue
            rid = cfg.get("id")
            scope = str(rid) if str(rid).startswith("R") else f"R{rid}"
            name = (cfg.get("userData") or {}).get("name") or "(未命名)"
            enabled = cfg.get("enable", cfg.get("enabled"))
            try:
                vs = self.list_vars(scope=scope, refresh=True)
            except Exception:
                vs = []
            out.append({
                "id": rid, "scope": scope, "name": name, "enabled": enabled,
                "variables": [{"id": v["id"], "name": v.get("name"), "type": v.get("type"),
                               "value": v.get("value")} for v in vs],
            })
        return out

    def list_vars(self, scope=None, refresh=False):
        scope = scope or self.default_scope
        if not refresh and scope in self._var_cache and (time.time() - self._var_cache[scope][0] < 30):
            return self._var_cache[scope][1]
        raw = self.call_api("getVarList", {"scope": scope})
        out = []
        if isinstance(raw, dict):
            for vid, info in raw.items():
                if isinstance(info, dict):
                    item = dict(info)
                    item.setdefault("id", vid)
                else:
                    item = {"id": vid, "value": info}
                item.setdefault("scope", scope)
                item["name"] = (item.get("userData") or {}).get("name", item["id"])
                out.append(item)
        elif isinstance(raw, list):
            for info in raw:
                if isinstance(info, dict):
                    item = dict(info)
                    item.setdefault("scope", scope)
                    item["name"] = (item.get("userData") or {}).get("name", item.get("id"))
                    out.append(item)
        self._var_cache[scope] = (time.time(), out)
        return out

    def resolve_id(self, key, scope=None, refresh=False):
        """把变量内部 id 或界面显示名称（中文名）解析为内部 id。"""
        scope = scope or self.default_scope
        key = str(key)
        variables = self.list_vars(scope, refresh=refresh)
        for v in variables:
            if str(v.get("id")) == key:
                return str(v["id"])
        matched = [v for v in variables if str(v.get("name")) == key]
        if len(matched) == 1:
            return str(matched[0]["id"])
        if len(matched) > 1:
            raise KeyError(f"作用域 {scope} 中存在多个同名变量 {key!r}，请改用变量 ID")
        if not refresh:
            # 可能是刚新建的变量，刷新缓存再找一次
            return self.resolve_id(key, scope, refresh=True)
        raise KeyError(f"作用域 {scope} 中无法找到变量 {key!r}")

    def locate(self, key, scope=None):
        """返回 (实际作用域, 变量内部 id)。scope 未指定时自动遍历已有作用域：先 global，再各规则作用域。"""
        if scope:
            return scope, self.resolve_id(key, scope=scope)
        try:
            got = self.list_scopes()
        except Exception:
            got = None
        got_list = [s for s in (got if isinstance(got, list) else []) if isinstance(s, str)]
        scopes = []
        if self.default_scope in got_list or not got_list:
            scopes.append(self.default_scope)
        scopes.extend(s for s in got_list if s != self.default_scope)
        if self.default_scope in scopes:
            try:
                return self.default_scope, self.resolve_id(key, scope=self.default_scope)
            except Exception:
                pass
        hits = []
        for s in scopes:
            if s == self.default_scope:
                continue
            try:
                hits.append((s, self.resolve_id(key, scope=s)))
            except Exception:
                continue
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise KeyError(f"多个作用域中都存在变量 {key!r}，请指定 scope")
        raise KeyError(f"作用域中无法找到变量 {key!r}")

    def list_all_vars(self, include_other_scopes=True):
        """汇总所有作用域的变量：先 global，再 getVarScopeList 返回的其它作用域（如规则 ID）。
        各作用域查询中的错误记入 self.last_list_errors，不再静默吞掉。"""
        errors = []
        scopes = []
        try:
            got = self.list_scopes()
        except Exception as e:
            got = []
            errors.append(f"getVarScopeList 失败: {e}")
        got_list = [s for s in (got if isinstance(got, list) else []) if isinstance(s, str)]
        if self.default_scope in got_list or not got_list:
            scopes.append(self.default_scope)
        if include_other_scopes:
            for s in got_list:
                if s not in scopes:
                    scopes.append(s)
        out = []
        for s in scopes:
            try:
                vs = self.list_vars(scope=s, refresh=True)
            except Exception as e:
                errors.append(f"作用域 {s}: {e}")
                continue
            for v in vs:
                item = dict(v)
                item["scope"] = s
                out.append(item)
        self.last_list_errors = errors
        return out

    def set_var(self, key, value, scope=None):
        if not isinstance(value, (int, float, str)) or isinstance(value, bool):
            # 网关只接受 number 或 string（bool 属于 number 的子类，按需转换）
            if isinstance(value, bool):
                value = int(value)
            else:
                raise TypeError("变量值仅支持数值（int/float）或字符串（str）")
        scope, vid = self.locate(key, scope)
        try:
            res = self.call_api("setVarValue", {"scope": scope, "id": vid, "value": value})
        except Exception:
            # 若变量刚被重建导致 id 变化，刷新一次缓存重试
            self._var_cache.pop(scope, None)
            vid = self.resolve_id(key, scope=scope, refresh=True)
            res = self.call_api("setVarValue", {"scope": scope, "id": vid, "value": value})
        return {"ok": True, "scope": scope, "id": vid, "value": value, "result": res}

    def get_var(self, key, scope=None):
        scope, vid = self.locate(key, scope)
        res = self.call_api("getVarValue", {"scope": scope, "id": vid})
        value = res.get("value") if isinstance(res, dict) and "value" in res else res
        return {"ok": True, "scope": scope, "id": vid, "value": value}

    def create_var(self, vid, var_type, value, name=None, scope=None):
        if not str(vid).isalnum():
            raise ValueError("变量 id 必须是纯字母数字（不能含下划线、连字符或中文）；中文显示名请放在 name 参数")
        if var_type not in ("number", "string"):
            raise ValueError("var_type 只能是 'number' 或 'string'")
        scope = scope or self.default_scope
        res = self.call_api("createVar", {
            "scope": scope, "id": str(vid), "type": var_type, "value": value,
            "userData": {"name": name or str(vid)},
        })
        self._var_cache.pop(scope, None)
        return res

    def close(self):
        with self._lock:
            self._close_locked()

    def is_connected(self):
        return self._gw is not None

    def status(self):
        return {
            "connected": self.is_connected(),
            "host": self.host,
            "port": self.port,
            "auto_code": self.auto_code,
            "keepalive": bool(self._ka_thread and self._ka_thread.is_alive()),
            "last_connect_error": self._last_connect_error,
            "backoff_remaining_sec": max(0, int(self._backoff_until - time.time() + 0.999)),
        }

    def start_keepalive(self, interval=20.0):
        """后台保活：定期做一次轻量 API 调用。
        每次调用都会读 socket 帧，顺带回复网关的 WebSocket Ping；没有这一步时，
        长连接空闲一段时间不读帧、不回 Ping，可能被网关判定空闲断开。"""
        if self._ka_thread and self._ka_thread.is_alive():
            return
        self._ka_stop = threading.Event()

        def _loop():
            last_account_check = time.time()
            while not self._ka_stop.wait(interval):
                try:
                    self.call_api("getVarScopeList", {}, timeout=8)
                except Exception as e:
                    _LOGGER.debug("极客版保活调用失败: %s", e)
                # 定期校验小米账号登录态（passToken 失效则触发持久提示）
                if (
                    self.auto_code
                    and self.provider is not None
                    and time.time() - last_account_check >= ACCOUNT_CHECK_INTERVAL
                ):
                    last_account_check = time.time()
                    try:
                        self.provider.check_account()
                    except Exception as e:  # noqa: BLE001 - 失败已由 provider 记录/通知
                        _LOGGER.debug("极客版账号登录态定期检查失败: %s", e)

        self._ka_thread = threading.Thread(target=_loop, daemon=True, name="geek-keepalive")
        self._ka_thread.start()

    def stop_keepalive(self):
        if self._ka_stop is not None:
            self._ka_stop.set()
        self._ka_stop = None
        self._ka_thread = None
