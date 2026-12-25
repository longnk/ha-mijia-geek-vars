"""小米账号网页登录协议。"""

from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import logging
import re
import secrets
import socket
import string
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

_LOGGER = logging.getLogger(__name__)

ACCOUNT_BASE = "https://account.xiaomi.com"
STS_CALLBACK = "https://sts.api.io.mi.com/sts"
DEFAULT_SID = "xiaomiio"
SDK_VERSION = "accountsdk-18.8.15"
REQUEST_TIMEOUT = 15

_UA_TEMPLATE = (
    "Android-7.1.1-1.0.0-ONEPLUS A3010-136-{device_id} APP/xiaomi.smarthome APPV/62830"
)


# ---------------------------------------------------------------------------
# 异常 / 响应
# ---------------------------------------------------------------------------


class XiaomiLoginError(Exception):
    """小米账号登录协议错误。"""


@dataclass
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    final_url: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


def parse_login_json(text: str) -> dict[str, Any]:
    """解析小米账号接口响应：去掉 ``&&&START&&&`` 前缀后按 JSON 解析。"""
    s = (text or "").strip().lstrip("\ufeff")
    if "&&&START&&&" in s:
        s = s.split("&&&START&&&", 1)[1].strip()
    if not s:
        return {}
    try:
        data = json.loads(s)
    except ValueError as err:
        raise XiaomiLoginError(f"小米账号返回了无法解析的内容: {s[:120]}") from err
    return data if isinstance(data, dict) else {"raw": data}


def _guess_mime(data: bytes, fallback: str = "image/png") -> str:
    if data.startswith(b"\x89PNG"):
        return "image/png"
    if data.startswith(b"\xff\xd8"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return fallback


# ---------------------------------------------------------------------------
# 登录会话
# ---------------------------------------------------------------------------


class XiaomiAccountLogin:
    """一次配置流程内的登录会话（同步阻塞，调用方放到 executor 执行）。"""

    def __init__(self, device_id: str | None = None) -> None:
        self.device_id: str = device_id or "".join(
            secrets.choice(string.ascii_lowercase) for _ in range(6)
        )
        self.user_agent = _UA_TEMPLATE.format(device_id=self.device_id)
        self.jar: http.cookiejar.CookieJar
        self._opener: urllib.request.OpenerDirector
        self._opener_no_redirect: urllib.request.OpenerDirector
        self._index: dict[str, Any] = {}
        self._captcha_image: str = ""
        self._captcha_required: bool = False
        self._verify: dict[str, Any] = {}
        self._qr: dict[str, Any] = {}
        self.auth: dict[str, Any] = {}
        self.reset_session()

    # ---------- 会话 / Cookie ----------

    def reset_session(self) -> None:
        self.jar = http.cookiejar.CookieJar()
        cookie_proc = urllib.request.HTTPCookieProcessor(self.jar)
        self._opener = urllib.request.build_opener(cookie_proc)
        self._opener_no_redirect = urllib.request.build_opener(
            cookie_proc, _NoRedirectHandler()
        )
        self._seed_cookie("deviceId", self.device_id)
        self._seed_cookie("sdkVersion", SDK_VERSION)
        self._index = {}
        self._captcha_image = ""
        self._captcha_required = False
        self._verify = {}
        self._qr = {}
        self.auth = {}

    def _seed_cookie(self, name: str, value: str, domain: str = ".xiaomi.com") -> None:
        cookie = http.cookiejar.Cookie(
            version=0,
            name=name,
            value=value,
            port=None,
            port_specified=False,
            domain=domain,
            domain_specified=True,
            domain_initial_dot=True,
            path="/",
            path_specified=True,
            secure=False,
            expires=None,
            discard=True,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        )
        self.jar.set_cookie(cookie)

    def _cookie(self, name: str) -> str:
        value = ""
        for c in list(self.jar):
            if c.name == name and c.value:
                try:
                    if c.is_expired():
                        continue
                except Exception:  # noqa: BLE001
                    pass
                value = c.value
        return value

    # ---------- HTTP ----------

    def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = REQUEST_TIMEOUT,
        follow: bool = True,
    ) -> HttpResponse:
        if params:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"
        hdrs = {
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9",
        }
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
            hdrs["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method.upper())
        opener = self._opener if follow else self._opener_no_redirect
        try:
            resp = opener.open(req, timeout=timeout)
            status = resp.status
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read()
            final_url = resp.geturl()
        except urllib.error.HTTPError as err:
            status = err.code
            resp_headers = {
                k.lower(): v for k, v in (err.headers.items() if err.headers else [])
            }
            raw = err.read()
            final_url = err.geturl() if hasattr(err, "geturl") else url
        return HttpResponse(status=status, headers=resp_headers, body=raw, final_url=final_url)

    @staticmethod
    def _absolutize(url: str) -> str:
        url = str(url or "").strip()
        if url.startswith(("http://", "https://")):
            return url
        return ACCOUNT_BASE + (url if url.startswith("/") else "/" + url)

    def _fetch_captcha(self, captcha_url: str) -> None:
        url = self._absolutize(captcha_url)
        r = self._request("GET", url, timeout=REQUEST_TIMEOUT)
        if r.status != 200 or not r.body:
            raise XiaomiLoginError(f"获取图形验证码失败（HTTP {r.status}）")
        ctype = (r.headers.get("content-type") or "").split(";")[0].strip().lower()
        if not ctype.startswith("image/"):
            ctype = _guess_mime(r.body)
        self._captcha_image = f"data:{ctype};base64,{base64.b64encode(r.body).decode('ascii')}"

    # ---------- 对外状态 ----------

    @property
    def captcha_required(self) -> bool:
        return self._captcha_required

    @property
    def captcha_image(self) -> str:
        return self._captcha_image

    @property
    def qr_image(self) -> str:
        return str(self._qr.get("image") or "")

    @property
    def verify_channel(self) -> str:
        ch = self._verify.get("channel")
        return "手机短信" if ch == "Phone" else ("邮箱" if ch == "Email" else "")

    def _service_login_index(self) -> dict[str, Any]:
        r = self._request(
            "GET",
            ACCOUNT_BASE + "/pass/serviceLogin",
            params={"sid": DEFAULT_SID, "_json": "true", "_locale": "zh_CN"},
        )
        j = parse_login_json(r.text)
        self._index = j or {}
        return self._index

    @staticmethod
    def _error_outcome(j: dict[str, Any], fallback_key: str = "unknown") -> dict[str, Any]:
        code = j.get("code")
        msg = str(j.get("desc") or j.get("description") or j.get("message") or "").strip()
        key = fallback_key
        if code in (70016, 70002, 20003, 81003):
            key = "invalid_auth"
        elif code == 87001:
            key = "invalid_captcha"
        return {
            "status": "error",
            "code": code,
            "message": msg or f"小米账号接口返回错误（code={code}）",
            "error_key": key,
        }

    # ---------- 登录结果收敛 ----------

    def _complete_from_login_json(self, j: dict[str, Any]) -> dict[str, Any]:
        location = str(j.get("location") or "")
        if location:
            try:
                self._request("GET", self._absolutize(location), timeout=REQUEST_TIMEOUT)
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("跟随登录跳转获取 serviceToken 失败（可忽略）: %s", err)

        uid = str(j.get("userId") or self._cookie("userId") or "")
        pass_token = str(j.get("passToken") or self._cookie("passToken") or "")
        cuser = str(j.get("cUserId") or self._cookie("cUserId") or "")
        ssecurity = str(j.get("ssecurity") or "")
        service_token = self._cookie("serviceToken") or ""

        if not uid or not pass_token or not ssecurity:
            try:
                idx = self._service_login_index()
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("补拉 serviceLogin 参数失败: %s", err)
                idx = {}
            uid = uid or str(idx.get("userId") or self._cookie("userId") or "")
            pass_token = (
                pass_token or str(idx.get("passToken") or "") or self._cookie("passToken") or ""
            )
            cuser = cuser or str(idx.get("cUserId") or self._cookie("cUserId") or "")
            ssecurity = ssecurity or str(idx.get("ssecurity") or "")
            loc2 = str(idx.get("location") or "")
            if loc2 and not service_token:
                try:
                    self._request("GET", self._absolutize(loc2), timeout=REQUEST_TIMEOUT)
                except Exception as err:  # noqa: BLE001
                    _LOGGER.debug("二次跟随登录跳转失败: %s", err)
                service_token = self._cookie("serviceToken") or ""

        if not uid or not pass_token:
            return {
                "status": "error",
                "error_key": "invalid_auth",
                "message": "小米账号登录未返回 userId / passToken，请重试",
            }

        self.auth = {
            "userId": uid,
            "passToken": pass_token,
            "cUserId": cuser,
            "deviceId": self.device_id,
            "ssecurity": ssecurity,
            "serviceToken": service_token,
        }
        return {"status": "ok", "auth": self.auth}

    # ---------- 方式 1：账号 + 密码 ----------

    def login_password(
        self, username: str, password: str, captcha: str | None = None
    ) -> dict[str, Any]:
        try:
            idx = self._service_login_index()
            if idx.get("code") == 0 and idx.get("location"):
                return self._complete_from_login_json(idx)
            if not idx.get("_sign"):
                if idx.get("ssecurity") and idx.get("userId"):
                    return self._complete_from_login_json(idx)
                return {
                    "status": "error",
                    "error_key": "cloud_error",
                    "message": f"获取小米登录参数失败（code={idx.get('code')}）",
                }
            fields: dict[str, Any] = {
                "sid": DEFAULT_SID,
                "user": username,
                "hash": hashlib.md5(password.encode("utf-8")).hexdigest().upper(),
                "callback": idx.get("callback") or STS_CALLBACK,
                "qs": idx.get("qs") or "?sid=xiaomiio&_json=true&_locale=zh_CN",
                "_sign": idx.get("_sign") or "",
                "_json": "true",
                "_locale": "zh_CN",
            }
            if captcha:
                fields["captCode"] = captcha
                fields["_dc"] = str(int(time.time() * 1000))
            r = self._request(
                "POST",
                ACCOUNT_BASE + "/pass/serviceLoginAuth2",
                params={"_json": "true"},
                data=fields,
            )
            j = parse_login_json(r.text)
            if j.get("location") or (j.get("ssecurity") and j.get("userId")):
                return self._complete_from_login_json(j)
            if j.get("notificationUrl"):
                self._verify = {
                    "url": self._absolutize(j["notificationUrl"]),
                    "flag": None,
                    "channel": "",
                    "code_sent": False,
                }
                self._captcha_required = False
                self._captcha_image = ""
                return {"status": "verify"}
            if j.get("captchaUrl"):
                self._fetch_captcha(j["captchaUrl"])
                self._captcha_required = True
                if captcha:
                    return {
                        "status": "captcha",
                        "image": self._captcha_image,
                        "error_key": "invalid_captcha",
                        "code": j.get("code"),
                        "message": "图形验证码错误",
                    }
                return {"status": "captcha", "image": self._captcha_image}
            self._captcha_required = False
            return self._error_outcome(j, "invalid_auth")
        except XiaomiLoginError as err:
            return {"status": "error", "error_key": "cloud_error", "message": str(err)}
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
            return {
                "status": "error",
                "error_key": "cloud_error",
                "message": f"无法连接小米账号服务器：{err}",
                "network": True,
            }
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("小米账号密码登录异常")
            return {
                "status": "error",
                "error_key": "unknown",
                "message": f"小米账号登录异常：{err}",
            }

    # ---------- 二次验证（短信 / 邮箱验证码） ----------

    def _verify_load_options(self) -> None:
        url = self._verify.get("url") or ""
        if not url:
            raise XiaomiLoginError("缺少二次验证地址")
        parsed = urllib.parse.urlsplit(url)
        list_url = urllib.parse.urlunsplit(parsed._replace(path="/identity/list"))
        r = self._request("GET", list_url, timeout=REQUEST_TIMEOUT)
        j = parse_login_json(r.text)
        flag = j.get("flag")
        options = j.get("options", [flag] if flag is not None else [])
        if not isinstance(options, list):
            options = []
        options = [o for o in options if isinstance(o, int)]
        supported = [f for f in options if f in (4, 8)]
        if not supported:
            raise XiaomiLoginError("该账号未提供短信或邮箱二次验证方式")
        chosen = flag if flag in supported else supported[0]
        self._verify["flag"] = chosen
        self._verify["channel"] = "Phone" if chosen == 4 else "Email"
        self._verify["options"] = options

    def verify_send(self, captcha: str | None = None) -> dict[str, Any]:
        """请求发送二次验证码；需要图形验证码时返回 status=captcha。"""
        try:
            if not self._verify.get("url"):
                return {
                    "status": "error",
                    "error_key": "invalid_auth",
                    "message": "二次验证会话已失效，请重新登录",
                }
            if not self._verify.get("flag"):
                self._verify_load_options()
            flag = self._verify["flag"]
            channel = self._verify["channel"]
            probe = self._request(
                "GET",
                f"{ACCOUNT_BASE}/identity/auth/verify{channel}",
                params={"_flag": str(flag), "_json": "true"},
                timeout=REQUEST_TIMEOUT,
            )
            try:
                pj = parse_login_json(probe.text)
            except XiaomiLoginError:
                pj = {}
            if isinstance(pj, dict) and pj.get("code") not in (0, None):
                return {
                    "status": "error",
                    "error_key": "verify_send_failed",
                    "code": pj.get("code"),
                    "message": str(
                        pj.get("desc") or pj.get("description") or "小米二次验证通道不可用"
                    ),
                }
            r = self._request(
                "POST",
                f"{ACCOUNT_BASE}/identity/auth/send{channel}Ticket",
                params={"_dc": str(int(time.time() * 1000))},
                data={
                    "_flag": str(flag),
                    "retry": 0,
                    "_json": "true",
                    "icode": captcha or "",
                },
                timeout=REQUEST_TIMEOUT,
            )
            j = parse_login_json(r.text)
            code = j.get("code")
            if code == 0:
                self._verify["code_sent"] = True
                self._captcha_required = False
                self._captcha_image = ""
                return {"status": "code_sent", "channel": channel, "flag": flag}
            cap = j.get("captchaUrl")
            if code == 87001 and cap:
                self._fetch_captcha(cap)
                self._captcha_required = True
                if captcha:
                    return {
                        "status": "captcha",
                        "image": self._captcha_image,
                        "error_key": "invalid_captcha",
                        "message": "图形验证码错误",
                    }
                return {"status": "captcha", "image": self._captcha_image}
            return {
                "status": "error",
                "error_key": "verify_send_failed",
                "code": code,
                "message": str(
                    j.get("desc") or j.get("description") or f"发送二次验证码失败（code={code}）"
                ),
            }
        except XiaomiLoginError as err:
            return {"status": "error", "error_key": "verify_send_failed", "message": str(err)}
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
            return {
                "status": "error",
                "error_key": "cloud_error",
                "message": f"无法连接小米账号服务器：{err}",
                "network": True,
            }
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("发送二次验证码异常")
            return {"status": "error", "error_key": "unknown", "message": str(err)}

    def verify_submit(self, ticket: str) -> dict[str, Any]:
        try:
            if not self._verify.get("url") or not self._verify.get("flag"):
                return {
                    "status": "error",
                    "error_key": "invalid_auth",
                    "message": "二次验证会话已失效，请重新登录",
                }
            flag = self._verify["flag"]
            channel = self._verify["channel"]
            r = self._request(
                "POST",
                f"{ACCOUNT_BASE}/identity/auth/verify{channel}",
                params={"_dc": str(int(time.time() * 1000))},
                data={
                    "_flag": str(flag),
                    "ticket": str(ticket or "").strip(),
                    "trust": "false",
                    "_json": "true",
                },
                timeout=REQUEST_TIMEOUT,
            )
            j = parse_login_json(r.text)
            code = j.get("code")
            if code == 0:
                loc = str(j.get("location") or "")
                if not loc:
                    return {
                        "status": "error",
                        "error_key": "invalid_auth",
                        "message": "二次验证通过但未返回跳转地址",
                    }
                res = self._complete_after_verify(loc)
                if res.get("status") == "ok":
                    self._verify = {}
                return res
            return {
                "status": "error",
                "error_key": "invalid_code",
                "code": code,
                "message": str(j.get("desc") or j.get("description") or "验证码错误"),
            }
        except XiaomiLoginError as err:
            return {"status": "error", "error_key": "invalid_auth", "message": str(err)}
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
            return {
                "status": "error",
                "error_key": "cloud_error",
                "message": f"无法连接小米账号服务器：{err}",
                "network": True,
            }
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("提交二次验证码异常")
            return {"status": "error", "error_key": "unknown", "message": str(err)}

    def _capture_extension_pragma(self, location: str) -> str:
        """沿着 identity 跳转链尝试从 extension-pragma 响应头中取 ssecurity。"""
        next_url = self._absolutize(location)
        for _ in range(6):
            r = self._request(
                "GET", next_url, timeout=REQUEST_TIMEOUT, follow=False
            )
            ep = r.headers.get("extension-pragma")
            if ep:
                try:
                    data = json.loads(ep)
                    if isinstance(data, dict) and data.get("ssecurity"):
                        return str(data["ssecurity"])
                except ValueError:
                    pass
            loc = r.headers.get("location")
            if loc:
                next_url = urllib.parse.urljoin(next_url, loc)
                if "sts.api.io.mi.com" in next_url:
                    try:
                        self._request("GET", next_url, timeout=REQUEST_TIMEOUT)
                    except Exception:  # noqa: BLE001
                        pass
                    return ""
                continue
            m = re.search(r"https://sts\.api\.io\.mi\.com/sts[^\"'<>\s]*", r.text)
            if m:
                try:
                    self._request("GET", m.group(0), timeout=REQUEST_TIMEOUT)
                except Exception:  # noqa: BLE001
                    pass
            break
        return ""

    def _complete_after_verify(self, location: str) -> dict[str, Any]:
        location = self._absolutize(location)
        # 1) 自动跟随跳转（写入 serviceToken 等 Cookie）
        try:
            self._request("GET", location, timeout=REQUEST_TIMEOUT)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("跟随二次验证跳转失败: %s", err)
        # 2) 手动抓 extension-pragma 里的 ssecurity
        ssecurity = ""
        try:
            ssecurity = self._capture_extension_pragma(location)
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("解析 identity 跳转链失败: %s", err)
        # 3) 用登录后的 Cookie 再走一次 serviceLogin，取 ssecurity / passToken / userId
        idx: dict[str, Any] = {}
        try:
            idx = dict(self._service_login_index() or {})
        except Exception as err:  # noqa: BLE001
            _LOGGER.debug("二次验证后拉取 serviceLogin 失败: %s", err)
        if ssecurity and not idx.get("ssecurity"):
            idx["ssecurity"] = ssecurity
        loc2 = str(idx.get("location") or "")
        if loc2:
            try:
                self._request("GET", self._absolutize(loc2), timeout=REQUEST_TIMEOUT)
            except Exception as err:  # noqa: BLE001
                _LOGGER.debug("二次验证后跟随 serviceLogin 跳转失败: %s", err)
        if not idx.get("passToken"):
            idx["passToken"] = self._cookie("passToken")
        if not idx.get("userId"):
            idx["userId"] = self._cookie("userId")
        if not idx.get("cUserId"):
            idx["cUserId"] = self._cookie("cUserId")
        return self._complete_from_login_json(idx)

    # ---------- 方式 2：扫码登录 ----------

    def start_qr(self) -> dict[str, Any]:
        try:
            params = {
                "_qrsize": "480",
                "qs": "%3Fsid%3Dxiaomiio%26_json%3Dtrue",
                "callback": STS_CALLBACK,
                "_hasLogo": "false",
                "sid": DEFAULT_SID,
                "serviceParam": "",
                "_locale": "zh_CN",
                "_dc": str(int(time.time() * 1000)),
            }
            r = self._request(
                "GET",
                ACCOUNT_BASE + "/longPolling/loginUrl",
                params=params,
                timeout=REQUEST_TIMEOUT,
            )
            j = parse_login_json(r.text)
            if not j.get("lp") or not j.get("qr"):
                return {
                    "status": "error",
                    "error_key": "unknown",
                    "message": f"获取登录二维码失败（code={j.get('code')}）",
                }
            img = self._request(
                "GET", self._absolutize(str(j["qr"])), timeout=REQUEST_TIMEOUT
            )
            if img.status != 200 or not img.body:
                return {
                    "status": "error",
                    "error_key": "cloud_error",
                    "message": f"下载登录二维码图片失败（HTTP {img.status}）",
                }
            ctype = (img.headers.get("content-type") or "").split(";")[0].strip().lower()
            if not ctype.startswith("image/"):
                ctype = _guess_mime(img.body)
            data_uri = f"data:{ctype};base64,{base64.b64encode(img.body).decode('ascii')}"
            timeout = int(j.get("timeout") or 120)
            self._qr = {
                "lp": str(j["lp"]),
                "timeout": timeout,
                "ts": time.time(),
                "image": data_uri,
                "login_url": str(j.get("loginUrl") or ""),
            }
            return {
                "status": "qr",
                "image": data_uri,
                "timeout": timeout,
                "login_url": self._qr["login_url"],
            }
        except XiaomiLoginError as err:
            return {"status": "error", "error_key": "cloud_error", "message": str(err)}
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as err:
            return {
                "status": "error",
                "error_key": "cloud_error",
                "message": f"无法连接小米账号服务器：{err}",
                "network": True,
            }
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("生成登录二维码异常")
            return {"status": "error", "error_key": "unknown", "message": str(err)}

    def qr_active(self) -> bool:
        return bool(self._qr)

    def poll_qr(self, wait: float = 8.0) -> dict[str, Any]:
        if not self._qr:
            return self.start_qr()
        qr = self._qr
        deadline = time.time() + max(1.0, wait)
        try:
            while True:
                elapsed = time.time() - qr["ts"]
                if elapsed > qr["timeout"]:
                    self._qr = {}
                    return {"status": "expired"}
                remaining_total = max(1.0, qr["timeout"] - elapsed)
                req_timeout = max(2.0, min(8.0, deadline - time.time(), remaining_total))
                try:
                    r = self._request("GET", qr["lp"], timeout=req_timeout)
                except Exception:  # noqa: BLE001 - 长轮询超时/网络抖动视为未扫码
                    if time.time() >= deadline:
                        return {"status": "pending"}
                    continue
                if r.status == 200:
                    try:
                        j = parse_login_json(r.text)
                    except XiaomiLoginError:
                        j = {}
                    if j.get("userId") or j.get("ssecurity") or j.get("location"):
                        self._qr = {}
                        return self._complete_from_login_json(j)
                if time.time() - qr["ts"] > qr["timeout"]:
                    self._qr = {}
                    return {"status": "expired"}
                if time.time() >= deadline:
                    return {"status": "pending"}
        except Exception as err:  # noqa: BLE001
            _LOGGER.exception("轮询扫码状态异常")
            return {"status": "error", "error_key": "unknown", "message": str(err)}
