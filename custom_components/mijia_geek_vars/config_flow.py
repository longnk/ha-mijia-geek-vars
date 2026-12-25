"""Config flow / Options flow for 米家极客版变量管理 (mijia_geek_vars)."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv

from .const import (
    CONF_CAPTCHA,
    CONF_CODE,
    CONF_CUSER_ID,
    CONF_DEVICE_ID,
    CONF_HUB_DID,
    CONF_HUB_DIDS,
    CONF_HUBS,
    CONF_HOST,
    CONF_LOGIN_MODE,
    CONF_MODEL,
    CONF_NAME,
    CONF_PASS_TOKEN,
    CONF_PASSWORD,
    CONF_PORT,
    CONF_REFRESH_CAPTCHA,
    CONF_RESEND,
    CONF_USER_ID,
    CONF_USERNAME,
    DOMAIN,
    MODE_XIAOMI,
    PORT_AUTO,
)
from .client import parse_host_port
from .hub import GeekHub, list_hub_gateways, split_entry_config
from .xiaomi_login import XiaomiAccountLogin

_LOGGER = logging.getLogger(__name__)

_LOGIN_ERROR_KEYS = {
    "invalid_auth",
    "invalid_captcha",
    "invalid_code",
    "verify_send_failed",
    "cloud_error",
    "unknown",
}


def _prepare_and_test(data: dict[str, Any]) -> dict[str, Any]:
    """在工作线程中：拉取一次 6 位登录码 → 验证连接（建连 + 握手 + 一次 API 调用）。
    失败抛异常；成功返回配置（hub_did 已在配置中确定）。"""
    resolved = dict(data)
    hub = GeekHub(resolved)
    try:
        hub.client.connect(fetch_display_passcode=False)
        hub.client.list_scopes()
    finally:
        hub.client.close()
    return resolved


def _map_cloud_error(err: Exception) -> str:
    """把「用小米账号拉设备列表」阶段的异常映射成配置流错误键。"""
    msg = str(err)
    if any(
        k in msg
        for k in ("passToken", "登录已失效", "风控", "缺少小米账号", "授权", "登录失败", "拒绝访问")
    ):
        return "invalid_auth"
    return "cloud_error"


def _map_error(err: Exception) -> str:
    msg = str(err)
    if isinstance(err, ConnectionRefusedError):
        return "cannot_connect"
    if isinstance(err, ConnectionError):
        return "handshake_failed"
    if isinstance(err, (TimeoutError, OSError)):
        return "cannot_connect"
    if any(
        k in msg
        for k in ("passToken", "登录已失效", "风控", "自动获取登录码失败", "serviceToken", "取登录码", "主中枢 DID")
    ):
        return "invalid_auth"
    return "unknown"


def _map_login_error(res: dict[str, Any]) -> str:
    key = str(res.get("error_key") or "")
    if key in _LOGIN_ERROR_KEYS:
        return key
    code = res.get("code")
    if code in (70016, 70002, 20003, 81003):
        return "invalid_auth"
    if code == 87001:
        return "invalid_captcha"
    if res.get("network"):
        return "cloud_error"
    return "unknown"


def _hub_label(h: dict[str, Any]) -> str:
    if h.get("model", "").startswith(("xiaomi.gateway.hub", "xiaomi.central.")):
        kind = "中枢网关"
    elif h.get("model", "").startswith("xiaomi.router."):
        kind = "路由器内置中枢"
    else:
        kind = "网关"
    ip = h.get("localip") or "IP 未上报"
    state = "在线" if h.get("online") else "离线"
    return f"{h.get('name') or h.get('did')}（{kind} {h.get('model')} · {ip} · {state}）"


def _selected_dids(user_input: dict[str, Any]) -> list[str]:
    raw = user_input.get(CONF_HUB_DIDS)
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set)):
        return []
    return [str(x) for x in raw]


def _default_hub_dids(hubs: list[dict[str, Any]]) -> list[str]:
    online = [h["did"] for h in hubs if h.get("online") and h.get("localip")]
    return online or [h["did"] for h in hubs]


def _make_hub_cfg(
    info: dict[str, Any], existing: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    did = str(info.get("did") or "").strip()
    raw_host = str(info.get("localip") or "").strip()
    if existing and not raw_host:
        raw_host = str(existing.get(CONF_HOST) or "").strip()
    host, embedded_port = parse_host_port(raw_host)
    if not did or not host:
        return None
    if existing:
        cfg = dict(existing)
        cfg[CONF_HUB_DID] = did
        cfg[CONF_HOST] = host
        if embedded_port is not None:
            cfg[CONF_PORT] = str(embedded_port)
        else:
            cfg.setdefault(CONF_PORT, PORT_AUTO)
        cfg.setdefault(CONF_NAME, str(info.get("name") or did))
        return cfg
    return {
        CONF_HUB_DID: did,
        CONF_HOST: host,
        CONF_PORT: str(embedded_port) if embedded_port is not None else PORT_AUTO,
        CONF_NAME: str(info.get("name") or did),
        CONF_MODEL: str(info.get("model") or ""),
    }


def _account_base(auth: dict[str, Any], username: str) -> dict[str, Any]:
    return {
        CONF_LOGIN_MODE: MODE_XIAOMI,
        CONF_USERNAME: str(auth.get(CONF_USERNAME) or username or ""),
        CONF_USER_ID: str(auth.get("userId") or ""),
        CONF_PASS_TOKEN: str(auth.get("passToken") or ""),
        CONF_CUSER_ID: str(auth.get("cUserId") or ""),
        CONF_DEVICE_ID: str(auth.get("deviceId") or ""),
    }


def _account_title(account: dict[str, Any]) -> str:
    return str(account.get(CONF_USERNAME) or account.get(CONF_USER_ID) or "小米账号")


class _XiaomiLoginFlowMixin:
    """小米账号密码登录共用的配置流步骤。"""

    def _init_login_state(self) -> None:
        self._login = XiaomiAccountLogin()
        self._auth: dict[str, Any] = {}
        self._hubs: list[dict[str, Any]] = []
        self._username: str = ""
        self._password: str = ""
        self._pending_captcha_error: str = ""
        self._verify_need_captcha: bool = False
        self._pending_verify_error: str = ""
        self._form_step_id: str = "user"

    # ---------- 表单辅助 ----------
    def _user_form(self, errors: dict[str, str] | None = None):
        schema = vol.Schema(
            {
                vol.Required(CONF_USERNAME, default=self._username or ""): str,
                vol.Required(CONF_PASSWORD): str,
            }
        )
        return self.async_show_form(
            step_id=self._form_step_id,
            data_schema=schema,
            errors=errors or {},
        )

    def _captcha_md(self) -> str:
        uri = self._login.captcha_image
        return f"![图形验证码]({uri})" if uri else ""

    def _hub_options(self) -> dict[str, str]:
        return {h["did"]: _hub_label(h) for h in self._hubs}

    async def _test_hubs(
        self,
        account: dict[str, Any],
        hubs_cfg: dict[str, dict[str, Any]],
        only: set[str] | None = None,
    ) -> tuple[str | None, str | None]:
        """依次验证选中的网关连接；返回 (hub_did, error_key)。"""
        for did, hcfg in hubs_cfg.items():
            if only is not None and did not in only:
                continue
            cfg = {**account, **hcfg}
            cfg.pop(CONF_HUBS, None)
            try:
                await self.hass.async_add_executor_job(_prepare_and_test, cfg)
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("极客版中枢 %s 连接验证失败: %s", did, err)
                return did, _map_error(err)
        return None, None

    # ---------- 第 1 步：小米账号 + 密码登录 ----------
    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        return await self._handle_user_step(user_input)

    async def _handle_user_step(self, user_input: dict[str, Any] | None):
        errors: dict[str, str] = {}
        if user_input is not None:
            username = str(user_input.get(CONF_USERNAME) or "").strip()
            password = str(user_input.get(CONF_PASSWORD) or "")
            if username:
                self._username = username
            if password:
                self._password = password
            if not username or not self._password:
                errors["base"] = "invalid_auth"
            else:
                res = await self.hass.async_add_executor_job(
                    self._login.login_password, username, self._password, None
                )
                status = res.get("status")
                if status == "ok":
                    return await self._on_login_success(res["auth"])
                if status == "verify":
                    return await self._start_verify()
                if status == "captcha":
                    # 账号密码已缓存在内存 self._username / self._password，跳到独立验证码页
                    self._pending_captcha_error = ""
                    return await self.async_step_captcha(None)
                errors["base"] = _map_login_error(res)

        return self._user_form(errors)

    async def async_step_captcha(self, user_input: dict[str, Any] | None = None):
        """独立的图形验证码步骤：只填验证码，复用内存中的账号密码与 Cookie 会话。"""
        errors: dict[str, str] = {}
        if user_input is None and self._pending_captcha_error:
            errors["base"] = self._pending_captcha_error
            self._pending_captcha_error = ""
        if user_input is not None:
            if not (self._username and self._password):
                return await self.async_step_user(None)
            refresh = bool(user_input.get(CONF_REFRESH_CAPTCHA))
            if refresh:
                res = await self.hass.async_add_executor_job(
                    self._login.login_password, self._username, self._password, None
                )
                status = res.get("status")
                if status == "ok":
                    return await self._on_login_success(res["auth"])
                if status == "verify":
                    return await self._start_verify()
                if status != "captcha":
                    errors["base"] = _map_login_error(res)
            else:
                captcha = str(user_input.get(CONF_CAPTCHA) or "").strip()
                if not captcha:
                    errors["base"] = "need_captcha"
                else:
                    res = await self.hass.async_add_executor_job(
                        self._login.login_password,
                        self._username,
                        self._password,
                        captcha,
                    )
                    status = res.get("status")
                    if status == "ok":
                        return await self._on_login_success(res["auth"])
                    if status == "verify":
                        return await self._start_verify()
                    if status == "captcha":
                        errors["base"] = (
                            "invalid_captcha"
                            if res.get("error_key") == "invalid_captcha"
                            else "need_captcha"
                        )
                    else:
                        key = _map_login_error(res)
                        if key == "invalid_auth":
                            # 账号或密码本身有误，退回账号密码页重新填写
                            self._password = ""
                            return self._user_form({"base": "invalid_auth"})
                        errors["base"] = key

        schema = vol.Schema(
            {
                vol.Optional(CONF_CAPTCHA, default=""): str,
                vol.Optional(CONF_REFRESH_CAPTCHA, default=False): bool,
            }
        )
        return self.async_show_form(
            step_id="captcha",
            data_schema=schema,
            errors=errors,
            description_placeholders={"captcha_image": self._captcha_md()},
        )

    async def _start_verify(self):
        res = await self.hass.async_add_executor_job(self._login.verify_send)
        status = res.get("status")
        if status == "captcha":
            self._verify_need_captcha = True
            self._pending_verify_error = ""
        elif status == "code_sent":
            self._verify_need_captcha = False
            self._pending_verify_error = ""
        else:
            self._verify_need_captcha = False
            self._pending_verify_error = _map_login_error(res)
        return await self.async_step_verify(None)

    async def async_step_verify(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is None and self._pending_verify_error:
            errors["base"] = self._pending_verify_error
            self._pending_verify_error = ""
        if user_input is not None:
            if self._verify_need_captcha:
                if bool(user_input.get(CONF_REFRESH_CAPTCHA)):
                    res = await self.hass.async_add_executor_job(self._login.verify_send)
                    status = res.get("status")
                    if status == "code_sent":
                        self._verify_need_captcha = False
                    elif status != "captcha":
                        errors["base"] = _map_login_error(res)
                else:
                    captcha = str(user_input.get(CONF_CAPTCHA) or "").strip()
                    if not captcha:
                        errors["base"] = "need_captcha"
                    else:
                        res = await self.hass.async_add_executor_job(
                            self._login.verify_send, captcha
                        )
                        status = res.get("status")
                        if status == "code_sent":
                            self._verify_need_captcha = False
                        elif status == "captcha":
                            errors["base"] = "invalid_captcha"
                        else:
                            errors["base"] = _map_login_error(res)
            else:
                resend = bool(user_input.get(CONF_RESEND))
                code = str(user_input.get(CONF_CODE) or "").strip()
                if resend:
                    res = await self.hass.async_add_executor_job(self._login.verify_send)
                    status = res.get("status")
                    if status == "code_sent":
                        self._verify_need_captcha = False
                    elif status == "captcha":
                        self._verify_need_captcha = True
                    else:
                        errors["base"] = _map_login_error(res)
                elif not code:
                    errors["base"] = "invalid_code"
                else:
                    res = await self.hass.async_add_executor_job(
                        self._login.verify_submit, code
                    )
                    if res.get("status") == "ok":
                        return await self._on_login_success(res["auth"])
                    errors["base"] = _map_login_error(res)

        if self._verify_need_captcha:
            schema = vol.Schema(
                {
                    vol.Optional(CONF_CAPTCHA, default=""): str,
                    vol.Optional(CONF_REFRESH_CAPTCHA, default=False): bool,
                }
            )
            hint = "请先填写图形验证码。"
        else:
            schema = vol.Schema(
                {
                    vol.Optional(CONF_CODE, default=""): str,
                    vol.Optional(CONF_RESEND, default=False): bool,
                }
            )
            channel = self._login.verify_channel or "手机/邮箱"
            hint = f"验证码已发送到你的{channel}。"
        return self.async_show_form(
            step_id="verify",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "verify_hint": hint,
                "captcha_image": self._captcha_md(),
            },
        )

    # ---------- 登录成功 → 拉设备列表筛中枢网关 ----------
    async def _on_login_success(self, auth: dict[str, Any]):
        self._auth = dict(auth)
        if self._username:
            self._auth[CONF_USERNAME] = self._username
        auth = self._auth
        try:
            hubs, total = await self.hass.async_add_executor_job(
                list_hub_gateways,
                auth.get("userId", ""),
                auth.get("passToken", ""),
                auth.get("cUserId") or None,
                auth.get("deviceId") or None,
            )
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("小米账号登录成功但获取米家设备列表失败: %s", err)
            return self._user_form({"base": _map_cloud_error(err)})
        if not hubs:
            _LOGGER.info("账号下共 %s 台米家设备，但没有支持极客版的中枢网关", total)
            return self._user_form({"base": "no_hub_found"})
        self._hubs = hubs
        return await self.async_step_hub()


class MijiaGeekConfigFlow(_XiaomiLoginFlowMixin, config_entries.ConfigFlow, domain=DOMAIN):
    """配置向导：小米账号密码登录 → 多选中枢网关 → 实测连接后创建账号条目。"""

    VERSION = 1

    def __init__(self) -> None:
        self._init_login_state()
        self._reauth_entry: config_entries.ConfigEntry | None = None

    # ---------- 重新认证（登录态失效时由集成自动发起） ----------
    async def async_step_reauth(self, entry_data: dict[str, Any]):
        """HA 通知登录态失效时进入重新认证：只重新登录并更新原条目，不新增集成。"""
        self._reauth_entry = self._get_reauth_entry()
        self._form_step_id = "reauth_confirm"
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None):
        return await self._handle_user_step(user_input)

    async def _on_login_success(self, auth: dict[str, Any]):
        if self._reauth_entry is not None:
            return await self._async_finish_reauth(auth)
        return await super()._on_login_success(auth)

    async def _async_finish_reauth(self, auth: dict[str, Any]):
        """重新认证成功：更新账号凭据，保留原条目下的所有中枢网关。"""
        entry = self._reauth_entry
        assert entry is not None
        account, hubs = split_entry_config(entry.data, entry.options)
        new = dict(account)
        new.update(
            {
                CONF_LOGIN_MODE: MODE_XIAOMI,
                CONF_USERNAME: str(self._username or account.get(CONF_USERNAME) or ""),
                CONF_USER_ID: str(auth.get("userId") or ""),
                CONF_PASS_TOKEN: str(auth.get("passToken") or ""),
                CONF_CUSER_ID: str(auth.get("cUserId") or ""),
                CONF_DEVICE_ID: str(auth.get("deviceId") or ""),
                CONF_HUBS: hubs,
            }
        )
        self.hass.config_entries.async_update_entry(entry, data=new, options={})
        if entry.state != config_entries.ConfigEntryState.LOADED:
            # 条目已加载时由 update listener 自动重载；失败重试状态下需手动调度重载
            self.hass.config_entries.async_schedule_reload(entry.entry_id)
        return self.async_abort(reason="reauth_successful")

    # ---------- 第 2 步：选择中枢网关（可多选，IP 自动取所选中枢的云端 localip）----------
    async def async_step_hub(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        options = self._hub_options()
        defaults = _default_hub_dids(self._hubs)

        if user_input is not None:
            selected = [d for d in _selected_dids(user_input) if d in options]
            if not selected:
                errors["base"] = "no_hub_selected"
            else:
                hubs_cfg: dict[str, dict[str, Any]] = {}
                for did in selected:
                    info = next((h for h in self._hubs if h["did"] == did), None)
                    cfg = _make_hub_cfg(info) if info else None
                    if cfg is None:
                        errors["base"] = "invalid_host"
                        break
                    hubs_cfg[did] = cfg
                if not errors:
                    auth = self._auth or {}
                    account = _account_base(auth, self._username)
                    user_id = account.get(CONF_USER_ID) or account.get(CONF_USERNAME)
                    await self.async_set_unique_id(user_id)
                    self._abort_if_unique_id_configured()
                    if hasattr(self, "_async_current_entries"):
                        for ent in self._async_current_entries():
                            if (
                                str(ent.data.get(CONF_USER_ID) or "")
                                and str(ent.data.get(CONF_USER_ID)) == account.get(CONF_USER_ID)
                            ):
                                return self.async_abort(reason="already_configured")
                    bad_did, err_key = await self._test_hubs(account, hubs_cfg)
                    if err_key == "invalid_auth":
                        return self._user_form({"base": "invalid_auth"})
                    if err_key:
                        errors["base"] = err_key
                    else:
                        data = dict(account)
                        data[CONF_HUBS] = hubs_cfg
                        return self.async_create_entry(title=_account_title(account), data=data)

        schema = vol.Schema(
            {
                vol.Required(CONF_HUB_DIDS, default=defaults): cv.multi_select(options),
            }
        )
        return self.async_show_form(
            step_id="hub",
            data_schema=schema,
            errors=errors,
            description_placeholders={"count": str(len(self._hubs))},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: config_entries.ConfigEntry):
        return MijiaGeekOptionsFlow()


class MijiaGeekOptionsFlow(_XiaomiLoginFlowMixin, config_entries.OptionsFlow):
    """账号级选项：管理接入的中枢网关（复用登录态），或重新登录小米账号。"""

    def __init__(self) -> None:
        self._init_login_state()

    def _current(self) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
        entry = self.config_entry
        return split_entry_config(entry.data, entry.options)

    def _account_label(self, account: dict[str, Any]) -> str:
        return str(account.get(CONF_USERNAME) or account.get(CONF_USER_ID) or "小米账号")

    async def async_step_init(self, user_input: dict[str, Any] | None = None):
        account, _hubs = self._current()
        return self.async_show_menu(
            step_id="init",
            menu_options=["hubs", "relogin"],
            description_placeholders={"account": self._account_label(account)},
        )

    async def async_step_relogin(self, user_input: dict[str, Any] | None = None):
        """重新登录小米账号：只有选择这一项才会进入完整的账号验证流程。"""
        self._form_step_id = "relogin"
        return await self._handle_user_step(user_input)

    async def _on_login_success(self, auth: dict[str, Any]):
        """重新登录成功：同一账号仅更新凭据并保留中枢；换了账号则重新选择中枢。"""
        account, hubs = self._current()
        new_uid = str(auth.get("userId") or "")
        if new_uid and new_uid == str(account.get(CONF_USER_ID) or ""):
            new = dict(account)
            new.update(
                {
                    CONF_LOGIN_MODE: MODE_XIAOMI,
                    CONF_USERNAME: str(self._username or account.get(CONF_USERNAME) or ""),
                    CONF_USER_ID: new_uid,
                    CONF_PASS_TOKEN: str(auth.get("passToken") or ""),
                    CONF_CUSER_ID: str(auth.get("cUserId") or ""),
                    CONF_DEVICE_ID: str(auth.get("deviceId") or ""),
                    CONF_HUBS: hubs,
                }
            )
            return self.async_create_entry(title="", data=new)
        return await super()._on_login_success(auth)

    async def async_step_hubs(self, user_input: dict[str, Any] | None = None):
        """管理当前账号下要接入的中枢网关：复用已保存登录态，不重新登录。"""
        account, existing = self._current()
        errors: dict[str, str] = {}
        if not (account.get(CONF_USER_ID) and account.get(CONF_PASS_TOKEN)):
            self._form_step_id = "relogin"
            return self._user_form({"base": "invalid_auth"})

        if user_input is None and not self._hubs:
            try:
                hubs, _total = await self.hass.async_add_executor_job(
                    list_hub_gateways,
                    str(account.get(CONF_USER_ID) or ""),
                    str(account.get(CONF_PASS_TOKEN) or ""),
                    account.get(CONF_CUSER_ID) or None,
                    account.get(CONF_DEVICE_ID) or None,
                )
            except Exception as err:  # noqa: BLE001
                _LOGGER.warning("读取已保存账号的中枢网关列表失败: %s", err)
                key = _map_cloud_error(err)
                if key == "invalid_auth":
                    self._form_step_id = "relogin"
                    return self._user_form({"base": "invalid_auth"})
                errors["base"] = key
                hubs = []
            # 当前已配置但云端暂未返回的网关也保留在可选项里
            seen = {h["did"] for h in hubs}
            for did, hcfg in existing.items():
                if did not in seen:
                    hubs.append(
                        {
                            "did": did,
                            "name": hcfg.get(CONF_NAME) or did,
                            "model": "",
                            "localip": hcfg.get(CONF_HOST, ""),
                            "online": False,
                        }
                    )
            self._hubs = hubs

        options = self._hub_options()
        preferred = [did for did in existing if did in options]
        defaults = preferred or _default_hub_dids(self._hubs)

        if user_input is not None:
            selected = [d for d in _selected_dids(user_input) if d in options]
            if not selected:
                errors["base"] = "no_hub_selected"
            else:
                new_hubs: dict[str, dict[str, Any]] = {}
                changed: set[str] = set()
                for did in selected:
                    info = next((h for h in self._hubs if h["did"] == did), None)
                    old = existing.get(did)
                    cfg = _make_hub_cfg(info, old) if info else None
                    if cfg is None:
                        errors["base"] = "invalid_host"
                        break
                    new_hubs[did] = cfg
                    if (
                        old is None
                        or str(old.get(CONF_HOST) or "") != str(cfg.get(CONF_HOST) or "")
                        or str(old.get(CONF_PORT) or "") != str(cfg.get(CONF_PORT) or "")
                    ):
                        changed.add(did)
                if not errors:
                    bad_did, err_key = await self._test_hubs(account, new_hubs, changed)
                    if err_key == "invalid_auth":
                        self._form_step_id = "relogin"
                        return self._user_form({"base": "invalid_auth"})
                    if err_key:
                        errors["base"] = err_key
                    else:
                        new = dict(account)
                        new[CONF_HUBS] = new_hubs
                        return self.async_create_entry(title="", data=new)

        schema = vol.Schema(
            {
                vol.Required(CONF_HUB_DIDS, default=defaults): cv.multi_select(options),
            }
        )
        return self.async_show_form(
            step_id="hubs",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "count": str(len(self._hubs)),
                "account": self._account_label(account),
            },
        )

    async def async_step_hub(self, user_input: dict[str, Any] | None = None):
        """更换小米账号并登录成功后，为新账号选择要接入的中枢网关（可多选）。"""
        errors: dict[str, str] = {}
        options = self._hub_options()
        defaults = _default_hub_dids(self._hubs)
        if user_input is not None:
            selected = [d for d in _selected_dids(user_input) if d in options]
            if not selected:
                errors["base"] = "no_hub_selected"
            else:
                account = _account_base(self._auth or {}, self._username)
                hubs_cfg: dict[str, dict[str, Any]] = {}
                for did in selected:
                    info = next((h for h in self._hubs if h["did"] == did), None)
                    cfg = _make_hub_cfg(info) if info else None
                    if cfg is None:
                        errors["base"] = "invalid_host"
                        break
                    hubs_cfg[did] = cfg
                if not errors:
                    bad_did, err_key = await self._test_hubs(account, hubs_cfg)
                    if err_key == "invalid_auth":
                        return self._user_form({"base": "invalid_auth"})
                    if err_key:
                        errors["base"] = err_key
                    else:
                        new = dict(account)
                        new[CONF_HUBS] = hubs_cfg
                        return self.async_create_entry(title="", data=new)

        schema = vol.Schema(
            {
                vol.Required(CONF_HUB_DIDS, default=defaults): cv.multi_select(options),
            }
        )
        return self.async_show_form(
            step_id="hub",
            data_schema=schema,
            errors=errors,
            description_placeholders={"count": str(len(self._hubs))},
        )