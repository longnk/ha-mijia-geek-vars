"""同步网关 Hub。"""

from __future__ import annotations

import logging
from typing import Any

from .client import GeekVarClient, PasscodeProvider, _device_online, is_central_hub_model
from .const import (
    CONF_CUSER_ID,
    CONF_DEVICE_ID,
    CONF_HOST,
    CONF_HUB_DID,
    CONF_HUBS,
    CONF_LOGIN_MODE,
    CONF_MODEL,
    CONF_NAME,
    CONF_PASS_TOKEN,
    CONF_PORT,
    CONF_USER_ID,
    MODE_XIAOMI,
    PORT_AUTO,
)

_LOGGER = logging.getLogger(__name__)

KEEPALIVE_INTERVAL = 20.0  # 秒：每 20 秒一次轻量查询，防止长连接空闲被网关断开


def normalize_port(value: Any) -> str:
    """把端口配置归一化为 'auto' 或数字字符串。非法值抛 ValueError。"""
    v = str(value if value is not None else "").strip().lower()
    if v in ("", PORT_AUTO, "0"):
        return PORT_AUTO
    try:
        p = int(v)
    except ValueError as err:
        raise ValueError("端口必须是 auto、80 或 8086") from err
    if not 0 < p < 65536:
        raise ValueError("端口超出范围（1-65535）")
    return str(p)


def resolve_hub_did(config: dict[str, Any], provider=None) -> str:
    """确定主中枢网关 DID：
    1) 配置里已填 hub_did → 直接用；
    2) 留空 → 用小米账号拉取云端的设备列表（参考 EzMiGeek candidateDids）：
       localip == 网关地址的设备排最前（唯一可靠的「这台就是网页主机」判据），
       其次是在线的中枢型号设备（.1 结尾优先）。
    """
    did = str(config.get(CONF_HUB_DID) or "").strip()
    if did:
        return did
    if provider is None:
        provider = PasscodeProvider(
            user_id=config.get(CONF_USER_ID),
            pass_token=config.get(CONF_PASS_TOKEN),
            cuser_id=config.get(CONF_CUSER_ID),
            device_id=config.get(CONF_DEVICE_ID),
        )
    dids = provider.candidate_hub_dids(config.get(CONF_HOST, ""))
    if not dids:
        raise RuntimeError(
            "自动获取登录码失败：云端设备列表未找到可用的主中枢 DID，请手工填写 hub_did"
        )
    _LOGGER.info("自动选定主中枢 DID: %s（候选顺序: %s）", dids[0], dids)
    return dids[0]


def list_hub_gateways(
    user_id: str,
    pass_token: str,
    cuser_id: str | None = None,
    device_id: str | None = None,
    provider=None,
) -> tuple[list[dict[str, Any]], int]:
    """用小米账号从米家云端拉取设备列表，只保留有能力运行极客版的中枢设备
    （判定规则见 client.is_central_hub_model：独立中枢网关、内置中枢的路由器；
    明确排除 lumi.gateway.* 等多模网关/从网关及普通路由器）。

    返回 (hubs, total)：
      hubs  按「在线且有局域网 IP」优先排序的列表，每项
            {"did", "name", "model", "localip", "online"}；
      total 账号下原始设备总数（用于「没找到中枢网关」时的诊断）。
    凭据无效 / 云端请求失败时直接抛出异常，由调用方映射成配置流错误。
    """
    if provider is None:
        provider = PasscodeProvider(
            user_id=user_id,
            pass_token=pass_token,
            cuser_id=cuser_id,
            device_id=device_id,
        )
    devices = provider.list_devices()
    hubs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for d in devices:
        model = str(d.get("model") or "")
        if not is_central_hub_model(model):
            continue
        did = str(d.get("did") or "").strip()
        if not did or did in seen:
            continue
        seen.add(did)
        hubs.append(
            {
                "did": did,
                "name": str(d.get("name") or "").strip() or did,
                "model": model,
                "localip": str(d.get("localip") or "").strip(),
                "online": _device_online(d),
            }
        )
    hubs.sort(
        key=lambda h: (
            0 if h["online"] and h["localip"] else 1,
            0 if h["online"] else 1,
        )
    )
    return hubs, len(devices)


def split_entry_config(
    data: dict[str, Any],
    options: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """把条目配置拆成「账号级配置」和「{hub_did: 网关配置}」。"""
    merged: dict[str, Any] = {**data, **(options or {})}
    hubs: dict[str, dict[str, Any]] = {}
    raw_hubs = merged.get(CONF_HUBS)
    if isinstance(raw_hubs, dict):
        for key, item in raw_hubs.items():
            if not isinstance(item, dict):
                continue
            did = str(item.get(CONF_HUB_DID) or key or "").strip()
            host = str(item.get(CONF_HOST) or "").strip()
            if not did or not host:
                continue
            cfg: dict[str, Any] = {
                CONF_HUB_DID: did,
                CONF_HOST: host,
                CONF_PORT: normalize_port(item.get(CONF_PORT, PORT_AUTO)),
                CONF_NAME: str(item.get(CONF_NAME) or did),
            }
            if item.get(CONF_MODEL):
                cfg[CONF_MODEL] = str(item[CONF_MODEL])
            hubs[did] = cfg
    account_keys = (
        CONF_HOST,
        CONF_PORT,
        CONF_HUB_DID,
        CONF_NAME,
        CONF_HUBS,
    )
    account = {k: v for k, v in merged.items() if k not in account_keys}
    account[CONF_LOGIN_MODE] = merged.get(CONF_LOGIN_MODE) or MODE_XIAOMI
    return account, hubs


def entry_hubs(entry) -> dict[str, dict[str, Any]]:
    """读取并归一化配置条目里的网关清单。"""
    return split_entry_config(entry.data, entry.options)[1]


class GeekAccount:
    """一个配置条目下的账号运行时：包含该账号下的多个网关 Hub。"""

    def __init__(
        self,
        entry_id: str,
        config: dict[str, Any],
        hubs: dict[str, GeekHub],
    ) -> None:
        self.entry_id = entry_id
        self.config = dict(config)
        self.hubs = hubs


class GeekHub:
    """封装一个极客版网关连接（同步 API，由 HA 通过 executor 调用）。"""

    def __init__(
        self,
        config: dict[str, Any],
        on_auth_failure=None,
        on_auth_recovered=None,
    ):
        self.config = dict(config)
        self.host: str = str(config[CONF_HOST]).strip()
        self.port: str = normalize_port(config.get(CONF_PORT, PORT_AUTO))
        self.hub_did: str = str(config.get(CONF_HUB_DID) or "").strip()
        self.name: str = str(config.get(CONF_NAME) or self.hub_did or self.host)
        self.model: str = str(config.get(CONF_MODEL) or "米家自动化极客版")
        self.mode = MODE_XIAOMI

        provider = PasscodeProvider(
            user_id=config.get(CONF_USER_ID),
            pass_token=config.get(CONF_PASS_TOKEN),
            cuser_id=config.get(CONF_CUSER_ID),
            device_id=config.get(CONF_DEVICE_ID),
            on_auth_failure=on_auth_failure,
            on_auth_recovered=on_auth_recovered,
        )
        hub_did = resolve_hub_did(config, provider=provider)
        if not hub_did:
            raise ValueError("缺少中枢网关的 hub_did")
        self.hub_did = str(hub_did)

        port: Any = PORT_AUTO if self.port == PORT_AUTO else int(self.port)
        self.client = GeekVarClient(
            host=self.host,
            port=port,
            passcode=None,
            scope="global",
            auto_code=True,
            hub_did=hub_did,
            passcode_provider=provider,
        )

    # ---------- 生命周期 ----------
    def start(self) -> None:
        """建立加密会话、验证 API 通道，并启动后台保活。"""
        self.client.connect()
        self.client.list_scopes()  # 验证加密通道下 API 可用
        self.client.start_keepalive(KEEPALIVE_INTERVAL)

    def stop(self) -> None:
        self.client.stop_keepalive()
        self.client.close()

    # ---------- 变量 / 自动化 ----------
    def get_variable(self, name: str, scope: str | None = None) -> dict[str, Any]:
        return self.client.get_var(name, scope)

    def _coerce_value(self, name: str, value: Any, scope: str | None) -> Any:
        """按变量声明的类型把字符串值转成数值（HA 服务/UI 传入的通常是字符串）。"""
        if isinstance(value, bool):
            return int(value)
        if not isinstance(value, str):
            return value
        try:
            sc, vid = self.client.locate(name, scope)
            vtype = None
            for var in self.client.list_vars(sc, refresh=True):
                if str(var.get("id")) == vid:
                    vtype = var.get("type")
                    break
            if vtype == "number":
                s = value.strip()
                low = s.lower()
                if low in ("true", "false"):
                    return 1 if low == "true" else 0
                try:
                    return int(s)
                except ValueError:
                    try:
                        return float(s)
                    except ValueError:
                        return value
        except Exception:  # noqa: BLE001 - 类型探测失败时交给网关自行校验
            return value
        return value

    def set_variable(self, name: str, value: Any, scope: str | None = None) -> dict[str, Any]:
        coerced = self._coerce_value(name, value, scope)
        res = self.client.set_var(name, coerced, scope)
        return {
            "ok": True,
            "scope": res.get("scope"),
            "id": res.get("id"),
            "value": res.get("value"),
        }

    def list_variables(self, scope: str | None = None) -> list[dict[str, Any]]:
        if scope:
            res = self.client.list_vars(scope=scope, refresh=True)
        else:
            res = self.client.list_all_vars(include_other_scopes=True)
        return [
            {
                "scope": v.get("scope"),
                "id": v.get("id"),
                "name": v.get("name"),
                "type": v.get("type"),
                "value": v.get("value"),
            }
            for v in res
        ]

    def list_automations(self) -> list[dict[str, Any]]:
        return self.client.list_graphs()

    def get_status(self) -> dict[str, Any]:
        st = self.client.status()
        provider = getattr(self.client, "provider", None)
        if provider is not None:
            st["last_auth_error"] = getattr(provider, "last_auth_error", None)
        return st


def hub_web_url(hub: GeekHub) -> str:
    """中枢极客版网页地址。"""
    host = str(hub.host or "").strip()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = int(getattr(hub.client, "port", 0) or 0)
    except (TypeError, ValueError):
        port = 0
    if port and port != 80:
        return f"http://{host}:{port}/"
    return f"http://{host}/"