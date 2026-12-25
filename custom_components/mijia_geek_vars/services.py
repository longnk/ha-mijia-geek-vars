"""Services for the Mijia Automation Geek Edition integration."""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any

import voluptuous as vol

from homeassistant.core import (
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
)
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import (
    config_validation as cv,
    device_registry as dr,
)

from .const import (
    ATTR_DEVICE_ID,
    ATTR_NAME,
    ATTR_SCOPE,
    ATTR_VALUE,
    DOMAIN,
    SERVICE_GET_STATUS,
    SERVICE_GET_VARIABLE,
    SERVICE_LIST_AUTOMATIONS,
    SERVICE_LIST_VARIABLES,
    SERVICE_REFRESH_PASSCODE,
    SERVICE_SET_VARIABLE,
)
from .hub import GeekAccount, GeekHub

_LOGGER = logging.getLogger(__name__)

_DEVICE_FIELD = {
    vol.Optional(ATTR_DEVICE_ID): vol.Any(cv.string, [cv.string]),
}

GET_VARIABLE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_NAME): cv.string,
        vol.Optional(ATTR_SCOPE): cv.string,
        **_DEVICE_FIELD,
    }
)

SET_VARIABLE_SCHEMA = vol.Schema(
    {
        vol.Required(ATTR_NAME): cv.string,
        vol.Required(ATTR_VALUE): vol.Any(cv.string, int, float, bool),
        vol.Optional(ATTR_SCOPE): cv.string,
        **_DEVICE_FIELD,
    }
)

LIST_VARIABLES_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_SCOPE): cv.string,
        **_DEVICE_FIELD,
    }
)

LIST_AUTOMATIONS_SCHEMA = vol.Schema(
    {
        vol.Optional(ATTR_NAME): cv.string,
        vol.Optional(ATTR_SCOPE): cv.string,
        **_DEVICE_FIELD,
    }
)

GET_STATUS_SCHEMA = vol.Schema({**_DEVICE_FIELD})
REFRESH_PASSCODE_SCHEMA = vol.Schema({**_DEVICE_FIELD})


def _hub_label(did: str, hub: GeekHub) -> str:
    return f"{hub.name or did}（{did}）"


def _hub_identifier(entry_id: str, did: str) -> str:
    return f"{entry_id}_{did}"


def _normalize_device_id(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        items = [str(v) for v in value if v]
        if not items:
            return None
        if len(items) > 1:
            raise ServiceValidationError("一次只能指定一个网关设备")
        return items[0]
    return str(value)


def _resolve_hub(hass: HomeAssistant, device_id: Any = None) -> GeekHub:
    accounts: dict[str, GeekAccount] = hass.data.get(DOMAIN, {})
    if not accounts:
        raise ServiceValidationError("没有可用的米家极客版网关（集成尚未加载成功）")
    all_hubs: list[tuple[str, str, GeekHub]] = []
    for eid, account in accounts.items():
        hubs = getattr(account, "hubs", {})
        for did, hub in hubs.items():
            all_hubs.append((eid, did, hub))
    if not all_hubs:
        raise ServiceValidationError("没有可用的米家极客版网关（集成尚未加载成功）")

    device_id = _normalize_device_id(device_id)
    if device_id:
        device = dr.async_get(hass).async_get(device_id)
        if device is None:
            raise ServiceValidationError(f"找不到网关设备 {device_id!r}")
        matches = [
            (eid, did, hub)
            for eid, did, hub in all_hubs
            if (DOMAIN, _hub_identifier(eid, did)) in device.identifiers
        ]
        if len(matches) == 1:
            return matches[0][2]
        if not matches:
            raise ServiceValidationError(f"设备 {device_id!r} 不属于米家极客版变量管理")
        labels = ", ".join(_hub_label(did, hub) for _eid, did, hub in matches)
        raise ServiceValidationError(f"设备 {device_id!r} 匹配到多个网关：{labels}")

    if len(all_hubs) == 1:
        return all_hubs[0][2]
    labels = ", ".join(_hub_label(did, hub) for _eid, did, hub in all_hubs)
    raise ServiceValidationError(
        "配置了多个米家极客版网关，请用 device_id 选择网关设备：" + labels
    )


def _format_error(err: Exception, action_label: str) -> dict[str, Any]:
    """把业务/接口异常转成结构化返回字段（不抛异常打断自动化）。

    从网关 JSON-RPC 错误消息中尽量提取数值错误码 code（例如 -10004），方便在模板里判断。
    """
    raw_msg = str(err.args[0]) if isinstance(err, KeyError) and err.args else str(err)
    msg = f"{action_label}: {raw_msg}" if action_label else raw_msg
    code: int | None = None
    m = re.search(r"['\"]code['\"]\s*:\s*(-?\d+)", raw_msg)
    if m:
        try:
            code = int(m.group(1))
        except ValueError:
            code = None
    _LOGGER.info("米家极客版服务返回错误（不中断流程）: %s", msg)
    return {"ok": False, "error": msg, "code": code}


async def _async_get_variable(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    name = call.data[ATTR_NAME]
    scope = call.data.get(ATTR_SCOPE)
    try:
        res = await hass.async_add_executor_job(hub.get_variable, name, scope)
    except Exception as err:  # noqa: BLE001 - 业务错误统一放入返回信息
        return {
            **_format_error(err, f"读取变量 {name!r} 失败"),
            "name": name,
            "scope": scope,
            "value": None,
        }
    return {
        "ok": True,
        "scope": res.get("scope"),
        "id": res.get("id"),
        "value": res.get("value"),
    }


async def _async_set_variable(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    name = call.data[ATTR_NAME]
    scope = call.data.get(ATTR_SCOPE)
    value = call.data[ATTR_VALUE]
    try:
        res = await hass.async_add_executor_job(hub.set_variable, name, value, scope)
    except Exception as err:  # noqa: BLE001 - 业务错误统一放入返回信息
        return {
            **_format_error(err, f"设置变量 {name!r} 失败"),
            "name": name,
            "scope": scope,
            "value": value,
        }
    return res


async def _async_list_variables(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    scope = call.data.get(ATTR_SCOPE)
    try:
        res = await hass.async_add_executor_job(hub.list_variables, scope)
    except Exception as err:  # noqa: BLE001 - 业务错误统一放入返回信息
        return {
            **_format_error(err, "获取变量列表失败"),
            "scope": scope,
            "variables": [],
        }
    ret: dict[str, Any] = {"ok": True, "variables": res}
    # 未指定 scope 时底层会遍历多个作用域，部分作用域失败时透出警告信息，不吞掉
    if not scope:
        warnings = list(getattr(hub.client, "last_list_errors", None) or [])
        if warnings:
            ret["warnings"] = warnings
    return ret


async def _async_list_automations(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    name = call.data.get(ATTR_NAME)
    scope = call.data.get(ATTR_SCOPE)
    try:
        graphs = await hass.async_add_executor_job(hub.list_automations)
    except Exception as err:  # noqa: BLE001 - 业务错误统一放入返回信息
        return {
            **_format_error(err, "获取自动化列表失败"),
            "automations": [],
        }
    if name:
        graphs = [g for g in graphs if g.get("name") == name or name in str(g.get("name") or "")]
    if scope:
        graphs = [g for g in graphs if g.get("scope") == scope]
    return {"ok": True, "automations": graphs}


async def _async_get_status(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    try:
        status = await hass.async_add_executor_job(hub.get_status)
    except Exception as err:  # noqa: BLE001 - 业务错误统一放入返回信息
        return {**_format_error(err, "获取状态失败"), "status": {}}
    return {"ok": True, "status": status}


async def _async_refresh_passcode(hass: HomeAssistant, call: ServiceCall) -> ServiceResponse:
    hub = _resolve_hub(hass, call.data.get(ATTR_DEVICE_ID))
    try:
        code = await hass.async_add_executor_job(hub.client.refresh_passcode)
    except Exception as err:  # noqa: BLE001 - 遵循约定：业务失败返回错误信息而不抛异常
        return _format_error(err, "刷新登录码失败")
    st = hub.client.passcode_status()
    ts = st.get("fetched_at_ts")
    return {
        "ok": True,
        "passcode": str(code),
        "fetched_at": datetime.fromtimestamp(ts).astimezone().isoformat() if ts else None,
    }


def async_register_services(hass: HomeAssistant) -> None:
    """注册全部服务（只注册一次，在 async_setup 中调用）。"""
    if hass.services.has_service(DOMAIN, SERVICE_GET_VARIABLE):
        return

    async def handle_get_variable(call: ServiceCall) -> ServiceResponse:
        return await _async_get_variable(hass, call)

    async def handle_set_variable(call: ServiceCall) -> ServiceResponse:
        return await _async_set_variable(hass, call)

    async def handle_list_variables(call: ServiceCall) -> ServiceResponse:
        return await _async_list_variables(hass, call)

    async def handle_list_automations(call: ServiceCall) -> ServiceResponse:
        return await _async_list_automations(hass, call)

    async def handle_get_status(call: ServiceCall) -> ServiceResponse:
        return await _async_get_status(hass, call)

    async def handle_refresh_passcode(call: ServiceCall) -> ServiceResponse:
        return await _async_refresh_passcode(hass, call)

    hass.services.async_register(
        DOMAIN,
        SERVICE_GET_VARIABLE,
        handle_get_variable,
        schema=GET_VARIABLE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_SET_VARIABLE,
        handle_set_variable,
        schema=SET_VARIABLE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_LIST_VARIABLES,
        handle_list_variables,
        schema=LIST_VARIABLES_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_LIST_AUTOMATIONS,
        handle_list_automations,
        schema=LIST_AUTOMATIONS_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_GET_STATUS,
        handle_get_status,
        schema=GET_STATUS_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_REFRESH_PASSCODE,
        handle_refresh_passcode,
        schema=REFRESH_PASSCODE_SCHEMA,
        supports_response=SupportsResponse.OPTIONAL,
    )
    _LOGGER.debug("米家极客版服务已注册")