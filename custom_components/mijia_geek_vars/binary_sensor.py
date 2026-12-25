"""Binary sensor platform：极客版网关连接状态实体。"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import CONF_HUB_DID, CONF_MODEL, CONF_NAME, DOMAIN, MANUFACTURER
from .entity_naming import entity_id_for, entity_unique_id
from .hub import GeekAccount, GeekHub, entry_hubs, hub_web_url

# 定期刷新属性里的错误信息 / 退避秒数（is_on 属性本身直接实时读取内存连接状态）
SCAN_INTERVAL = timedelta(seconds=10)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """为账号条目下的每个中枢网关创建一个连接状态实体。"""
    account: GeekAccount = hass.data[DOMAIN][entry.entry_id]
    hub_cfgs = entry_hubs(entry)
    async_add_entities(
        MijiaGeekConnectionBinarySensor(entry, hub_cfgs.get(did, {}), hub)
        for did, hub in account.hubs.items()
    )


class MijiaGeekConnectionBinarySensor(BinarySensorEntity):
    """以「是否已连接极客版网关」为状态的实体（on=已连接，off=已断开）。

    断开时实体保持 available，状态显示为 off（已断开），而不是 unavailable，
    方便直接在自动化里做「掉线告警 / 恢复通知」触发条件。
    """

    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY
    _attr_name = "连接状态"
    _attr_should_poll = True

    def __init__(
        self, entry: ConfigEntry, hub_cfg: dict[str, Any], hub: GeekHub
    ) -> None:
        self._entry = entry
        self._hub_cfg = hub_cfg
        self._hub = hub
        self._status: dict[str, Any] = {}
        did = str(hub_cfg.get(CONF_HUB_DID) or hub.hub_did or "")
        self._hub_did = did
        self._attr_unique_id = entity_unique_id(did, "status")
        self.entity_id = entity_id_for("binary_sensor", did, "status")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}_{did}")},
            name=str(hub_cfg.get(CONF_NAME) or hub.name or entry.title),
            manufacturer=MANUFACTURER,
            model=str(hub_cfg.get(CONF_MODEL) or "米家自动化极客版"),
            configuration_url=hub_web_url(hub),
        )

    @property
    def is_on(self) -> bool:
        """连接状态实时读取客户端内存状态（True=已连接）。"""
        return bool(self._hub.client.is_connected())

    @property
    def available(self) -> bool:
        """断连时也要正常显示 off 状态，始终可用。"""
        return True

    def update(self) -> None:
        """由 HA 放入 executor 线程执行：读取本地连接状态字典（纯内存，不发网络请求）。"""
        try:
            self._status = self._hub.get_status()
        except Exception:  # noqa: BLE001
            self._status = {}

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        attrs: dict[str, Any] = dict(self._status or {})
        # 确保首次轮询前这些基础属性也齐全
        client_status = self._hub.get_status()
        for k, v in client_status.items():
            attrs.setdefault(k, v)
        attrs.update(
            {
                "connected": self.is_on,
                "hub_did": self._hub_did,
                "login_mode": self._hub.mode,
                "entry_id": self._entry.entry_id,
                "configured_port": str(self._hub.port),
            }
        )
        return attrs