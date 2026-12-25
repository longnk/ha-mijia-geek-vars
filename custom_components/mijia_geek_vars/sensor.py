"""Sensor platform"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.components.sensor import SensorEntity

from .const import CONF_HUB_DID, CONF_MODEL, CONF_NAME, DOMAIN, MANUFACTURER
from .entity_naming import entity_id_for, entity_unique_id
from .hub import GeekAccount, GeekHub, entry_hubs, hub_web_url


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    account: GeekAccount = hass.data[DOMAIN][entry.entry_id]
    hub_cfgs = entry_hubs(entry)
    async_add_entities(
        MijiaGeekPasscodeSensor(entry, hub_cfgs.get(did, {}), hub)
        for did, hub in account.hubs.items()
    )


class MijiaGeekPasscodeSensor(SensorEntity):
    """显示一个未被集成自身连接使用的 6 位登录码（保留前导零的字符串）。

    集成握手会单独领取并消耗一个登录码，建连成功后再额外领取一个未使用的码供展示；
    无论是手动按钮/服务刷新，还是自动建连/重连后的展示码刷新，都会实时推送到实体。
    """

    _attr_name = "登录码"
    _attr_icon = "mdi:key-variant"
    # 不设置 entity_category，归入普通「传感器」分类（不再放到「诊断」里）
    _attr_should_poll = False

    def __init__(
        self, entry: ConfigEntry, hub_cfg: dict[str, Any], hub: GeekHub
    ) -> None:
        self._entry = entry
        self._hub_cfg = hub_cfg
        self._hub = hub
        did = str(hub_cfg.get(CONF_HUB_DID) or hub.hub_did or "")
        self._hub_did = did
        self._attr_unique_id = entity_unique_id(did, "passcode")
        self.entity_id = entity_id_for("sensor", did, "passcode")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}_{did}")},
            name=str(hub_cfg.get(CONF_NAME) or hub.name or entry.title),
            manufacturer=MANUFACTURER,
            model=str(hub_cfg.get(CONF_MODEL) or "米家自动化极客版"),
            configuration_url=hub_web_url(hub),
        )

    @property
    def native_value(self) -> str | None:
        code = self._hub.client.passcode_status().get("passcode")
        return str(code) if code else None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        st = self._hub.client.passcode_status()
        ts = st.get("fetched_at_ts")
        fetched_iso = datetime.fromtimestamp(ts).astimezone().isoformat() if ts else None
        return {
            "fetched_at": fetched_iso,
            "last_fetch_error": st.get("last_fetch_error"),
            "auto_code": st.get("auto_code"),
            "hub_did": self._hub_did,
            "host": self._hub.host,
            "entry_id": self._entry.entry_id,
        }

    @callback
    def _schedule_write(self) -> None:
        self.async_write_ha_state()

    def _on_passcode_changed(self) -> None:
        # 回调可能在后台取码/重连线程中触发，切回 HA 事件循环线程写状态
        self.hass.loop.call_soon_threadsafe(self._schedule_write)

    async def async_added_to_hass(self) -> None:
        self._hub.client.add_passcode_listener(self._on_passcode_changed)

    async def async_will_remove_from_hass(self) -> None:
        self._hub.client.remove_passcode_listener(self._on_passcode_changed)