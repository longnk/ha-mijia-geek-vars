"""Button platform：一键刷新极客版登录码的诊断按钮。"""

from __future__ import annotations

from typing import Any

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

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
        MijiaGeekRefreshPasscodeButton(entry, hub_cfgs.get(did, {}), hub)
        for did, hub in account.hubs.items()
    )


class MijiaGeekRefreshPasscodeButton(ButtonEntity):
    """按一下向云端领取一个未被集成使用的新登录码并更新「登录码」传感器（不断开当前长连接）。"""

    _attr_name = "刷新登录码"
    _attr_icon = "mdi:refresh"
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(
        self, entry: ConfigEntry, hub_cfg: dict[str, Any], hub: GeekHub
    ) -> None:
        self._entry = entry
        self._hub_cfg = hub_cfg
        self._hub = hub
        did = str(hub_cfg.get(CONF_HUB_DID) or hub.hub_did or "")
        self._attr_unique_id = entity_unique_id(did, "refresh_passcode")
        self.entity_id = entity_id_for("button", did, "refresh_passcode")
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, f"{entry.entry_id}_{did}")},
            name=str(hub_cfg.get(CONF_NAME) or hub.name or entry.title),
            manufacturer=MANUFACTURER,
            model=str(hub_cfg.get(CONF_MODEL) or "米家自动化极客版"),
            configuration_url=hub_web_url(hub),
        )

    def press(self) -> None:
        try:
            self._hub.client.refresh_passcode()
        except Exception as err:  # noqa: BLE001 - 按钮点击无返回通道，弹窗提示失败原因
            raise HomeAssistantError(f"刷新登录码失败: {err}") from err