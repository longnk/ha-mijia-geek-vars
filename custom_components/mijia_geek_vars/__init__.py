"""米家极客版变量管理（mijia_geek_vars）Home Assistant 集成。"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady

from .const import CONF_LOGIN_MODE, CONF_USERNAME, DOMAIN
from .hub import GeekAccount, GeekHub, split_entry_config
from .services import async_register_services

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.BINARY_SENSOR, Platform.SENSOR, Platform.BUTTON]

NOTIFICATION_TITLE = "米家极客版变量管理：小米账号登录已失效"


def _relogin_notification_id(entry: ConfigEntry) -> str:
    return f"{DOMAIN}_{entry.entry_id}_relogin"


async def _notify_create(
    hass: HomeAssistant, message: str, title: str, notification_id: str
) -> None:
    persistent_notification.async_create(hass, message, title, notification_id)


async def _notify_dismiss(hass: HomeAssistant, notification_id: str) -> None:
    persistent_notification.async_dismiss(hass, notification_id)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """注册服务（domain 级，只做一次）。"""
    hass.data.setdefault(DOMAIN, {})
    async_register_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """按账号配置建立其下所有中枢网关的加密长连接，并启动后台保活。"""
    account_cfg, hubs_cfg = split_entry_config(entry.data, entry.options)
    if not hubs_cfg:
        raise ConfigEntryNotReady("配置中没有可用的中枢网关")

    entry_name = str(
        account_cfg.get(CONF_USERNAME)
        or entry.data.get(CONF_USERNAME)
        or entry.title
    )
    notif_id = _relogin_notification_id(entry)

    # ---- 账号登录态回调（可能从保活/重连后台线程触发，统一切回 HA 事件循环）----
    def _on_auth_failure(reason: str) -> None:
        """登录态失效（passToken 无法续签）：弹出持久通知（直到重新登录成功或用户手动关闭）。"""

        def _notify() -> None:
            message = (
                f"集成「{entry_name}」的小米账号登录已失效：{reason}\n\n"
                "请点击集成条目的「重新配置」重新登录。"
            )
            hass.async_create_task(
                _notify_create(hass, message, NOTIFICATION_TITLE, notif_id)
            )
            # 同时发起 HA 标准重新认证流程（已有进行中的 reauth 时该方法会自动忽略）
            try:
                entry.async_start_reauth(hass)
            except Exception:  # noqa: BLE001
                _LOGGER.exception("发起小米账号重新认证流程失败")

        hass.loop.call_soon_threadsafe(_notify)

    def _on_auth_recovered() -> None:
        """换票恢复正常后移除之前的失效提示。"""

        def _dismiss() -> None:
            hass.async_create_task(_notify_dismiss(hass, notif_id))

        hass.loop.call_soon_threadsafe(_dismiss)

    def _create_and_start_hubs() -> dict[str, GeekHub]:
        created: dict[str, GeekHub] = {}
        try:
            for did, hub_cfg in hubs_cfg.items():
                cfg: dict[str, Any] = {**account_cfg, **hub_cfg}
                cfg[CONF_LOGIN_MODE] = account_cfg.get(CONF_LOGIN_MODE) or "xiaomi"
                cfg["hub_did"] = did
                hub = GeekHub(
                    cfg,
                    on_auth_failure=_on_auth_failure,
                    on_auth_recovered=_on_auth_recovered,
                )
                created[did] = hub
                hub.start()
            return created
        except Exception:
            for hub in created.values():
                try:
                    hub.stop()
                except Exception:  # noqa: BLE001
                    pass
            raise

    try:
        hubs = await hass.async_add_executor_job(_create_and_start_hubs)
    except Exception as err:  # noqa: BLE001
        _LOGGER.error(
            "连接米家极客版网关失败: %s "
            "（若提示账号登录态失效：请查看通知并点击集成条目的「重新配置」重新登录小米账号；"
            "若为握手限流请等待 2~3 分钟后再试）",
            err,
        )
        raise ConfigEntryNotReady(f"连接极客版网关失败: {err}") from err

    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = GeekAccount(
        entry.entry_id, account_cfg, hubs
    )
    # 启动成功说明当前凭据可用，清掉之前可能残留的账号失效持久通知
    await _notify_dismiss(hass, notif_id)
    entry.async_on_unload(entry.add_update_listener(_async_update_listener))
    try:
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except Exception:
        hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
        for hub in hubs.values():
            await hass.async_add_executor_job(hub.stop)
        raise
    for did, hub in hubs.items():
        _LOGGER.info(
            "已连接米家极客版网关 %s（%s，端口: %s，保活间隔: %.0fs）",
            hub.host,
            hub.name or did,
            hub.client.port,
            20,
        )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """卸载实体平台、断开长连接、停止保活。"""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        account: GeekAccount | None = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
        if account is not None:
            for hub in account.hubs.values():
                await hass.async_add_executor_job(hub.stop)
        await _notify_dismiss(hass, _relogin_notification_id(entry))
    return unload_ok


async def _async_update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """选项（账号/网关地址）修改后重载集成，重新建立连接。"""
    await hass.config_entries.async_reload(entry.entry_id)