"""Constants for 米家极客版变量管理 (mijia_geek_vars) integration."""

from __future__ import annotations

DOMAIN = "mijia_geek_vars"
MANUFACTURER = "Xiaomi"

# ---- 配置项 ----
CONF_HOST = "host"
CONF_PORT = "port"
CONF_LOGIN_MODE = "login_mode"
CONF_USER_ID = "user_id"
CONF_PASS_TOKEN = "pass_token"
CONF_CUSER_ID = "cuser_id"
CONF_DEVICE_ID = "device_id"
CONF_HUB_DID = "hub_did"
CONF_HUB_DIDS = "hub_dids"
CONF_HUBS = "hubs"
CONF_NAME = "name"
CONF_MODEL = "model"
CONF_LOGIN_METHOD = "login_method"
CONF_USERNAME = "username"
CONF_PASSWORD = "password"
CONF_CAPTCHA = "captcha"
CONF_REFRESH_CAPTCHA = "refresh_captcha"
CONF_CODE = "code"
CONF_RESEND = "resend"
CONF_QR_CONFIRM = "qr_confirm"

MODE_XIAOMI = "xiaomi"

LOGIN_METHOD_PASSWORD = "password"
LOGIN_METHOD_QR = "qr"

PORT_AUTO = "auto"

# ---- 服务 ----
SERVICE_GET_VARIABLE = "get_variable"
SERVICE_SET_VARIABLE = "set_variable"
SERVICE_LIST_VARIABLES = "list_variables"
SERVICE_LIST_AUTOMATIONS = "list_automations"
SERVICE_GET_STATUS = "get_status"
SERVICE_REFRESH_PASSCODE = "refresh_passcode"

ATTR_DEVICE_ID = "device_id"
ATTR_ENTRY_ID = "entry_id"
ATTR_HUB_DID = "hub_did"
ATTR_NAME = "name"
ATTR_SCOPE = "scope"
ATTR_VALUE = "value"