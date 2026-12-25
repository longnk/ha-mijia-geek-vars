# 米家极客版变量管理（Home Assistant 自定义集成）

把米家「自动化极客版」的变量接入 Home Assistant，通过服务接口来查询/修改变量值。


## 安装
> 需要 Home Assistant 2024.11 或更新版本。HACS 可把项目根目录作为自定义仓库添加。
### 使用HACS安装（推荐）
1. 确保您的Home Assistant已安装[HACS](https://hacs.xyz/)
2. 在HACS中添加此仓库作为自定义仓库：[![Add Repository to HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=longnk&repository=ha-mijia-geek-vars&category=integration)
   - 进入HACS > 集成
   - 点击右上角的三个点，选择"自定义仓库"
   - 添加URL `https://github.com/longnk/ha-mijia-geek-vars`，类别选择"Integration"
3. 在HACS中搜索"米家极客版变量管理"并安装

### 手动安装
1. 下载最新代码
2. 解压并把 `custom_components/mijia_geek_vars` 整个目录复制到 Home Assistant 配置目录下的 `custom_components/` 中。
3. 重启 Home Assistant。


## 配置

### 添加集成

1. 进入 **设置 → 设备与服务 → 添加集成**，搜索「米家极客版变量管理」。
2. **登录小米账号**：填写小米账号（小米 ID、手机号或邮箱）与密码。
3. **选择中枢网关**：从列表中选择要接入的网关；
4. 提交后集成会测试连接，成功后创建条目。

账号密码只用于本次登录，不会保存。

### 修改配置

集成条目 → **配置 → 选项**：可以重新登录小米账号、更换中枢网关、修改网关 IP 或集成名称，保存后集成自动重载。

### 实体

- **连接状态（binary_sensor）**：`on` 已连接，`off` 已断开；属性包含网关 IP、端口、最近连接错误、最近账号失效原因等。
- **登录码（sensor）**：显示一个未被集成自身使用的 6 位登录码（保留前导零），属性 `fetched_at` 为领取时间、`last_fetch_error` 为最近取码错误。登录码为一次性且有时效，建议使用前刷新。
- **刷新登录码（button）**：向小米云端领取一个新的未使用登录码并更新传感器。

## 服务

通用参数 `scope`：`global` 表示全局变量；填规则 ID（如 `R1234567890123`）表示该自动化的局部变量。

| 服务 | 用途 | 参数 |
|---|---|---|
| `mijia_geek_vars.get_variable` | 查询变量值 | `name` 必填；`scope` 可选，省略时自动查找 |
| `mijia_geek_vars.set_variable` | 设置变量值 | `name`、`value` 必填；`scope` 可选，省略时自动查找 |
| `mijia_geek_vars.list_variables` | 列出变量 | `scope` 可选：`global` 只列全局变量，规则 ID 只列该自动化局部变量，省略列出全部 |
| `mijia_geek_vars.list_automations` | 列出自动化及局部变量 | `scope` 可选，按规则 ID 过滤；`name` 可选，按自动化名称过滤 |
| `mijia_geek_vars.refresh_passcode` | 领取新的未使用登录码 | 无 |
| `mijia_geek_vars.get_status` | 查看连接状态 | 无 |

返回示例：

```json
{"ok": true, "scope": "global", "id": "xxx", "value": 26}
```

```json
{"ok": true, "passcode": "012345", "fetched_at": "2026-12-25T19:40:00+08:00"}
```

### 调用示例

```yaml
# 设置全局变量
action: mijia_geek_vars.set_variable
data:
  name: 回家模式
  value: "1"

# 读取某条自动化规则的局部变量
action: mijia_geek_vars.get_variable
data:
  name: 回家模式
  scope: R1000000000001
response_variable: result

# 列出全部自动化及其局部变量
action: mijia_geek_vars.list_automations
response_variable: autos

# 刷新登录码并在当前流程中使用
action: mijia_geek_vars.refresh_passcode
response_variable: pc

# 在模板里使用读取结果
action: notify.persistent_notification
data:
  message: "当前回家模式 = {{ result.value }}，登录码 = {{ pc.passcode }}"
```

## 参考项目
- [MIJIA_GEEK](https://github.com/ChishFoxcat/MIJIA_GEEK)
- [EzMiGeek](https://github.com/Ezer521/EzMiGeek)
- [hass-xiaomi-miot](https://github.com/al-one/hass-xiaomi-miot)
