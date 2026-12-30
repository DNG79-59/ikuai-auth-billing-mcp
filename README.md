# iKuai 认证计费 MCP

面向 iKuai 认证计费日常操作的 MCP。默认目标设备是：

```text
https://192.168.216.1
```

目标地址由 `IKUAI_BASE_URL` 配置，必须是 HTTPS、必须包含 hostname/IP，且只能使用空路径或 `/`；HTTP、其他路径、query 参数和 fragment 都会被拒绝。可选的 `IKUAI_ALLOWED_HOSTS` 是逗号分隔的 hostname/IP 白名单；设置后，`IKUAI_BASE_URL` 的 hostname 必须命中白名单。未设置白名单时允许自定义 HTTPS 主机，但生产环境强烈建议配置白名单，避免误连错误或不受信任的 iKuai。

Magpie 当前生产目标仍是 `https://192.168.216.1`；生产写入开关仍保持 `IKUAI_ALLOW_PRODUCTION_WRITES=false`。

MCP 不读取、复制或输出 `pppuser.csv`，不把密码、Token、Cookie 或管理员凭据写入代码、SQLite、日志和审计记录。

## 当前状态

当前版本已经完成并通过：

```text
77 passed
compileall passed
```

Magpie/Codex 的真实只读验证已通过：

- iKuai 登录成功
- 健康检查成功
- 账号列表读取成功
- 账号总数：1666

真实测试账号联调已完成：

- 开户和开户记录
- 修改密码
- 续费序列
- 停用
- 动态地址池 → 固定 IP
- 固定 IP 写后回读

生产账号写权限默认关闭，测试前缀账号默认只允许：

```text
mcp-test-20261229-
```

正式账号仅在 `IKUAI_ALLOW_PRODUCTION_WRITES=true` 时允许进入写入流程；即使开启，仍必须经过 prepare/confirm、身份复核、精确 allowlist、审计和写后回读。清空 `IKUAI_WRITE_USERNAME_PREFIX` 不是开关，开关为 false 时仍拒绝非测试账号。启用前必须确认目标账号、变更内容、回滚/人工核查方案和审计要求，避免误操作真实账号。

## 安装与运行

```bash
python -m venv .venv
python -m pip install -r requirements.txt
python -m ikuai_auth_billing.server
```

环境变量：

```text
IKUAI_BASE_URL=https://192.168.216.1
# 可选：仅允许目标 hostname 命中此逗号分隔白名单；生产环境建议配置
# IKUAI_ALLOWED_HOSTS=192.168.216.1,ikuai.example.internal
IKUAI_USERNAME=<iKuai 管理用户名>
IKUAI_PASSWORD=<iKuai 管理密码>
IKUAI_TLS_VERIFY=false
IKUAI_WRITE_USERNAME_PREFIX=mcp-test-20261229-
# 默认 false；正式账号写入前必须显式改为 true，并完成风险复核
IKUAI_ALLOW_PRODUCTION_WRITES=false
IKUAI_FIXED_IP_TYPE=0
IKUAI_DATABASE_PATH=<可选的 SQLite 绝对路径>
PYTHONPATH=<项目的 src 目录>
```

`IKUAI_TLS_VERIFY=false` 是因为当前 iKuai 管理证书按 IP 访问时无法通过 Python 的主机名校验；仅建议在受控内网使用。不要把真实凭据提交到仓库。

代码会强制校验 `IKUAI_BASE_URL` 为合法 HTTPS 根地址，并按 `IKUAI_ALLOWED_HOSTS`（若设置）限制 hostname。所有合法目标都会先调用 `/Action/login` 建立认证会话；不能只靠改地址绕过登录。自定义地址可能导致凭据发送到错误设备，生产环境请固定配置白名单并核对 TLS 信任设置。

## 登录会话

目标 iKuai 的登录动作已确认：

```text
POST /Action/login
```

字段规则：

```text
passwd = MD5(密码)
pass = Base64("salt_11" + 密码)
remember_password = "true"
```

登录成功码是 `10000`；业务 `/Action/call` 成功码是 `30000`。Cookie 只保留在当前 MCP 进程内存中，会话失效时最多自动重登录一次。

## MCP 工具

### 查询

```text
check_ikuai_health
list_accounts
get_account
get_account_by_name
search_accounts
search_people
list_expiring_accounts
list_online_users
list_packages
list_ip_pool
sync_inventory
report_ip_conflicts
```

账号查询支持跨页，并包含已停用账号。姓名多匹配返回 `ambiguous`，不会自动挑选账号。账号结果只返回安全摘要，不包含密码字段。

### 开户和停用

```text
prepare_open_account
confirm_open_account
prepare_disable_account
confirm_disable_account
```

所有写操作都必须经过 prepare/confirm，执行前复核账号身份，执行后回读验证。重复确认、账号冲突和部分失败都有明确状态。

### 续费和改密

```text
prepare_renew_account
confirm_renew_account
prepare_change_password
confirm_change_password
```

续费真实序列：

```text
pppuser/edit -> pppuser/paylog_add -> pppuser/show
```

改密码使用已确认的 `pppuser/edit`。密码只在进程内存中存在到 confirm，不进入日志、审计、SQLite 或 MCP 返回。

### 固定 IP

```text
prepare_allocate_fixed_ip
confirm_allocate_fixed_ip
prepare_convert_dynamic_to_fixed
confirm_convert_dynamic_to_fixed
```

地址池固定为：

```text
192.168.220.2 ~ 192.168.220.62
共 61 个地址
```

已确认的 iKuai 字段语义：

```text
动态：ip_type=1，ip_addr=""
固定：ip_type=0，ip_addr="指定地址"
```

本地 SQLite 使用事务锁分配地址，并在写入后回读账号验证。

## 存量同步

### MCP 工具

sync_inventory 使用当前 iKuai 认证会话，分页读取目标设备的全部账号和套餐，并在一个 SQLite 事务中更新 persons、accounts、packages 以及固定 IP 池状态。远端只调用只读 show 动作，不调用 confirm 或任何 iKuai 写接口。读取失败或本地事务失败都会回滚，不留下半次同步结果。

report_ip_conflicts 重新分页读取账号并只返回报告，不写 SQLite。报告分为重复 IP、池外真实 IPv4 和 vpn动态组字段，并为每条账号记录返回 enabled 布尔值与 state（enabled/disabled）。重复 IP 和池外地址不会被自动释放、回收或重分配。

同步只保留账号、人员和套餐的安全字段。密码、Token、Cookie、Authorization、原始登录载荷和其他未列入 allowlist 的字段不会写入 SQLite。

已执行一次只读初始化同步，数据库位置：

```text
ikuai_auth_billing.sqlite3
```

同步结果：

```text
账号：1666
人员：1599
固定 IP 池：61
已占用地址：19
套餐：0
```

同步只写入账号、人员、状态、IP、到期时间和套餐等安全字段，不同步密码。

同步发现并保留待人工处理的问题：

- 5 组真实 IP 重复，包括启用/停用混合情况；
- 15 个池外真实 IP；

同步会幂等更新固定池中可确认的 allocated/available 状态；账号 IP 从一个池内地址变更到另一个池内地址时，旧地址可恢复为 available，新地址标记为 allocated。冲突和池外真实地址只报告，不自动释放或修复。在人工确认冲突前，不要开放自动回收或重分配这些地址。
- `vpn动态组` 是地址组字段，不是 IP，不纳入固定 IP 冲突处理。

在人工确认冲突前，不要开放自动回收或重分配这些地址。

## 安全边界

- 写动作严格 allowlist，禁止任意 `func_name/action` 透传。
- 所有写操作必须二次确认、身份复核、审计和回读验证。
- 未确认动作不猜测成功，返回 `interface_action_pending`。
- 运行时默认仅允许写入测试账号前缀；正式账号必须显式设置 `IKUAI_ALLOW_PRODUCTION_WRITES=true`。
- `IKUAI_ALLOW_PRODUCTION_WRITES` 仅接受严格的 `true`/`false`，默认 `false`；清空测试前缀不能绕过关闭状态。
- 启用正式账号写入前必须完成目标身份、变更内容、回滚/人工核查和审计风险复核。
- 不读取或复制 CSV。
- 不输出密码、Token、Cookie、Authorization 或登录 payload。

## 验证

```bash
PYTHONPATH=src python -m pytest -vv tests
python -m compileall -q src tests
```

默认测试使用 MockTransport，不修改真实账号。当前测试为 69 项，覆盖同步分页、重复同步、IP 变更、重复/池外 IP、vpn 动态组、停用账号、失败回滚和无密码落盘。真实联调只允许使用隔离测试账号。
