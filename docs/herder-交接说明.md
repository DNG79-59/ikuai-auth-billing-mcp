# iKuai 认证计费 MCP：Herder 交接说明

## 1. 项目目标

开发一个面向 iKuai 认证计费日常工作的 MCP，让 agent 能够安全地按人员和账号执行查询、开户、停用、续费、改密码、固定 IP 分配等业务操作。

**唯一目标设备：** `https://192.168.216.1`

严禁误用任何非目标设备。测试账号只能使用本目标设备上明确创建的 mcp-test-20261229- 前缀账号，不得触碰源业务账号。

### 部署与配置边界

- `IKUAI_BASE_URL` 从环境变量读取，但当前实现只接受 `https://192.168.216.1`；它不是可直接切换任意 iKuai 的参数。
- 若未来支持其他地址，必须同时调整配置校验、`IKuaiClient` 登录会话判断、测试和部署文档，并采用显式地址白名单。
- `ikuai_auth_billing.sqlite3` 是本地运行时数据库，不得提交；新环境可自动创建空数据库、表结构和 IP 地址池，但不会继承旧账号缓存或历史记录。
- 使用 `IKUAI_DATABASE_PATH` 指向新环境独立的数据库文件，建议使用绝对路径。

## 2. 当前已经完成

- FastMCP 项目骨架和环境变量配置。
- 目标地址校验：只允许 `https://192.168.216.1`。
- 账号只读查询：
  - `list_accounts`
  - `get_account`
  - `get_account_by_name`
  - `search_accounts`
  - `search_people`
  - `list_expiring_accounts`
- 搜索支持跨页，并包含已停用账号。
- 同名账号返回 `ambiguous`，不会擅自选择。
- 在线用户、套餐和固定 IP 池查询。
- 健康检查 `check_ikuai_health` 已接通真实只读动作：
  - `sysstat/show`
  - `TYPE=verinfo,cpu,memory,stream,cputemp`
- 开户预览、二次确认开户、开户缴费日志、写后回读验证。
- 停用预览、二次确认停用、写后回读验证。
- 写动作 allowlist、幂等检查、部分失败状态和异常脱敏。
- 所有密码、Token、Cookie、Authorization 等敏感字段禁止返回、记录或写入项目。
- 当前测试已通过：48 项；`compileall` 已通过。

## 3. 已确认的 iKuai 接口动作

### 只读

```text
sysstat/show
pppuser/show
ppp_online/show
ppp_package/show
```

### 已验证写入

```text
pppuser/add
pppuser/paylog_add
pppuser/down
```

所有动作都必须集中在 allowlist 中，不能让 agent 任意传入 `func_name`、`action` 或远端过滤字段。

## 4. 待 Herder 完成的功能

### 4.1 续费

实现：

```text
prepare_renew_account
confirm_renew_account
```

要求：

- 先按账号或姓名查询并确认唯一账号。
- 展示旧到期时间、新到期时间、套餐、金额和续费周期。
- 续费规则要明确区分：从当前到期时间续，还是从当前时间续。
- 未确认真实 iKuai 续费动作前，`confirm` 必须保持 `interface_action_pending`，不能猜接口。
- 续费成功后必须回读验证到期时间。
- 金额、套餐和续费周期写入审计记录。

### 4.2 修改密码

实现：

```text
prepare_change_password
confirm_change_password
```

要求：

- 密码只进入请求内存，不进入预览、日志、异常、测试输出或 MCP 返回。
- 修改前按账号或姓名唯一确认。
- 未确认真实 iKuai 修改密码动作前不得发送 HTTP。
- 失败时只返回脱敏错误。

### 4.3 固定 IP 分配和动态转固定

实现：

```text
prepare_allocate_fixed_ip
confirm_allocate_fixed_ip
prepare_convert_dynamic_to_fixed
confirm_convert_dynamic_to_fixed
```

固定 IP 地址池：

```text
192.168.220.2 ~ 192.168.220.62
共 61 个地址
```

要求：

- 按地址顺序分配第一个空闲地址。
- 不能只根据临时查询判断占用；需要持久化地址池状态。
- 多 agent 并发时必须加锁，防止重复分配。
- 指定 IP 时检查范围、占用、保留和禁用状态。
- 写入后回读 iKuai 账号，验证账号、姓名、IP、IP 模式。
- 未确认动态 IP 和绑定固定 IP 的真实动作前，保持 pending。

### 4.4 持久化和审计

当前地址池状态不能只保存在进程内。建议使用 SQLite 起步，至少包含：

```text
persons
accounts
ip_pool
packages
billing_records
operation_logs
```

写操作必须记录：

- execution_id
- 操作人/调用来源
- 目标账号和人员
- 变更前后摘要
- iKuai 返回结果
- 成功、失败或 partial_failure
- 时间

绝不记录密码和 Token。

### 4.5 集成测试

继续使用 mock transport 覆盖：

- 正常查询
- 分页
- 停用账号搜索
- 同名账号冲突
- 开户成功
- paylog 部分失败
- 停用成功
- 续费和改密码已接入确认工作流；未确认动作或认证失败时返回 pending/authentication_error
- 固定 IP 冲突
- 并发分配
- 超时、错误响应和写后验证失败

真实设备写操作只能在用户明确指定测试账号、目标设备和动作后执行。

## 5. 运行与验证

```bash
python -m pip install -r requirements.txt
set IKUAI_BASE_URL=https://192.168.216.1
set IKUAI_USERNAME=<通过安全方式注入>
set IKUAI_PASSWORD=<通过安全方式注入>

python -m pytest -vv
python -m compileall -q src tests
```

Git Bash 环境变量写法：

```bash
export IKUAI_BASE_URL=https://192.168.216.1
export IKUAI_USERNAME='通过安全方式注入'
export IKUAI_PASSWORD='通过安全方式注入'
```

不要把真实环境变量写入 README、源码、测试、`.env` 提交文件或日志。

## 6. 交付标准

- 所有 MCP 工具能通过 FastMCP 注册和启动。
- 目标设备始终为 `192.168.216.1`。
- 所有写操作都经过 prepare/confirm 二阶段。
- 写操作有 allowlist、身份复核、幂等保护、审计和回读验证。
- 未确认的 iKuai 动作返回 pending，不猜测成功。
- 密码、Token、Cookie 永不出现在输出和日志。
- 测试通过，编译通过。
- README 与实际工具清单保持一致。


## Real UI capture update (2026-12-29)

The target UI/Network capture confirmed the following additional allowlisted action and sequence. These values are restricted to the test account workflow and are never arbitrary passthrough fields.

- pppuser/edit: exact full account object field set is required. It includes id, username, passwd, enabled, ppptype, bind_ifname, share, auto_mac, upload, download, bind_vlanid, packages, comment, auto_vlanid, ip_addr, mac, address, name, phone, cardid, ip_type, pppoev6_wan, start_time, create_time, expires, and feemoney.
- Renewal sequence: pppuser/edit -> pppuser/paylog_add -> pppuser/show.
- Renewal edit uses the full captured account object and updates only the approved expiry/package/fee fields. Paylog uses name, username, packname, feemoney, action=套餐续费, and comment.
- Change password uses the same exact edit allowlist and replaces only passwd in process memory. The password is never returned, logged, audited, or persisted.
- Runtime writes default to IKUAI_WRITE_USERNAME_PREFIX=mcp-test-20261229-. The test account used during capture was mcp-test-20261229-01 with id 1667; source accounts are outside the write scope.
- IKUAI_FIXED_IP_TYPE must be populated only from the captured target UI/Network value. The code keeps fixed-IP writes pending when this value is absent and never infers it.

## iKuai 3.7.5 authentication session update (2026-12-29)

The target UI/Network login request is confirmed as POST /Action/login. The JSON fields are username, passwd, pass, and remember_password. passwd is the MD5 hex digest of the password. pass is the base64 encoding of salt_11 + password; it does not include username. remember_password is the string true.

IKuaiClient keeps the returned Cookie only in the in-memory httpx.AsyncClient lifetime. The login is accepted only when the login response Result is 10000 and the response includes Set-Cookie; /Action/call still requires Result 30000. Missing credentials, rejected login, invalid login response, or missing Cookie returns authentication_error and prevents /Action/call.

When an action response is HTTP 401/403, redirects to the login page, or explicitly reports an expired login session, the client clears the old Cookie, logs in once, and retries the original action once. A second session failure returns authentication_error. Passwords, login payloads, Cookies, and Tokens are excluded from logs, audit rows, SQLite, and MCP responses.

Mock coverage is in tests/test_auth.py: login success, login rejection, missing Cookie, session reuse across read calls, one re-login after expiration, and missing credentials. The current development shell has no IKUAI_USERNAME or IKUAI_PASSWORD configured, so authenticated access to 192.168.216.1 has not yet been verified in this run. No real write action was sent by the authentication tests.
