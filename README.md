# iKuai Auth Billing MCP

这是 iKuai 认证计费 MCP。它不会读取、复制或输出 `pppuser.csv`，也不会把凭据或开户密码写入文件。开户写入仅通过明确的二次确认工具执行。

## 安装与运行

建议使用 Python 3.10+ 虚拟环境：

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Git Bash: source .venv/Scripts/activate
python -m pip install -r requirements.txt
python -m ikuai_auth_billing.server
```

配置只来自环境变量（`.env` 可由 python-dotenv 加载，但不要把真实值提交到仓库）：

```text
IKUAI_BASE_URL=https://192.168.216.1
IKUAI_USERNAME=<username>
IKUAI_PASSWORD=<password>
```

`IKUAI_BASE_URL` 必须是 `https://192.168.216.1`；地址来自环境变量，不硬编码到源码。不要把真实用户名、密码、Token、Cookie 或管理员凭据提交到仓库。

不要将真实地址、用户名、密码、cookie、token 或 Authorization 写入 README、源代码、测试、日志或提交历史。

## 部署限制与数据边界

- `ikuai_auth_billing.sqlite3` 是运行时本地数据库，包含账号同步结果、地址池状态、计费记录和审计日志；禁止提交到 Git 仓库。
- 新环境不需要旧数据库即可启动。首次启动会自动创建 SQLite 文件、表结构和固定 IP 地址池，但不会带入旧环境的账号缓存或历史记录。
- 账号查询以目标 iKuai 的实时接口为准；本地 SQLite 主要用于地址池预留、写操作审计和计费记录。
- 可通过 `IKUAI_DATABASE_PATH` 指定新环境的数据库路径，建议使用独立的绝对路径。
- `IKUAI_BASE_URL` 通过环境变量读取，但当前代码只允许 `https://192.168.216.1`，这是防止误操作其他 iKuai 设备的安全限制，不是可随意切换的通用地址参数。
- 如果将来需要支持其他 iKuai，必须先修改地址校验、登录会话判断、测试和文档，并采用显式地址白名单；不能只修改环境变量后直接连接。

## 已确认的 iKuai 只读动作

以下四个 `POST /Action/call` JSON 请求已由真实 iKuai Network 请求确认：

- 健康检查：`func_name=sysstat`, `action=show`, `TYPE=verinfo,cpu,memory,stream,cputemp`（payload 严格固定，不接受任意 `TYPE`）


- 账号列表：`func_name=pppuser`, `action=show`, `TYPE=total,data`, `limit=0,20`
- 在线用户：`func_name=ppp_online`, `action=show`, `TYPE=data,total`, `FINDS=username,name,ip_addr,mac,phone,comment`, `limit=0,20`
- 套餐：`func_name=ppp_package`, `action=show`, `TYPE=data`

账号搜索、`search_people` 和 `get_account` 不会猜测远端过滤动作：先按 `total` 和 `limit/offset` 遍历已确认的账号列表的全部页面，再在本地过滤。因此搜索覆盖停用账号（包括 `enabled=no`），也覆盖跨页账号；不会因为停用而隐藏记录。全量遍历有页数和记录数上限，且检测分页不前进，避免死循环。账号数据始终转换为不含密码字段的安全摘要；分页仍受 1-100 的上限约束。姓名是精确匹配时，`get_account(name=...)` 若命中多个账号会返回 `ambiguous`，不会擅自选择。若 iKuai 的 `total` 表示有记录但返回空页，则返回 `invalid_response`/`partial`，不会误报 `not_found`。

## 工具与安全边界

MCP 暴露：

- `check_ikuai_health`：调用固定的 `sysstat/show` 只读动作，返回脱敏的 firmware/version、CPU、memory_used、CPU 温度、连接数和上下行摘要；Result 非 `30000`、缺字段或超时都返回安全错误，不伪造健康。该检查只代表 iKuai `/Action/call` 返回成功且关键字段可解析，不代表网络业务完全正常。
- `get_account`：按 `username` 或 `name` 精确查询；姓名命中多个账号时返回 `ambiguous` 和安全候选摘要。
- `search_people`：按姓名精确或模糊搜索账号列表，只返回 `username`、`name`、`ip_addr`、`enabled/status`、到期字段等安全字段。
- `search_accounts`
- `list_accounts`：明确的只读基础查询，支持 `limit`/`offset`，返回 `total` 和安全账号摘要。
- `get_account_by_name`：姓名精确查询；同名返回 `ambiguous`。
- `prepare_open_account`：校验开户参数并生成不含密码的安全预览；姓名已有账号时要求确认，username 已存在时拒绝。
- `confirm_open_account`：只有调用此工具才表示用户二次确认。它使用一次性 `preview_id` 执行开户；返回 `execution_id`。写前重新精确检查 username，重复调用返回 `conflict`，不会重复创建。
- `prepare_disable_account` / `confirm_disable_account`：停用账号的预览与二次确认工具；confirm 才执行真实写入。

## 已确认的写动作与安全语义

写入边界只允许三个固定动作，禁止任意 `func_name`/`action` 透传：`pppuser/add`、`pppuser/paylog_add` 和 `pppuser/down`。停用动作严格只发送 `{"param":{"id":"<account-id>"}}`，不接受其他字段。`prepare_disable_account` 只按 username 或 name 读取并生成预览；姓名多匹配返回 `ambiguous`，未找到返回 `not_found`。只有 `confirm_disable_account` 才会执行写入，执行前再次只读核对 id、username、name；已停用账号返回 `already_disabled` 且不重复发送 down。成功后回读 `pppuser/show` 验证停用状态，返回 username/name/id/status，不返回密码。固定 IP 仅允许 `192.168.220.2` 到 `192.168.220.62`；动态 IP 的表单语义尚未确认，因此开户会返回 `pending`，不猜测 `ip_type` 或 `ip_addr`。开户成功后才写开户缴费日志，并只读回 `pppuser/show` 验证 `username/name/ip_addr/enabled`。若 paylog 写入失败，返回 `partial_failure`、username 和下一步，不会假装完整成功。密码只用于 add 请求，日志、异常和 MCP 返回均脱敏且不落盘、不回显。
- `list_expiring_accounts`
- `list_online_users`
- `list_packages`
- `list_ip_pool`：固定返回 `192.168.220.2` 至 `192.168.220.62`，共 61 个地址。
- prepare_renew_account / confirm_renew_account：先复核账号身份和续费规则，confirm 按 pppuser/edit -> pppuser/paylog_add -> pppuser/show 执行并回读验证。
- prepare_change_password / confirm_change_password：密码只在进程内存中保留到 confirm，使用 pppuser/edit 并回读验证，密码不会进入返回值、日志或 SQLite。
- `prepare_allocate_fixed_ip`：只校验上述 61 个地址并生成预览，不绑定账号。

`limit`/`offset` 是通用分页参数。默认使用 Network 已确认的 `0,20`；调用方可覆盖分页，但 `limit` 最大为 100，且不能传入猜测的过滤字段。账号到期筛选兼容 `expires`、`expires_at`、`expire_time`；值为 `0` 表示无到期时间，不会列入即将到期。

`list_online_users` 解析 `Data.data` 和 `Data.total`；`list_packages` 解析 `Data.data`。iKuai `Result` 不为 `30000` 时返回安全错误并保留脱敏后的结果码和错误信息，不把错误响应当作成功数据。

所有 MCP 返回值和日志都递归脱敏字段名中包含 `passwd`、`password`、`token`、`cookie`、`authorization` 的值。

`list_ip_pool` 只计算地址池，不读取 CSV，也不根据历史账号推断占用状态。

## 验证

```bash
PYTHONPATH=src python -m pytest -vv tests
python -m compileall -q src tests
```

测试覆盖：精确请求 payload、`Data` 响应解析、递归敏感字段脱敏、非 `30000` 错误、跨页账号搜索、停用账号按姓名/账号查询、多页总数与分页边界、空页 `invalid_response`、到期筛选及默认分页边界、网络/超时错误、幂等 confirm、写后验证失败、paylog 部分失败、MCP 工具注册和参数边界。搜索和 `list_accounts` 覆盖停用账号及跨页查询，所有账号结果均为不含 `passwd/password/token/cookie` 的安全摘要。

默认测试全部使用 `httpx.MockTransport`，不访问真实 iKuai 写接口，也不读取或复制 `pppuser.csv`。真实只读连通性测试没有默认入口；如需执行，必须由运维显式提供环境变量并单独运行，严禁携带写工具。

真实写操作边界：开户、停用、续费、改密码、固定 IP 绑定和动态转固定都必须经过 prepare/confirm。续费使用已捕获的 pppuser/edit -> pppuser/paylog_add -> pppuser/show 序列，改密码只使用 pppuser/edit，固定 IP 写入只使用已确认的 pppuser/edit 字段。未确认或未配置准确动作语义时仍返回 pending，不伪造成功。

`prepare_open_account` 只预览，不执行写请求；`confirm_open_account` 才执行已确认的两个写动作。测试使用内存 transport，不访问真实 iKuai，也不创建第二个真实账号。

本项目不读取或复制 `pppuser.csv`，不输出真实凭据，不回显开户密码。


## Current safety and persistence behavior

The MCP tool list also includes:

- prepare_renew_account / confirm_renew_account: identity recheck, explicit from_expiry or from_now rule, exact pppuser/edit then pppuser/paylog_add then pppuser/show sequence, package/amount/cycle audit fields, and partial_failure handling.
- prepare_change_password / confirm_change_password: uses the confirmed pppuser/edit action, keeps the password only in process memory until confirm, never returns or persists it, and verifies the account after writing.
- prepare_allocate_fixed_ip / confirm_allocate_fixed_ip: reserves the first available address in 192.168.220.2 through 192.168.220.62 in SQLite with a transaction lock. Explicit addresses are range and conflict checked.
- prepare_convert_dynamic_to_fixed / confirm_convert_dynamic_to_fixed: rechecks the dynamic account, reserves an address in order, and uses pppuser/edit only after IKUAI_FIXED_IP_TYPE is explicitly configured from the UI/Network capture.

The SQLite store contains persons, accounts, ip_pool, packages, billing_records, and operation_logs. Runtime settings use ikuai_auth_billing.sqlite3 by default; set IKUAI_DATABASE_PATH to choose another persistent file. Unit tests that construct Settings directly without a database path use an in-memory database. Unknown iKuai actions are never guessed or sent.


Runtime writes default to the test-only scope IKUAI_WRITE_USERNAME_PREFIX=mcp-test-20261229-; set the variable explicitly when reviewing the scope. All confirmed write workflows reject usernames outside that prefix. pppuser/edit accepts one exact captured account object field set and rejects extra fields; its password field is redacted in logs and responses. Set IKUAI_FIXED_IP_TYPE only to the value captured from the target iKuai fixed-IP form. The implementation never infers that value.

## iKuai 3.7.5 登录会话

目标设备的登录 Network 请求已确认使用 POST /Action/login。JSON 请求只包含以下字段：

    username=<环境变量中的用户名>
    passwd=MD5(密码)
    pass=Base64("salt_11" + password)
    remember_password="true"

IKuaiClient 在创建的 httpx.AsyncClient 生命周期内保存登录返回的 Cookie；Cookie 只存在进程内，不写入日志、SQLite、审计记录或 MCP 返回值。登录成功必须同时满足登录响应 Result == 10000 和响应带有 Set-Cookie；/Action/call 仍严格要求 Result == 30000。凭据缺失、登录失败或 Cookie 缺失都会返回 authentication_error，不会发送 /Action/call。

如果 /Action/call 返回 HTTP 401/403、重定向到登录页，或明确表示登录会话失效，客户端会清除旧 Cookie，重新登录一次并只重试原请求一次。第二次仍失败时返回 authentication_error，不会继续发送请求或伪造业务结果。日志只记录成功/失败状态，不记录登录 payload、密码、Cookie 或 Token。

认证 mock 覆盖登录成功、登录失败、Cookie 缺失、只读请求复用会话、会话失效后一次重登录和凭据缺失。当前开发 shell 未注入 IKUAI_USERNAME/IKUAI_PASSWORD，因此本次回归未对真实 192.168.216.1 完成带凭据的登录验证。
