# Magpie 接入说明：iKuai 认证计费 MCP

## MCP 注册

Magpie 配置文件：

```text
C:\Users\NGA79\.config\magpie\library.json
```

MCP 名称：

```text
ikuai-auth-billing
```

当前接入 Codex，源码目录：

```text
C:\Users\NGA79\important\important\work-space\md\ikaui认证计费mcp
```

## 环境变量

```text
PYTHONPATH=C:\Users\NGA79\important\important\work-space\md\ikaui认证计费mcp\src
IKUAI_BASE_URL=https://192.168.216.1
# 可选：逗号分隔的 hostname/IP 白名单；生产环境建议配置
# IKUAI_ALLOWED_HOSTS=192.168.216.1,ikuai.example.internal
IKUAI_USERNAME=<iKuai 管理用户名>
IKUAI_PASSWORD=<iKuai 管理密码>
IKUAI_TLS_VERIFY=false
IKUAI_FIXED_IP_TYPE=0
IKUAI_WRITE_USERNAME_PREFIX=mcp-test-20261229-
IKUAI_ALLOW_PRODUCTION_WRITES=false
```

`IKUAI_BASE_URL` 必须是 HTTPS 根地址（hostname/IP 必填，只允许空路径或 `/`），不能带 query 或 fragment；HTTP 会被拒绝。未设置 `IKUAI_ALLOWED_HOSTS` 时允许自定义 HTTPS 主机，设置后必须是逗号分隔白名单中的 hostname/IP。生产环境建议配置 `IKUAI_ALLOWED_HOSTS`，并在重启后核对目标，避免凭据误发。当前 Magpie 默认目标保持 `https://192.168.216.1`，所有目标都会先登录建立认证会话。

`IKUAI_ALLOW_PRODUCTION_WRITES` 默认是 `false`，仅接受严格的 `true` 或 `false`。测试前缀账号在 false 时仍可写；非前缀正式账号只有显式设置为 `true` 才会进入写入流程。清空 `IKUAI_WRITE_USERNAME_PREFIX` 不能绕过 false。启用前必须复核目标身份、变更内容、回滚/人工核查方案和审计风险；开启后仍保留 prepare/confirm、身份复核、allowlist、审计及写后回读。

`IKUAI_TLS_VERIFY=false` 是因为当前内网 iKuai 证书按 IP 访问时无法通过主机名校验。只应在受控内网使用，不要因此把服务暴露到公网。

凭据可以在 Magpie 的本地环境变量界面填写，不要发到聊天，不要提交到 Git，不要写入项目文档或日志。

## 当前验证结果

Magpie 通过 iKuai 登录会话实测：

- 登录成功。
- 健康检查成功。
- 账号列表成功读取。
- 目标 iKuai 账号总数：1666。
- 初始化同步已写入本地 SQLite。

## 存量同步与冲突报告

MCP 新增两个只读工具：

- sync_inventory：使用已登录的 iKuai 会话分页读取全部账号和套餐，安全字段在一个 SQLite 事务中同步到 persons、accounts、packages，幂等更新固定 IP 池的 allocated/available 状态。
- report_ip_conflicts：分页读取账号并报告重复 IP、池外真实 IPv4、vpn动态组字段，同时区分启用和停用账号；工具本身不写 SQLite。

同步失败会回滚本地事务。两个工具都只调用 iKuai 只读 show 动作，不调用 confirm 或 iKuai 写接口。重复 IP、池外地址不会被自动释放或重分配；池内账号 IP 发生正常变更时，旧地址可变为 available，新地址变为 allocated。

同步字段使用 allowlist，密码、Token、Cookie、Authorization、登录 payload 和 pppuser.csv 都不会保存或输出。生产开关继续保持：

    IKUAI_ALLOW_PRODUCTION_WRITES=false

## 本地数据库

默认数据库：

```text
ikuai_auth_billing.sqlite3
```

可以用 `IKUAI_DATABASE_PATH` 指向独立绝对路径。数据库包含账号同步、安全 IP 池状态、账单记录和审计记录；不包含密码、Token 或 Cookie。

## 安全限制

- 默认目标为 `https://192.168.216.1`；自定义目标必须通过 `IKUAI_BASE_URL` 的 HTTPS 校验，生产环境建议同时配置 `IKUAI_ALLOWED_HOSTS`。
- 写操作默认只允许 `mcp-test-20261229-` 前缀账号；正式账号必须显式开启 `IKUAI_ALLOW_PRODUCTION_WRITES=true`。
- confirm 操作才会执行写入。
- 未确认动作返回 `interface_action_pending`。
- 不读取或复制 `pppuser.csv`。
- 不输出密码、Token、Cookie 或登录 payload。
- 存量同步失败必须保持 SQLite 原状态；先查看 report_ip_conflicts，再人工处理冲突。

## 生效方式

修改配置后重启或重新加载 Magpie，再重启 Codex 会话。MCP 启动入口是：

```text
python -m ikuai_auth_billing.server
```
