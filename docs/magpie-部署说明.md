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
IKUAI_USERNAME=<iKuai 管理用户名>
IKUAI_PASSWORD=<iKuai 管理密码>
IKUAI_TLS_VERIFY=false
IKUAI_FIXED_IP_TYPE=0
IKUAI_WRITE_USERNAME_PREFIX=mcp-test-20261229-
```

`IKUAI_TLS_VERIFY=false` 是因为当前内网 iKuai 证书按 IP 访问时无法通过主机名校验。只应在受控内网使用，不要因此把服务暴露到公网。

凭据可以在 Magpie 的本地环境变量界面填写，不要发到聊天，不要提交到 Git，不要写入项目文档或日志。

## 当前验证结果

Magpie 通过 iKuai 登录会话实测：

- 登录成功。
- 健康检查成功。
- 账号列表成功读取。
- 目标 iKuai 账号总数：1666。
- 初始化同步已写入本地 SQLite。

## 本地数据库

默认数据库：

```text
ikuai_auth_billing.sqlite3
```

可以用 `IKUAI_DATABASE_PATH` 指向独立绝对路径。数据库包含账号同步、安全 IP 池状态、账单记录和审计记录；不包含密码、Token 或 Cookie。

## 安全限制

- 目标地址固定为 `192.168.216.1`。
- 写操作默认只允许 `mcp-test-20261229-` 前缀账号。
- confirm 操作才会执行写入。
- 未确认动作返回 `interface_action_pending`。
- 不读取或复制 `pppuser.csv`。
- 不输出密码、Token、Cookie 或登录 payload。

## 生效方式

修改配置后重启或重新加载 Magpie，再重启 Codex 会话。MCP 启动入口是：

```text
python -m ikuai_auth_billing.server
```
