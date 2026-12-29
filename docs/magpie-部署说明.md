# Magpie 接入说明：iKuai 认证计费 MCP

已将 `ikuai-auth-billing` 注册到：

```text
C:\Users\NGA79\.config\magpie\library.json
```

当前启用对象：

- Agent：`codex`
- 目标设备：`https://192.168.216.1`
- 项目源码：`C:\Users\NGA79\important\important\work-space\md\ikaui认证计费mcp`
- 写操作测试前缀：`mcp-test-20261229-`
- 固定 IP 类型：`0`

## 凭据

Magpie 配置没有写入管理员用户名和密码。需要通过 Magpie/Windows 的安全环境变量注入：

```text
IKUAI_USERNAME=<iKuai 管理用户名>
IKUAI_PASSWORD=<iKuai 管理密码>
```

不要把凭据写进 `library.json`、源码、README、日志或提交记录。

## 生效

保存配置后，重启或重新加载 Magpie，再重启 Codex 会话。MCP 名称为：

```text
ikuai-auth-billing
```

## 当前安全限制

- 目标地址固定为 `192.168.216.1`。
- 写操作默认只允许 `mcp-test-20261229-` 前缀账号。
- 未确认的 iKuai 动作仍返回 `interface_action_pending`。
- MCP 不读取或复制 `pppuser.csv`。
- 密码、Token、Cookie 不进入 MCP 返回、日志或审计记录。
