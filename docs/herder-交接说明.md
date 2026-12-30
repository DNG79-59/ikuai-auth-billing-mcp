# iKuai 认证计费 MCP：Herder 交接说明

## 目标

默认目标设备为 `https://192.168.216.1`，也可通过 `IKUAI_BASE_URL` 指向自定义 iKuai。该变量必须是 HTTPS、包含 hostname/IP，且只能是空路径或 `/`；HTTP、其他路径、query 和 fragment 会被拒绝。可选 `IKUAI_ALLOWED_HOSTS` 使用逗号分隔 hostname/IP 白名单，设置后目标 hostname 必须命中；未设置时允许自定义 HTTPS 主机，但生产环境建议始终配置白名单，避免凭据误发到错误主机。所有合法目标都必须先登录建立会话。

Magpie 当前目标保持 `https://192.168.216.1`。生产写入开关保持 `IKUAI_ALLOW_PRODUCTION_WRITES=false`。禁止读取 CSV、输出凭据或执行未确认的真实写操作。写操作默认只允许测试账号前缀：

```text
mcp-test-20261229-
```

正式账号写入由 `IKUAI_ALLOW_PRODUCTION_WRITES` 显式控制，默认值为 `false`，仅接受严格的 `true`/`false`。设置为 `true` 也不会绕过 prepare/confirm、身份复核、allowlist、审计和写后回读。清空 `IKUAI_WRITE_USERNAME_PREFIX` 不能作为开关：当该变量为空且开关为 false 时，非测试账号仍必须拒绝。启用前要完成目标账号、变更内容、回滚/人工核查和审计风险复核。

## 已完成能力

### 认证与只读

- iKuai 登录会话已接通。
- 登录请求：`POST /Action/login`。
- `passwd=MD5(password)`。
- `pass=Base64("salt_11" + password)`。
- 登录成功码：`10000`。
- 业务接口成功码：`30000`。
- Cookie 仅存在于进程内存。
- 会话失效最多自动重登录一次。
- 健康检查、账号列表、姓名搜索、在线用户、套餐和到期筛选已完成。

### 账号业务

- 开户 prepare/confirm。
- 开户缴费日志。
- 停用 prepare/confirm。
- 续费 prepare/confirm。
- 修改密码 prepare/confirm。
- 所有写操作都有身份复核、allowlist、幂等保护、审计和写后回读。

### 固定 IP

固定地址池：

```text
192.168.220.2 ~ 192.168.220.62
```

已确认 iKuai 语义：

```text
动态：ip_type=1，ip_addr=""
固定：ip_type=0，ip_addr="指定地址"
```

已实现：

- 地址池 SQLite 持久化。
- 事务锁和顺序分配。
- 指定地址范围、占用、保留和禁用校验。
- 动态转固定 prepare/confirm。
- 写后回读验证。

### 存量同步工具

- sync_inventory 使用现有认证会话分页读取全部账号和套餐。
- 只把安全字段写入 SQLite 的 persons、accounts、packages，并在一个本地事务中更新固定 IP 池的 allocated/available 状态。
- 读取或本地写入失败会回滚；不调用 confirm，也不调用任何 iKuai 写动作。
- report_ip_conflicts 只读远端并报告重复 IP、池外真实 IPv4、vpn动态组字段，结果带有启用/停用状态。
- 冲突 IP 和池外地址只保留报告，不自动释放、回收或重分配；正常的池内 IP 变更可以把旧地址恢复为 available。
- 不读取或复制 pppuser.csv；密码、Token、Cookie 和登录载荷不落盘。

## 真实联调记录

真实测试账号仅用于联调，不是生产账号：

```text
mcp-test-20261229-01
```

已真实验证：

- 开户和开户记录。
- 修改密码。
- 续费序列：`pppuser/edit -> pppuser/paylog_add -> pppuser/show`。
- 停用。
- 动态模式：`ip_type=1, ip_addr=""`。
- 动态转固定：`ip_type=0, ip_addr=192.168.220.7`。

生产账号写权限没有开放。

## 存量同步

已从目标 iKuai 只读同步到本地 SQLite：

```text
账号：1666
人员：1599
固定 IP 池：61
已占用地址：19
套餐：0
```

只同步安全字段，不同步密码、Token、Cookie。发现的问题：

- 5 组真实 IP 重复；
- 15 个池外真实 IP；
- `vpn动态组` 为地址组字段，不是固定 IP。

不要自动回收或修复这些冲突，先人工确认。

## 仍需保持的约束

- 不读取或复制 `pppuser.csv`。
- 不输出密码、Token、Cookie 或登录 payload。
- 未确认动作返回 pending，不猜测成功。
- 不操作源业务账号。
- 测试账号使用完毕后停用，不删除源账号。
- SQLite 文件不提交 Git。

## 验收

```bash
PYTHONPATH=src python -m pytest -vv tests
python -m compileall -q src tests
```

当前测试已通过 77 项，并覆盖默认目标、自定义 HTTPS 主机、地址校验、allowed_hosts 和多目标登录会话。Magpie/Codex 真实只读验证已通过健康检查和账号列表读取；本次变更未执行真实 iKuai 写操作，也未读取 CSV。
