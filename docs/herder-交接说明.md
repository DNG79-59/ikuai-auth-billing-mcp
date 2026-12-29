# iKuai 认证计费 MCP：Herder 交接说明

## 目标

在唯一目标设备 `https://192.168.216.1` 上，为 agent 提供安全的认证计费操作。

禁止使用其他 iKuai 地址。写操作默认只允许测试账号前缀：

```text
mcp-test-20261229-
```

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

当前测试已通过 61 项。Magpie/Codex 真实只读验证已通过健康检查和账号列表读取。
