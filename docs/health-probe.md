# 受控服务健康探测（默认关闭）

由宿主机管理员在以 root 运行的原生 Linux Agent 的本地配置中填写 `health_checks`。本机配置须由 root 管理，不可由运维账号、控制面或模型修改。示例（请改为自己管理的服务）：

```json
{
  "health_checks": {
    "app-ready": {
      "user": "ops",
      "ip": "127.0.0.1",
      "port": 8080,
      "protocol": "http",
      "path": "/ready"
    }
  }
}
```

端点 ID 由小写字母开头，最多 48 字符，其余仅可用小写字母、数字、下划线或连字符。最多配置 32 个端点。`user` 必须在本地 `allowed_users` 中，UID/GID 均非 0，且账号能读取 Agent 的 worker 源码；不要为此放宽配置文件权限。`ip` 必须是固定、规范写法的单个地址；`port` 必须是整数。协议可选 `tcp`、`tls`、`http`、`https`。HTTP/HTTPS 必填固定 `path`，不支持查询串、请求头/体、认证、跳转、任意请求方法。仅 HTTP(S) 端点会发起固定 GET；请使用无副作用的健康路径。

可选的 `host` 是由管理员固定的完整域名。每次探测都通过系统解析器（可能包括 hosts 文件）检查域名是否只解析到配置中的单一 IP；结果为空或地址不符时不连接。实际套接字始终连固定 IP；名字仅用于解析、HTTP Host 和 TLS 服务端身份校验。轮询 DNS、多地址服务及自动 IP 漂移不适用。TLS 使用系统信任链验证，不开放忽略证书错误或自带 CA 的任务参数。

控制面需配置为本地 `own: true`，轮次还需通过资产账号授权、只读名单及禁用名单检查。模型除通用 `asset_id`、`run_as` 外只能传 `endpoint`，不能提交主机名、IP、端口、路径或批量清单。不允许经 SSH、本机执行器、批量读取或解密重读；审计保留工具和端点 ID，具体目标以宿主机配置为准。

| 工具 | 结果 |
|---|---|
| `health_dns` | 仅有 `host` 时可用；确认解析结果与固定 IP 一致 |
| `health_tcp` | 检查固定 IP:端口是否能建立 TCP 连接，不发应用数据 |
| `health_tls` | 仅 TLS/HTTPS；验证握手及服务端身份 |
| `tls_certificate_expiry` | 仅 TLS/HTTPS；在握手、身份和信任链验证成功后，额外返回叶证书 `not_after_unix`（Unix 秒、UTC）。过期、不受信或身份不匹配时不给日期；不发送 HTTP 请求 |
| `health_http` | 仅 HTTP/HTTPS；只返回 HTTP 状态码，不返回头或正文，2xx 视为健康 |

每个 Agent 进程最多同时执行 2 项；同一 IP:端口每 5 秒最多一次，多个端点 ID 共享限制。单次总时限最多 5 秒，子进程以非 root 账号运行，不保留附加组。`status: succeeded` 表示获得了检查结果，不代表服务健康：例如 `{"state":"http_302","healthy":false}` 或 `{"state":"timeout","healthy":false}`。拒绝、取消或执行器不可用则返回任务错误。

Linux 隔离冒烟：在 Agent 源码目录以 root 运行 `python3 -m tools.smoke_health_probe`。脚本只绑定临时回环端口，验证 HTTP/TCP、降权、限频与超时回收；不需要访问公网。
