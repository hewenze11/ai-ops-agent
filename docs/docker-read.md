# 宿主机 Docker 只读（默认关闭）

只支持已由管理员安装、以 root 运行的 Linux 原生 Agent，以及本机 root 所有的 `/run/docker.sock`（Docker API 1.44）。不要给普通运维账号加 `docker` 组或挂载此 socket 到 Agent 容器；Docker socket 本身仍有完整 daemon 权限，Agent 仅在应用层使用固定 GET 接口。此功能不改变 socket 权限，不适用于 SSH、控制面本机、rootless Docker 或容器版 Agent。

在 root 所有、权限 `0600` 的 Agent 本地配置中加入一项 `docker_read`：

```json
{
  "docker_read": {
    "ops": {
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": "metadata",
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": "logs"
    }
  }
}
```

示例 ID 须替换为管理员在该宿主机上取得的真实完整 ID，例如 `docker ps -a --no-trunc`。账户必须在 Agent 的 `allowed_users` 中且 UID 非 0，不得拥有 Docker socket 所属组。每个账号最多 16 个 ID，不接受名字、短 ID 或通配符；容器重建后须重新授权。删除配置即撤销，按现有 Agent 配置管理流程生效。控制面配对需由宿主机管理员配置为 `own: true`；控制面侧仍需匹配资产账号、会话授权、只读名单，并受禁用名单约束。旧名单可由管理员更新，平台不会改写用户自定义名单。

| 工具 | 作用 |
|---|---|
| `docker_list` | 只列出已授权且仍存在的 ID 与状态，不调用全宿主容器列表 |
| `docker_status` | 单个 ID 的状态与健康状态 |
| `docker_inspect` | 仅补充镜像 ID、OOM 标记、退出码、重启次数，不返回原始 inspect、环境变量、挂载或启动命令 |
| `docker_stats` | 单次采样：累计 CPU 纳秒、内存用量与上限，不启用持续采集 |
| `docker_logs` | 仅 `logs` 授权；读取最近 1–200 行（默认 50），返回本机脱敏文本，不支持 follow、reveal 或原始归档 |

总读取时间上限 10 秒，每次 Engine 响应最多 512 KiB，日志内容最多 32 KiB，单行最多 4096 字符；超限、异常编码或读到格式不完整的数据返回错误，不返回半截日志。脱敏识别常见凭据形态及本地凭据原值，**不能保证识别所有敏感内容**。默认只授 `metadata`，不要给可能写入个人信息或任意敏感文本的应用开通日志。

隔离测试机预装 `alpine:3.20` 时，可在 Agent 源码根目录以 root 运行 `python3 -m tools.smoke_docker_read`。脚本只创建并清理两个临时容器，不拉镜像、不接入网络或现有服务。
