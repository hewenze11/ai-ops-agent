# 受控文件补丁：健康验证与恢复（API）

目前仅支持一个 `file.patch`，目标必须已由宿主机管理员加入 `scoped_nginx_patches`，内容仍受该功能的数值指令限制。仅支持原生 Linux Agent 和本地标记 `own: true` 的控制面。同一非 root 账号须获准使用 `health_checks` 中的 HTTP/HTTPS 端点，且通过控制面的会话授权和工具名单。旧 Agent 不识别新的固定程序标识，会拒绝而不是按普通补丁写入。不支持 SSH、本机连接器、批处理或服务重载。

在 `file.patch` 的 `params` 中，除 `path`、`base_sha256`、`edits` 外，加入 `verification`：`endpoint` 是配置中的端点 ID；`policy_sha256` 是对应配置对象经 Python `json.dumps(spec, sort_keys=True, separators=(',', ':'))` 编码为 UTF-8 后的 SHA-256；`rollback` 必须是 `manual` 或 `restore_base`。端点配置变更使现有审批无法使用。不要使用有副作用的探测路径；探测要能反映本次变更，否则即使得到 2xx，也不能证明 Nginx 已加载新配置。

1. Agent 只读计算 Diff 并持久化预览回执。审核 `GET /api/v1/tasks/{task_id}` 的 Diff 和 `payload.steps[0].params.verification`。
2. `POST /api/v1/tasks/{task_id}/approve` 的 JSON 同时传 `payload_sha256`（任务 `payload.approval.payload_sha256`）和 `result_sha256`（`previews[0].result_sha256`），可选 `reason`。新版控制台的任务详情和聊天审批卡会在审批时带上两组完整摘要；旧客户端只发原因会被拒绝。
3. 新领单仍用原任务 UUID、但使用新 `claim_id`。Agent 检查自身的预览回执、原文和预览结果，记下写入意图；只有基线 HTTP 2xx 才写入。写入后不自动重试，等待约 5 秒再查。若 2xx 且无漂移，记 `VERIFIED`；第一次 5xx 再等约 5 秒查一次。
4. 只有连续两次 5xx、写入确认持久、明确选了 `restore_base` 且安装后的内容和文件元数据仍匹配时，才恢复该任务实际读取的原字节。回执 `RESTORED_UNVERIFIED` 表示文件已恢复、但变更仍失败，服务没有被再次验证。`manual`、取消、超时、其他状态或漂移都不会自动恢复。

生产使用时，配置和 journal 须由 root 所有，普通账号不能写入其文件或父目录。`<journal>/<uuid>.preview.json` 与 `<journal>/<uuid>.json` 分开保存，`<journal>/<uuid>/verification.json` 留存阶段和哈希。进程中断、目录同步不确认或无法确定写入/恢复结果时，不从中间状态重放；按未知结果处理，人工核对状态与文件。该机制不能保证 exactly-once，也不能协调不遵守 Agent 锁的外部 root 写入工具。不要在同一文件上并行使用外部配置管理。

Linux 隔离验收：从非 root 可读取的源码目录，以 root 运行 `python3 -m tools.smoke_verified_patch /var/lib/aiops-verify-XXXXXXXX`（参数必须是新建、root 所有的专用目录）。测试只使用隔离片段和临时回环 HTTP 服务，需有 `nobody` 账号；不得指向真实配置目录。

控制面与 Linux Agent 的隔离联调还覆盖了：缺少或错误审批哈希时无写入领单；正常批准后获得 `VERIFIED`；两次 HTTP 503 后实际恢复旧字节并获得 `RESTORED_UNVERIFIED`；批准后、首次写入前由外部修改文件时返回 `VERIFIED_PATCH_BASE_CHANGED`，不产生写入意图，不覆盖新内容。三个用例均核对了实际文件、属主/属组/模式和控制面审计。联调使用模拟模型与临时回环实例，仅在测试进程中将路径匹配限定到独立夹具，未运行或重载 Nginx。新版控制台任务详情的批准操作也已在真实浏览器验收：显示完整 Diff 和两个摘要，批准后显示 `VERIFIED`，并核对了实际文件与审计。聊天审批卡覆盖在前端回归里。

真实 OpenAI 兼容模型隔离验收：使用独立角色 Key，模型成功消费原生 Agent 的 `read_file` 结果并据此答复；给定完整 `propose_change` 参数（含管理员提供的验证策略哈希）时生成补丁提议，原生 Agent 生成 Diff，浏览器任务详情停在待人工审批。未批准、无执行领单、无写入或验证探测。仅用自然语言描述参数的一轮未到待审批；不把该结果外推为模型能自行发现验证策略或稳定生成参数。
