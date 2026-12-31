# 通用变更验证与恢复（Agent 路径）

在原有受控 Nginx 补丁之外，普通文件变更和服务重启/重载也可以绑定宿主机 `health_checks` 端点做变更后验证。只支持原生 Linux Agent、`own: true` 控制面和单步变更；SSH、本机连接器、批处理仍不支持。

## 文件变更

支持 `file.write`（目标必须已存在，带 `base_sha256`）、`file.patch`、`file.append`，在 `params.verification` 中传：

- `endpoint`：宿主机健康检查 ID；
- `policy_sha256`：该端点配置按 `json.dumps(spec, sort_keys=True, separators=(',', ':'))` 编码后的 SHA-256；
- `rollback`：`manual` 或 `restore_base`。

流程：

1. 控制面把带验证的步骤展开为 `__verified_file_v1__`，仍走文件预览和审批双摘要（`payload_sha256` + `result_sha256`）。
2. Agent 重新计算当前预览并核对审批结果哈希，记录基线健康状态；基线不是 HTTP 2xx 时不写入。
3. 写入一次，确认落盘内容等于预览结果；约 5 秒后连续探测两次。2xx 且文件未被外部改动记为 `VERIFIED`。
4. 只有连续两次 5xx、写入已确认、选择 `restore_base` 且当前内容与 inode/元数据未漂移时，才恢复任务读取到的原字节，结果为 `RESTORED_UNVERIFIED`（文件已恢复但变更失败，服务不再次验证）。
5. 取消、超时、非 5xx、外部漂移或 `manual` 都只报告失败阶段，不自动恢复。进程中断或目录同步不确定时按未知处理，不重放。

文件变更仍受原有路径拒绝、审批、账号切换和备份规则约束；`file.restore` 不使用此自动恢复路径。

## 服务变更

支持 `service.restart` 和 `service.reload`，`rollback` 只允许 `manual`（重启/重载没有可靠的通用逆操作，平台不假装能自动恢复旧状态）。

1. 展开为 `__verified_service_v1__`，无需文件预览，但审批必须带匹配的 `payload_sha256`（省略或正确均可，错误哈希 409）。
2. Agent 检查基线健康，执行一次已批准的服务动作，约 5 秒后连续探测两次。
3. 2xx 记为 `VERIFIED`；连续 5xx 记为 `UNHEALTHY_MANUAL`，其余异常按具体阶段报告，由人工决定恢复方式。

## 边界

- 只验证配置的固定健康端点，不执行任意探测 URL；探测目标由宿主机管理员配置，模型只能引用端点 ID。
- 自动恢复只针对本次任务实际读取并写入的文件字节，不协调外部 root 写入工具；同一文件不要并行使用外部配置管理。
- 本机制保证“不把不确定写入当成功、不自动重放”，不是 exactly-once，也不替代人工对生产变更的判断。
