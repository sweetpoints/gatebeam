# 告警与通知

通知由独立 worker 循环消费持久化 outbox，按资源、种类和指纹合并失败，并仅对状态转变创建通知。每个事件的 `notification/v1` consumer receipt 与 incident、transition、独立渠道 delivery 和 `notification.delivery` job 同事务提交。旧序号和重复事件不能重新激活已恢复的 incident。首次正常观测不发恢复通知。

先应用迁移 `00019_notifications.sql`，由 DBA 为通知 API 和 worker 登录配置所需对象权限。通知权限不包含 identity/ingress 任意写入、CA 或证书秘密能力；API/worker 的平台 jobs/audit 与当前身份/引用查询权限沿用既有独立能力。

API 配置 `notification_recipient` 为专用 age X25519 公钥。worker 配置相同公钥及 `notification_identity_file` 私钥文件；该身份必须独立于 API、CA、叶证书和证书提供商身份。API 没有通知解密能力，数据库仅保存密文。worker 缺少通知私钥配置时不发送，其他工作循环照常运行。通道未填写收件人会留下 `no_recipient` 结果，不假称成功。

`GET /alert-channels` 和 `GET /alerts` 使用当前交互管理员权限，只读、不消费 TOTP；响应不含密文、密码、Bot token、原始日志、provider response 或站点详情。各列表最多 100 条；`/alerts` 返回 `incidents` 和 `deliveries`，未配置渠道时仍可查看安全事件状态。`PUT /alert-channels` 创建或更新渠道，正文包含 `channel`、`expected_revision`、可选 `secret` 和新鲜 `totp`；新建 expected 为 0，更新附带 channel.id 和现有 revision。`channel.owner_id` 和 `channel.revision` 不允许由请求指定。新的 channel 必须提供 secret。更新省略 secret 时，只有凭据目标不变才保留已有密文：Telegram 的凭据目标是 `kind`；SMTP 是 `kind`、`host`、`port`、`tls_mode` 和 `username`，与该次写入所基于的已存 revision 逐值精确比较。凭据目标变化的更新必须在同一请求中提供新的非空 secret，否则返回 400 `invalid_request`，不写入、不审计、revision 不变。此规则对所有管理员相同，通道 owner 也不例外。`kind` 变化总是凭据目标变化；通道保持 Telegram 时，请求中的 `host`、`port`、`tls_mode` 和 `username` 无论是否提供、是否与已存值相同都不触发此规则（后台对所有通道都会提交这些字段，文档中的 Telegram 请求形状则省略它们）。修改 `enabled`、`recipient`、`from`、`site_ids` 或 `system` 可省略 secret。凭据目标变化并提供新 secret 时，只保存新 secret 的密文。通道 owner 固定为创建时的当前管理员账号，其他当前管理员可维护既有通道，适用同一 secret 规则，但不会变更 owner。

通道字段：`kind` 为 `telegram` 或 `smtp`，`enabled`、`recipient`，以及互斥的非空 `site_ids` 或 `system: true`。系统通道不接收站点、目标和证书告警；空 site scope 不表示全部站点。SMTP 另需 `host`、`port`、`tls_mode`（`starttls` 或 `implicit`）、`from`、可选 `username`；secret 是邮件认证密码。Telegram secret 是 Bot token，recipient 是数字 chat ID。SMTP 严格验证证书链和名称，TLS 完成前不 AUTH。worker 连接前只解析一次 `host`（IP 字面量即唯一答案），IPv4 映射的 IPv6 答案按 IPv4 判断；任一答案为 loopback、未指定地址、link-local（含 169.254.169.254）、`internal/platform/egress` 列出的 provider metadata 地址、multicast 或带 zone 的地址，或位于 worker 的保护列表内（管理 API 和健康监听等控制地址、`protected_networks`，以及 compose 节点本地网段，见 `docs/operations/edge.md`），该次投递即按发送失败处理，不建立连接；否则只连接已核验的地址，证书校验和 AUTH 仍使用配置的 `host` 名称。位于这些地址上的 SMTP 中继因此无法使用。Telegram 只访问固定 HTTPS provider，不跟随重定向。无任意正文、命令或 URL 输入。

secret 按通道行主键和凭据目标绑定封装。只有通道行和存储的凭据目标都与封装时一致，worker 才打开 secret；否则（包括早期版本按通道 ID 封装的旧标签），worker 不调用任何发送器，该次投递按发送失败处理，沿用下文的重试规则，不会记为已发送；审计、响应和 `/alerts` 不含解密或 provider 细节。

`POST /alert-channels/{id}/test` 只接受 `totp`，在审计与 job 提交后返回 202。它异步发送固定安全测试正文，API 不执行外部 I/O。所有写操作需要当前交互管理员、CSRF 和一次性 TOTP，并与审计同事务。停用也通过带新 expected_revision 的 PUT。

投递前以 identity → ingress → notification 顺序冻结当前权限和引用，检查 owner 当前 active/admin 状态、当前站点存在性、通道明确 scope，以及资源全部 draft/published 站点引用。创建者 session 到期不会中止持久通道；账号禁用、降权或 TOTP 重置为 pending 会拒绝发送。权限事务在网络 I/O 前结束；无法撤回已被外部渠道接受的在途消息。网络完成后再核对 lease 和当前渠道 revision；成功但渠道已变化记为 `accepted_previous_revision`。

每渠道独立最多 5 次尝试，失败退避 2、4、8、16 秒。已成功的 Telegram 不因 SMTP 失败重发。发送过程中崩溃或 provider 已接受而本地提交结果未知时，lease 到期后的重试可能重复发送；旧 attempt 标记 `commit_unknown`。这是可审计的至少一次尝试，不保证外部 exactly-once。禁用、范围拒绝、未配置收件人均留下明确终态。暂时无法查询权限时回滚 claim，保留 pending，不当作永久拒绝。

实际来源：

- I5 健康阈值沿用目标策略；成功样本和 DNS 失败均核对当前发布、目标绑定及采样序号。DNS 失败只推进观测序号，不改变有效路由或上次有效解析。
- P5 续期失败／恢复来自 lease-fenced Commit/Fail；到期阈值是 7 天，包括显式 published 历史修订和最多 1000 个当前已签发规格。新草稿不覆盖旧发布修订的告警指纹。
- O1 拒绝日志记录后，下一次无拒绝的已提交批次恢复。`site_id` 为 `""` 或 `management`、且通过有效日志其余全部检查的未归属行既不是拒绝记录，也不是畸形记录，不触发拒绝记录告警。采集延迟阈值为 60 秒：只有读后仍有未读字节时，计算最新已读有效日志或未归属行的时间与当前时间之差；无流量、无 backlog 不构成延迟。读取内容只有被拒绝的记录（没有有效日志，也没有未归属行）、仍有未读字节的批次属于未知延迟，保留既有延迟状态并由拒绝记录告警表示；仅在 backlog 已清空或重新获得低于阈值的有效时间观测时恢复。
- O1/O2 流水线故障采用拥有者的单调 outcome 序号。成功的实际日志批次、归档清单提交后的本地清理／源段退休完成和查询执行回执分别作为恢复依据；空闲轮询不伪造恢复。每个节点的日志容量告警（fingerprint `capacity`）以该节点的采集轮询为依据：某次轮询发现节点回到日志字节和目录项预算内时解除，这一轮询可以不读到新记录；但若该 worker 启动以来有批次因 spool 空间不足失败且此后尚无批次提交，则不解除。批次提交本身不会解除它。查询权限拒绝或 busy 不算基础设施故障。

所有展示正文使用固定模板，采集延迟只带秒数；外发不含资源 ID、站点名、输入 message 或异常正文。独立循环只领取 `notification.delivery`，不会阻塞或领取健康、证书、日志、归档、查询工作。O5 页面尚未交付时，上述管理 API 已可使用。

## 升级到按凭据目标封装

早期版本按通道 ID 封装 secret（旧标签）。本版本的 worker 不用旧标签投递，因此升级后必须把已有 secret 迁移到按凭据目标封装：

```
gatebeam-admin --operation bind-notification-secrets --config <worker 角色 maintenance 配置>
```

- 在 worker 角色运行，使用通知私钥和通知重封装维护 DB 登录（与 `rewrap-role` 相同）。它把每个旧标签行按其当前存储的凭据目标重新封装，已绑定的行不变，重复运行不改变任何行。输出 `{"notification_bound": N}`，N 为本次迁移的行数。
- 全部成功或全部不变：任何一行按两种标签都无法打开时（包括已绑定、但存储的目标未经重新封装就被改过的行），整体失败、不改任何行，错误按排序列出所有这类通道 ID。这类行不会被跳过，也不会按改后的目标重新封装。
- 运行时机：最后一个 API 和 worker 实例运行本版本后立即运行；之后若有旧版 API 保存过通道 secret（该行回到旧标签），再运行一次。

迁移前后的代价与限制：

- **投递间隙，告警会丢失。** 迁移完成前，既有通道仍是旧标签，最近一次经升级后的 API 提交 secret 的通道除外。升级后的 worker 对旧标签通道领取的每次投递（告警或通道测试）都会失败；迁移前用完上文尝试次数的投递结束为 `failed`，迁移不会重发，这些告警是丢失而不是延迟。仍有旧版 worker 领取部分投递时只是部分中断。迁移后在 `/alerts` 检查窗口内失败的投递，并对每个通道发送一次通道测试。
- **升级后的 API 与旧版 worker 并存。** 混合版本期间，经升级后的 API 保存的 secret 按凭据目标封装，旧版 worker 的历史 gate 会在该行失败，直到 worker 升级：启动、就绪检查和 `POST /capabilities/verify` 的效果同下一条；旧版 `verify-role` 和 `rewrap-role` 也失败，但不列出通道，旧版也没有迁移操作。worker 回退后，经旧版 API 重新提交该 secret 也能清除失败（该行回到旧标签）。
- **旧版 API。** 低于本版本的 API 不执行上述凭据目标规则。这包括逐节点批次中尚未升级的节点、按角色先升级 worker 时留下的 API，以及按角色回退或升级执行器自动回退恢复的 API（迁移后也一样）。升级批次期间不要更改通道目标或保存通道 secret；旧版 API 重新升级前，不要通过它更改通道目标。经旧版 API 更改已绑定通道的目标而未提供新 secret，该行按两种标签都无法打开，所有已升级 worker 的历史 gate 失败：
  - worker 启动或重启时退出；
  - 运行中的 worker 在下一次就绪检查时全局任务就绪失败，所有通道都不再投递通知，也不再领取队列中的其他全局任务，本地清理工作继续；
  - `POST /capabilities/verify` 返回 503，升级执行器的 worker 验证失败；
  - `verify-role`、`rewrap-role` 和迁移也失败，并列出该通道。

  恢复：在 worker 角色运行 `verify-role` 找出通道，再按下面的「重新提交 secret」流程提交。经升级后的 API 提交时按凭据目标封装；经旧版 API 提交时该行回到旧标签，gate 通过，但需重新运行迁移。
- **重新提交 secret 以存储的目标为准。** 提交 secret 而不更改目标时，secret 按当前存储的目标封装，worker 随后投递到该目标；后台选择通道时会预填存储的目标。为恢复通道提交 secret 前：
  - **先确认目标。** 通过 `GET /alert-channels` 或后台读取通道存储的目标，并与提供商账号设置核对。
  - **同一请求中更正目标。** 存储的目标不正确时，在提供 secret 的同一个 `PUT /alert-channels` 中恢复预期目标；因为提供了 secret，这样的更新会被接受。
  - **目标未确认时先核对。** 无法确认存储的目标时，先与提供商账号设置核对，再在提交 secret 的同一个 `PUT /alert-channels` 中设置预期目标。
- **worker 回退限制。** 迁移后不支持把 worker 回退到本版本以下，旧版 worker 无法打开按凭据目标封装的行。
- **迁移以存储的目标为准。** 每次运行前，按上面的方式在带外核对每个通道存储的目标，包括升级期间经旧版 API 修改的目标。无法确认目标来历时，轮换该通道的提供商凭据，并在迁移后通过 `PUT /alert-channels` 提交。
- **完整性信号。** 迁移完成、且没有旧版 API 保存过 secret 时，worker 角色 `verify-role` 输出的 `notification_legacy` 应为 0。非零表示有行重新写入了旧标签密文：用 `notification_legacy_ids` 找到这些通道，逐个在带外核对目标，有疑问时轮换凭据，然后再运行迁移。
