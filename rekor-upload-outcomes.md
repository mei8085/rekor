# Rekor 上传结果分类与恢复方案分析

> 分析对象：rekor 服务器上传入口、重复条目处理、客户端响应验证代码。
> 目的：当一批制品签名记录在上传过程中遇到冲突（409）或连接失败时，明确哪些记录可安全重试、哪些仍需补齐审计证据，并给出基于记录身份的恢复方案。

## 1. 代码路径分析

### 1.1 上传入口（服务端）

入口为 `CreateLogEntryHandler` → `createLogEntry`（`pkg/api/entries.go:317-514`）。一条记录依次经过：

1. **结构校验与算法策略检查**（`entries.go:319-356`）：`types.CreateVersionedEntry` 解析、`checkEntryAlgorithms` 检查密钥/哈希算法是否被策略允许。失败返回 **400**。
2. **规范化（canonicalize）**（`entries.go:358`）：`types.CanonicalizeEntry` 把 ProposedEntry 转为确定性叶子字节。输入校验失败返回 **400**，内部错误返回 **500**。
3. **写入 Trillian**（`entries.go:366-397`）：`tc.AddLeaf(ctx, leaf)`。
   - gRPC 整体失败（`resp.Status != codes.OK`）→ **500**。此时叶子是否已入队**对客户端不可知**。
   - 插入状态为 `ALREADY_EXISTS` 或 `FAILED_PRECONDITION` → **409 Conflict**，响应消息为 `an equivalent entry already exists in the transparency log with UUID %v`（`pkg/api/error.go:66`），并带 `entryURL`（Location 指向既有条目，`entries.go:392`）。
   - 其他插入状态 → **500**。
4. **成功路径**（`entries.go:399-513`）：生成 entryID、虚拟日志索引、SET（SignedEntryTimestamp，`signEntry`）、包含证明（InclusionProof）与签名 checkpoint，返回 **201 Created**，带 `Location` 与 `ETag`（`entries.go:551`）。

### 1.2 记录身份（去重键）

记录身份完全由**内容决定**，与上传次数无关：

- 叶子哈希 = `rfc6962.DefaultHasher.HashLeaf(canonicalizedLeaf)`（`entries.go:383`）。
- UUID = 叶子哈希的 hex 编码；EntryID = `<treeID hex><UUID>`（`sharding.CreateEntryIDFromParts`，`entries.go:385-390`）。
- 同一 proposed entry 规范化后字节相同 → 叶子哈希相同 → Trillian 判重返回 `ALREADY_EXISTS`。因此**重复上传是幂等的**：重试同一记录不会产生第二条日志条目。

客户端也可以在不重新上传的情况下推导身份：`SearchLogQueryHandler` 对 proposed entry 做同样的 canonicalize + HashLeaf 后按哈希查询（`entries.go:626-632`），即"按内容查状态"是一等公民操作。

### 1.3 客户端响应验证（rekor-cli）

`cmd/rekor-cli/app/upload.go`：

- **201 路径**（`upload.go:126-158`）：从响应取 entryID/LogIndex，然后依次验证：
  1. `verify.VerifySignedEntryTimestamp` — SET 签名（`pkg/verify/verify.go:182`）；
  2. `verify.VerifyInclusion` — Merkle 包含证明（`verify.go:141`）；
  3. `verify.VerifyCheckpointSignature` — checkpoint 签名及 root hash 一致性（`verify.go:116`）。
  任一失败则命令报错退出——**但此时条目已经写入日志**，重试只会得到 409。
- **409 路径**（`upload.go:116-120`）：打印 `Entry already exists; available at: ...` 并**成功退出，不拉取也不验证既有条目的证明**。
- **传输层重试**（`pkg/client/rekor_client.go:78-130`）：`httpretry.Transport` 按 `DefaultRetryPolicy` 对网络错误 / 429 / 5xx 自动重试（默认 3 次，`options.go:56`）。若首次请求服务端已写入但响应丢失，重试会得到 409（不可重试状态码），最终以 `CreateLogEntryConflict` 抛出——这是"连接失败后重试"的正常汇合点。

## 2. 单条记录的结果分类

| # | 上传结果 | 日志是否已接收 | 可安全重试？ | 还需做什么 |
|---|----------|----------------|--------------|------------|
| A | 201 且本地三项验证全部通过 | 是（已有密码学证据） | 不需要 | 无。证据链完整（SET + 包含证明 + 签名 checkpoint） |
| B | 409 Conflict（重复） | 是（服务端确认存在等价条目） | **安全**——重试是幂等的，但无必要 | **需补齐审计证据**：409 响应本身不含证明，CLI 也不验证既有条目。须按 Location/entryID 拉取条目并本地验证 |
| C | 201 但本地验证失败（SET/证明/checkpoint 任一不通过） | 是（已写入，且可能证据被篡改或日志分叉） | **不要盲目重试**：同一内容重试必得 409，且无法"撤销"已写入条目 | 保留响应原文，按安全事件处理：核对 rekor 公钥、用 `VerifyCurrentCheckpoint`/`ProveConsistency` 做一致性验证 |
| D | 连接失败 / 超时 / 5xx / 响应丢失 | **未知**（叶子可能已入队） | **安全**：插入按叶子哈希幂等，重试只会收敛到 201 或 409 | 重试后按 A/B 路径处理；若持续失败，用搜索接口按内容查状态（见 §3） |
| E | 400 校验失败 | 否（确定性拒绝，未入队） | 重试同一内容无意义 | 修正条目内容后重传——注意修改内容即产生新身份（新叶子哈希） |

关键结论：

- **可安全重试的只有 D（以及无必要的 B）**。重试安全性来自"身份 = 规范化内容的哈希"这一幂等设计，而不是来自任何会话/事务机制。
- **409 不等于"审计完成"**。它只证明"日志曾接收过等价条目"，客户端手中没有任何可独立验证的证据（无 SET、无包含证明）。
- **验证失败（C）不是可重试故障**，而是完整性告警。

## 3. 基于记录身份的恢复方案

对一批记录中的每一条，维护如下状态机，身份键为本地计算的叶子哈希（UUID）/ EntryID：

```
待上传 ──上传──> 201 ──本地验证──> 证明通过（终态，证据齐全）
   │                │
   │                └──验证失败──> 证据异常（终态，人工介入，勿重试）
   ├── 409 ──> 日志已接收（待补证据）──拉取+验证──> 证明通过
   └── 连接失败/5xx ──> 状态未知 ──重试或按内容查询──> 收敛到上述分支
```

三种结论的判定标准：

1. **重复检测（duplicate-detected）**：收到 409，或按内容查询返回等价条目。仅说明服务端持有该身份的记录。
2. **日志接收（log-accepted）**：拿到条目本体及其 `Verification` 字段（201 响应，或通过 `GET /api/v1/log/entries/{entryID}` / `POST /api/v1/log/entries/retrieve` 拉取）。此时客户端持有服务端声称的证据。
3. **证明通过（proof-verified）**：本地执行 `verify.VerifyLogEntry`（`pkg/verify/verify.go:224`）——包含证明 + checkpoint 签名 + SET 三项全部通过；更高保证可再用 `ProveConsistency` 把 checkpoint 锚定到已信任的旧树头。只有到达此状态，记录才算审计证据齐全。

恢复流程（对每条"未达证明通过"的记录）：

1. 本地 canonicalize  proposed entry 并计算叶子哈希 → 得到 UUID/EntryID（无需联网）。
2. 用 `SearchLogQuery`（按 proposed entry 或 UUID）或 `GetLogEntryByUUID` 查询：
   - 查不到 → 记录从未被接收，重新上传（安全）。
   - 查到 → 拉取完整条目，本地验证；通过则归档证据，失败则按 C 类处理。
3. 仅在查询不可用时才用"重新上传"作为探测手段——201 与 409 都使状态收敛，且不会产生重复条目。

## 4. 接口不能保证的批次原子性

- Rekor API **没有批量上传端点**：`CreateLogEntry` 一次只处理一条 proposed entry（`entries.go:317`），每条独立经历 §1.1 的全部阶段。
- 因此一批记录的上传是 **N 个独立、非事务的操作**：中途的连接失败或进程中断会使批次分裂为"已入日志"与"未入日志"两部分，服务端不提供任何"整批提交/回滚"语义。
- 批内各条目的日志索引**不保证连续**，`IntegratedTime` 各自独立；不同条目甚至可能落入不同分片（shard），EntryID 的 treeID 前缀随之不同。
- 部分失败不会造成日志不一致（每条写入本身由 Trillian 保证原子），但**"批次整体已上链"这一事实只能由客户端逐条核实**：批处理方必须持久化每条记录的身份与状态（§3 状态机），崩溃后按身份恢复，而不能依赖"重发整批"或任何服务端批次标记。
- 另注意：409 判定基于内容哈希，若批内存在两条内容完全相同的记录，第二条会得到 409——这是幂等去重的预期行为，不是错误，但批处理逻辑应把它归类为"重复检测"而非"失败"。
