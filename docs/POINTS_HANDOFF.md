# 验证机积分交接与冲突恢复

适用于 [#108](https://github.com/ProofMesh-org/ProofMesh-Edge-Verifier/issues/108) 所述的窄场景。Host 已代发，PMEV 使用同一 Points 库、同一 UTC 半小时、同一完整名单直发，停在首个已付节点。这里保留 [D67](DECISIONS.md#d67-验证机半小时积分结算) 的停窗保护。工具默认只读，仅支持在新目录演练。遇到其他冲突，继续保留原窗口。

## 交接前指定唯一发送者

在交接单记录 Points 实例、集群与数据库、UTC 左闭右开窗口、名单来源、起止窗口、旧发送者最后一笔、接手人及审批人。不要写令牌。相同库名可能位于不同集群，须由账本维护者确认来源。名单含不合格设备，一人多机按设备分别记账。

| 路径 | 交接条件 |
| --- | --- |
| Host 代发 | 仅协调端调用 Host 回环接口 `/internal/verifiers/settle-window`。PMEV 未启用直发。原发送者排空旧窗，核对每台设备的原裁决与流水。 |
| PMEV 直发 | 停止原协调端的定时、重试和在途转发。只在持有完整名单的一个中心设置 `PM_VERIFY_POINTS_URL`、`PM_VERIFY_POINTS_TOKEN`。核对是否已有积压，重启后会先续发。 |

按完整窗口划界。PMEV 从启用起才采样，停机或关闭直发也会失去采样，不能靠重启补回。不能保证连续交接时先约定并登记缺采时段，不估算或伪造心跳。不要用两条路径同时提交来试探哪条成功。

## 判断是否属于本次故障

`Points settlement pending` 和 600 秒退避不足以定性。Host 在幂等键保留原始时间串，PMEV 使用紧凑 UTC 时间串。比如同一设备的两个请求键为 `pmev:win:2026-12-30T02:30:00Z:a1`、`pmev:win:20261230T0230:a1`。Points 规范化后都指向 `uptime:a1:2026-12-30T02:30:00+00:00`。同键同载荷会重放既有裁决，包括拒绝。

| 证据 | 处理 |
| --- | --- |
| 传输中断、503、响应丢失 | 排查服务、资金或时钟，恢复后按原键和完整名单重试。 |
| HTTP 409、`REJECTED_WINDOW_ROSTER_MISMATCH`、人员不符或金额不明 | 保持停止，找两端原始请求和名单。不得改键、改名单、拆窗或补造流水。 |
| HTTP 200、`REJECTED_TARGET_ALREADY_SETTLED` | 先找原付款。拒绝本身不能证明付给了正确的人，也不能排除后续冲正。只在以下核账通过后演练。 |

Host 的 `points_settlement_progress` 中 `next_worker` 是偏移量，按原始时间串和名单摘要核对。PMEV 的 `uptime_cursor.next_worker` 是首个待发设备 ID。两者都不能替代账本。

## 冻结、取证、核账

1. 由值班人安排停写窗口。先确认哪些业务共用中心，排空在途工作，停两端发送和自动重启，暂停该窗的变更或冲正。记录最后一笔并保全整个状态目录、SQLite 主文件和 WAL。若不能停止并取得一致快照，暂不恢复。
2. 在受限目录使用 SQLite 在线备份接口从一致的停机副本生成独立文件。禁止只拷贝 WAL 模式的主文件或手动删除旁文件。以下示例使用 Bash、SQLite CLI、Python 3.11+ 和 psql。工作目录为仓库根目录，`PMEV_COPY` 为停机副本目录的绝对路径，`CASE` 为预先创建的私有空目录。指向仅包含核准备份的本地只读 PostgreSQL 服务配置 `points_snapshot`，不要将连接密钥放进命令行。

```bash
set -eu
umask 077
(cd "$CASE" && sqlite3 -readonly "$PMEV_COPY/pmev.sqlite3" '.backup sealed.sqlite3')
(cd "$CASE" && sqlite3 'file:sealed.sqlite3?mode=ro&immutable=1' \
  "SELECT start_ms,datetime(start_ms/1000,'unixepoch'),next_worker FROM uptime_cursor;")
```

3. 确认游标非空、UTC 时刻与交接单相同。将以下样例毫秒值替换为刚读到的 `start_ms`。用 [只读 SQL](../deploy/scripts/points_window.sql) 导出当窗。核对受控导出的数据库名、备份时刻、集群标识和文件摘要。JSON 含身份、申报键、个人余额和流水，禁止发群或提交仓库。程序无法鉴定导出来源，不能采用节点自行提供的账本。

```bash
psql -X -qAt 'service=points_snapshot' -v ON_ERROR_STOP=1 \
  -v start_ms=1798597800000 -f deploy/scripts/points_window.sql > "$CASE/window.json"
sha256sum "$CASE/sealed.sqlite3" "$CASE/window.json"
python3 deploy/scripts/points_handoff.py "$CASE/sealed.sqlite3" "$CASE/window.json"
```

4. 在本地查看 `window.json` 的 `rows`。按 `id` 对照 `roster` 与 SQLite 的 `uptime_workers`。每笔已付项检查 `ledger_id`、`idempotency_key`、`award`、`user_id` 和 `awarded_score`，另查 `attempt` 中 PMEV 的原裁决。空流水项待继续处理，包含需要 Points 正式拒绝的不健康节点。`balanced` 核对个人累计入账，`debited` 核对同笔算力池扣减，`unreversed` 排除已撤回项。不要按用户合并多台设备。
5. [核账脚本](../deploy/scripts/points_handoff.py) 要求当前游标对应的 PMEV 重复拒绝和 Host 已付证据同时成立，并核对整窗名单及出资。按窗口当时的预算复算每台设备的金额。只处理当前游标起连续已付的部分。`confirmed` 为本次核准台数，`remaining` 为该窗剩余尾部长度，包含暂不能越过的项。缺少证据、金额偏差、已冲正或出现 `HOLD` 时保持原状，交账本维护者复核。

待付设备同样需要通过余额核对。新成员可以同时没有流水和余额记录。已有流水却缺余额、余额与历史流水不符，或空流水项带有扣池标记时，整窗暂停。请使用与核账脚本同版的 SQL 重新导出，旧版导出的空值无法证明余额一致。

## 只读定位未付缺口

只看 `confirmed` 和 `remaining` 无法判断缺口后面是否还有已付设备。加 `--inspect` 可在整窗核账通过后查看 `inspection`。此选项与 `--stage` 互斥，不生成副本。遇到 `HOLD` 时不输出部分结果。

```bash
python3 deploy/scripts/points_handoff.py "$CASE/sealed.sqlite3" "$CASE/window.json" --inspect
```

行号从 **1** 开始，与本次导出 `rows` 和 `roster` 的数组顺序一致。请在受限目录按行号查原流水。摘要不含成员、设备、流水标识或金额，仍应随快照保管。

| 字段 | 含义 |
| --- | --- |
| `cursor_row`、`resume_row` | 原游标位置，以及仅确认连续已付部分后预计续发的位置。后者为 `null` 表示本窗没有剩余项。 |
| `credited_rows` | 已核对原付款的全部行。即使 PMEV 直发曾收到重复拒绝，也归入已付。 |
| `rejected_rows` | 没有付款，且 PMEV 已取得健康门槛或零金额等终态拒绝。 |
| `awaiting_decision_rows` | 没有付款，也没有 PMEV 直发裁决。包含可能被拒绝的设备，不能据此认定应发积分。 |
| `credited_after_gap_rows` | 已付行中位于首个待裁决项之后的部分，不能随本次连续已付部分一起确认。 |

例如 a1 与 b 已付，a2 与 c 尚待直发裁决，`confirmed=1`、`remaining=3`。此时 `credited_rows=[1,3]`、`awaiting_decision_rows=[2,4]`、`credited_after_gap_rows=[3]`。仍从第 2 行 a2 继续。若 b 再报重复，按下节重新取证。

## 演练与恢复

复核无误后，用同一对快照生成新副本。目录必须不存在，程序不写原库、不向 Points 提交任何请求。命令未成功退出时禁止使用输出目录，即使留下了中间文件。

```bash
python3 deploy/scripts/points_handoff.py "$CASE/sealed.sqlite3" "$CASE/window.json" \
  --stage "$CASE/stage"
(cd "$CASE" && sqlite3 'file:stage/pmev.sqlite3?mode=ro&immutable=1' \
  'SELECT start_ms,next_worker FROM uptime_cursor;')
```

- 逐台比较窗口与当前游标再前移，只有确认了最后一台才清理该窗明细。若已付不连续，如 a1 和 b 已付、a2 未付，只前移到 a2。待 a2 获得正式裁决后，若 b 再报重复，重新冻结、取证并复核，不能跳过 a2。
- 在断开真实回调与写入出口的隔离副本上，用独立测试账本验证续发。当窗提交仍带完整名单，下一窗沿用原顺序。核对各设备裁决、流水唯一性、个人余额、奖池扣减和预留，不以 HTTP 200 或游标前移单独验收。
- 原中心库还包含其他业务状态。演练目录只含 SQLite 副本，不能当作完整状态目录直接启动。真实恢复需账本与中心负责人共同审核，确认冻结期间原库、账本及服务版本未变。按现场一致性恢复流程，在保留配套文件的新状态目录中使用同一停机快照重新生成、从未运行的核准库，不携带旧 WAL 或演练产生的写入。只启用一个发送者。无法保证一致性就停止，保留证据。
- 恢复后首笔新写入前可退回整份原状态目录。发生任何新写入后，先停发并按最新账本重新核对，不用旧副本覆盖新进度。禁止补发测试积分、删除拒绝或冲销旧付款来解除阻塞。

## 复测样例与适用边界

运行 `python3 -B -m unittest discover -s deploy/scripts -p 'test_points_handoff.py' -v`。两窗各 100 测试分，a1、a2、b、c 分别报到 120、108、120、120 格，工作权重 2、0、1、8。a1 和 a2 同人，c 有环境故障。

| 首窗已付 | 副本应停在 | 续发结果 |
| --- | --- | --- |
| a1 已付 56.66 | a2 | a2 得 10.00，b 得 33.33，c 由 Points 拒绝 |
| a1、a2、b 共付 99.99 | c | 只申报 c，保留另三台在完整名单中 |
| 仅有重复拒绝、没有原付款 | 不生成副本 | 保留冲突 |
| 同人两设备转移 0.01，合计不变 | 不生成副本 | 金额不符 |

第二窗四台均需申报。两窗累计六笔 199.98，其中同人两机 133.32，b 为 66.66，c 无入账。奖池按 `CLAIM_DISBURSE` 核对，补给、调整和冲正另列。

只支持 PMEV 版本 7 的已封窗独立快照，Host 的 UTC 秒级 `Z` 或 `+00:00` 格式，双方按设备排序并保留相同数值表示，Points 使用 `verifier_slice_v1` 和预留机制。其他格式、名单排序、旧版账本、金额算法或数据库版本先人工复核。对照 [Host 50d07408](https://github.com/ProofMesh-org/ProofMesh/blob/50d0740860549c2e74de076836c87598508a6fe6/rust/crates/pm-router/src/routes/settlement.rs)、[Points fb97d61a](https://github.com/ProofMesh-org/proofmesh-points/blob/fb97d61ae76704943a7ee9b217f33cd6fda64bce/proofmesh_points/claims_lib/receipts.py)、[直发逻辑](../crates/pmev-server/src/points.rs) 与 [游标事务](../crates/pmev-store/src/uptime.rs)。
