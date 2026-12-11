# OCI Manifest Referrer Validator

这是一个零第三方依赖的 OCI manifest referrer 一致性参考实现和确定性验收套件。它把题目中的 Registry 事故建成可执行状态机：manifest GC、tag 移动、signature/SBOM/attestation 写入、多架构索引更新、副本过期索引和延迟索引重放都在同一个进程内复现，然后由收敛协调器修复并验证最终关系图。

项目不启动真实 Registry、不访问网络、不依赖 root 或容器。Python 3.10+ 可直接运行；`run_checks.sh` 会编译代码、运行 32 个 unittest，并生成 `artifacts/acceptance-report.json`。

## 事故模型

默认种子 `20261212` 的剧本包含以下状态：

- `tenant-acme/app` 有 v1、v2 两个多架构索引，覆盖 `linux/amd64`、`linux/arm64`、`linux/arm/v7`。
- `latest` 从 v1 索引移动到 v2 索引；历史 digest 不变，v1 的旧平台 manifest 仍被旧 signature/SBOM 引用。
- 当前 amd64/arm64/armv7 平台分别有正确的 signature、SBOM 或 attestation；v2 索引本身也有 index 级 attestation。
- 一个仍被 signature 引用的 subject 被旧版“只看 tag”的 GC 误删，形成悬空 subject。
- 旧平台路由把一个新的 amd64 signature 错挂到 v1 的旧 amd64 manifest，但路由上下文仍声称它属于 v2/`linux/amd64`。
- 一个 `tenant-globex/secret` 的附件试图引用 `tenant-acme/app` 的 manifest，形成跨租户边。
- 两个 artifact manifest 互相把对方作为 `subject`，形成环。
- `replica-stale-01` 恢复 revision 12 的过期 referrer 索引，其中包含已 tombstone 的 SBOM、与 manifest 内嵌 subject 不一致的索引声明，以及一个仍合法的额外附件。
- 32 个无 tag、无索引、无 referrer 的真实孤儿 manifest 用于验证 GC 仍能回收无引用内容。

验收运行会先证明这些故障类别同时出现，再执行收敛。默认报告的 15 项检查全部通过，最终 `final_invariants.issues` 为空。

## 核心协议

### 引用闭包与 GC 保护

`graph.protected_digests()` 从两类根开始遍历：

- 当前所有 tag 指向的 manifest；
- 当前 active referrer 索引中的附件 digest。

遍历边包括多架构索引到平台 manifest 的 `index -> child`，以及附件到 subject 的 `referrer -> subject`。因此，被 signature、SBOM、attestation、多架构索引或当前 tag 引用的 manifest 都在保护闭包内。

`GarbageCollector` 在同一把 Registry 锁内重新计算闭包；每个候选删除前都检查自己是否在闭包中。受保护候选记为 `skipped_protected`，只有闭包外候选才进入 `catalog.mark_deleted()` 并写 tombstone。GC 支持批次和 `resume(run_id)`，队列条数和字节数由 `MemoryBudget` 限制。

### Tag 与 digest 身份

Manifest digest 是内容标识，tag 只是可变指针。`TagStore.put()` 更新当前 tag 时追加有界历史，记录 `from_digest`、`to_digest`、revision 和时间。tag 从 v1 索引移到 v2 后，v1 索引及其平台 manifest 对象不会被改写；只要仍有 referrer 或历史根引用，GC 就保留。

### 多架构平台绑定

`attach_platform_referrer()` 先解析 tag：

- tag 指向 index 时，按 `os/architecture[/variant]` 查 `IndexEntry`，只把当前平台子 manifest 作为 subject；
- tag 直接指向单平台 manifest 时，要求平台键一致；
- 找不到平台条目或平台不匹配时抛出 `PlatformBindingError`。

关系保存 `routing_index_digest` 和 `routing_platform`。`validate_registry()` 会核对路由索引当前平台条目是否等于关系 subject，避免多架构平台共用错误附件。错误关系在收敛时被隔离，而不是被当成有效索引返回。

### 副本收敛与延迟索引围栏

副本快照只是索引声明，不是真相源。`ConvergenceCoordinator.reconcile_snapshot()` 对每条声明依次检查：

1. 是否被 relation tombstone 或 quarantine block 以 revision 围栏；
2. 附件 manifest 是否存在于权威 catalog；
3. 索引声明的 subject 是否与附件 manifest 中不可变的 `subject_digest` 一致；
4. referrer、subject、声明是否属于同一 tenant/repository；
5. 权威关系是否已有更新或相同 revision。

被旧 GC 误删但在健康副本中仍存在的 subject 会通过 `ManifestCatalog.restore()` 恢复，并记录来源副本和审计。跨租户、环、平台错绑和不可恢复悬空边进入 quarantine。之后从现存 manifest 的 `subject` 字段重建 canonical relation 和有界 LRU 索引缓存。

收敛结束后再投递 revision 9 的延迟旧索引，已删除 SBOM 的 revision 16 tombstone 会拒绝该声明；测试和验收都验证它没有重建关系。

### 图完整性

`validate_registry()` 检查：

- tag 目标是否存在且归属一致；
- 多架构 index 条目的子 manifest 是否存在、是否同租户同仓库；
- active relation 的 referrer/subject 是否存在；
- relation 两端和关系记录的 tenant/repository 是否一致；
- 平台路由是否匹配当前 index；
- subject 关系图中是否存在环。

发现问题时返回结构化 `IntegrityIssue`，包含 code、digest、路径和 details；安全写入口也会直接抛出类型化异常。

### 性能与内存上限

`performance.evaluate_read_slo()` 使用固定种子的确定性读延迟模型，比较基线和加锁/图校验后的 P99 与按并发度计算的吞吐。默认结果为：

- P99：`1.9594 ms -> 2.0354 ms`，比值 `1.0388`，门禁 `<= 1.15`；
- 吞吐比：`0.9399`，门禁 `>= 0.80`；
- 验收剧本中的 300 次实际进程内读全部成功，其中 90 次来自未受影响的 `tenant-acme/docs` 仓库。

`benchmark` 命令还会运行真实线程读路径。仓库内 `artifacts/benchmark.json` 保存了一次 `--reads 2000 --workers 8` 冒烟：2000 次成功、0 失败、约 `43,168 RPS`、P99 `0.0109 ms`。实时数字会受同机其他作业影响，因此它只作为并发冒烟；稳定门禁以固定种子模型和 unittest 为准，避免共享主机调度噪声造成假失败。

四类内存结构都有真实计数上限：

| 结构 | 默认上限 | 默认剧本 used / limit |
| --- | ---: | ---: |
| manifest、tag、index entry 共用 `manifest_store` 预算 | 64 MiB / 100,000 条 | 15,662 bytes / 67,108,864 bytes，35 条 |
| referrer relation | 16 MiB / 100,000 条 | 8,040 bytes / 16,777,216 bytes，15 条 |
| GC queue item | 4 MiB / 4,096 条 | 18,181 bytes / 4,194,304 bytes，53 条 |
| referrer index LRU cache | 8 MiB / 1,024 subject | 7,416 bytes / 8,388,608 bytes，7 条 |

超条数或超序列化字节预算会抛出 `BudgetExceededError`；LRU cache 会真实淘汰最旧条目。`artifacts/acceptance-report.json` 的 `memory` 字段记录 used、peak、entries、limit 和 `within_budget`。

## 运行方式

```bash
# 32 个标准库 unittest
python3 -m unittest discover -s tests -v

# 一键：编译、测试、生成验收报告
bash run_checks.sh

# 只运行确定性事故验收并写 JSON
python3 -m oci_manifest_referrer_validator acceptance \
  --seed 20261212 \
  --json artifacts/acceptance-report.json

# 查看中文文本报告
python3 -m oci_manifest_referrer_validator demo

# 真实线程读基准
python3 -m oci_manifest_referrer_validator benchmark --reads 2000 --workers 8
```

`acceptance` 在所有检查通过时退出码为 0，否则为 1。当前种子的文本报告显示 `success=True`、15/15 checks PASS。

## Python API

```python
from oci_manifest_referrer_validator import (
    GarbageCollector,
    ReferrerRegistry,
    ValidatorConfig,
    run_acceptance,
)

report = run_acceptance(seed=20261212)
assert report.success
assert all(report.checks.values())

registry = ReferrerRegistry(ValidatorConfig(seed=20261212))
# 加入 manifest、多架构 index、tag 后：
manifest, relation = registry.attach_platform_referrer(
    digest="sha256:" + "a" * 64,
    tenant_id="tenant-acme",
    repository="app",
    tag="latest",
    platform="linux/amd64",
    artifact_type="signature",
)

gc_result = GarbageCollector(registry).run("gc-1")
assert registry.verify_invariants().ok
assert registry.memory_report()["within_budget"]
```

完整事故入口是 `build_incident(seed)`，收敛入口是 `ConvergenceCoordinator(registry, clock).converge(replicas=[snapshot], restore_sources=...)`。

## 目录

```text
oci_manifest_referrer_validator/
  models.py        # Digest、Manifest、Platform、Tag、IndexEntry、Relation、GC、Issue、Config
  errors.py        # 类型化错误码
  clock.py         # 系统时钟和可推进虚拟时钟
  budget.py        # MemoryBudget 与 BoundedLRUCache
  stores.py        # ManifestCatalog、TagStore、IndexCatalog、ReferrerStore、GCQueueManager
  graph.py         # 引用闭包、环检测和完整不变量校验
  registry.py     # 线程安全门面和安全写入路径
  gc.py            # 闭包感知 GC、批次和续跑
  reconcile.py     # 副本对账、恢复、隔离、索引重建和收敛结果
  performance.py   # 固定种子 SLO 模型和真实线程读基准
  scenario.py     # 中文事故剧本、15 项验收和 JSON/文本报告
  cli.py           # acceptance / demo / benchmark 命令
tests/
  factories.py
  test_budget_and_models.py
  test_referrer_safety.py
  test_convergence_scenario.py
  test_performance_and_resources.py
  test_concurrency.py
  test_cli.py
run_checks.sh
pyproject.toml
```

## 需求映射

| 题面要求 | 实现位置 | 回归测试 |
| --- | --- | --- |
| 可达 referrer 必须绑定实际存在的 subject | `graph.validate_registry`、`reconcile.ConvergenceCoordinator` | `test_convergence_scenario.py`、`test_referrer_safety.py` |
| GC 不能删除被附件或索引引用的 manifest | `graph.protected_digests`、`gc.GarbageCollector` | `test_referrer_makes_subject_gc_protected`、验收 `gc_preserves_every_referenced_manifest` |
| tag 移动不改变历史 digest 身份 | `TagStore` 历史、内容寻址 `Manifest.digest` | `test_tag_move_preserves_historical_digest_identity` |
| 多架构平台不能共用错误附件 | `attach_platform_referrer`、平台路由校验 | `test_platform_attachment_resolves_current_index_child`、`test_platform_misbinding_is_reported` |
| 过期副本不能制造两组冲突关系 | `analyze_replica_conflicts`、`reconcile_snapshot` | `test_convergence_repairs_specific_incident_objects`、默认验收 |
| 延迟索引不能重建已删除关系 | `ReferrerStore` revision block/tombstone | `test_tombstoned_relation_blocks_stale_index_replay`、`test_default_acceptance_report_passes_all_gates` |
| 无悬空、跨租户、环状归属 | `validate_registry` 的 dangling/cross-tenant/cycle 检查 | 对应三个安全测试和收敛测试 |
| 收敛不超过 3 秒 | `ConvergenceResult.within_deadline`，记录 wall/modeled ms | `test_default_acceptance_report_passes_all_gates` |
| 读取吞吐不低于基线 80% | `performance.evaluate_read_slo` | `test_deterministic_slo_model_meets_requirements` |
| P99 增加不超过 15% | 同上固定种子百分位模型 | 同上 |
| 四类内存有真实上限 | `MemoryBudget`、`BoundedLRUCache`、GC 队列预算 | `test_budget_and_models.py`、`test_performance_and_resources.py` |
| 未受影响仓库正常拉取 | `tenant-acme/docs` 独立拓扑和 90 次实际读 | 验收 `unaffected_repository_keeps_serving_reads`、并发测试 |

## 模型边界

这是 Registry 一致性协议的可执行参考模型，不是完整的 OCI HTTP 服务。它验证的是元数据关系、事务顺序、围栏、GC 根集合、副本收敛和资源预算；HTTP API、blob 存储、真实网络复制和内核页缓存不在本仓库范围内。性能门禁使用固定种子的服务时间模型来获得可复现裁决，同时提供真实进程内线程基准观察锁和字典路径的实际开销。
