# P0：选包结果与章节展开契约（附加字段 v1）

本次不改 A/B/C/D 原有门槛、不运行检索到的技能、不启用模型。旧客户端仍能读取原有的 status、quality_tier、selected 和 rel_path 字段。新客户端应该分开读以下信息；不要把任务相关、通过静态筛选和实际执行成功当成同一件事。

## 章节引用

从公开 resolve_skill_for_task 的 selected（或 alternatives 中已审核的记录）复制 skill_id。可额外传回同一记录的 root_id 与 rel_path，两者必须成对出现。不要从显示名称、绝对路径或单独的 "." 猜测调用参数。例如：

    row = resolve_result["selected"]
    if row is not None:
        args = {"skill_id": row["skill_id"], "root_id": row["root_id"],
                "rel_path": row["rel_path"], "section": "Reference Notes", "max_tokens": 400}
        # 使用 read_skill_section(**args)，并检查返回的 status

对直接挂载的根包，rel_path 仍为 "."，但 skill_id 是不透明、版本绑定的 sgroot1 引用。单独传 "." 或配任意用户给出的名称不能打开根目录。带 root_id 时即使挂载顺序变化，也不会改读另一根。只传引用时，未变化、唯一的同一物理挂载可被重新定位。内容改变或根被移动后，重新 resolve 获取引用；重名不确定仍返回 ambiguous。引用不是秘密、权限或对第三方身份的担保。服务仍核对当前文件、重新审查并限制 token；隔离区无完整库存证据不能展开。旧式普通子目录 ID 与配对调用仍可用。

## 检索结果

带有 decision_contract_version: 1 的响应提供枚举对象 decision：

| 字段 | 可能的结果 | 含义 |
|---|---|---|
| resolution | selected / candidate_only / abstained | 选出了包、仅有线索，或没有作选择 |
| review | eligible_brief / review_pending / withheld_by_policy / below_minimum_tier / no_eligible_match | 是否有可返回的 brief；待审核不等于恶意或低质量 |
| availability | local_only / online_search / rate_limited / budget_exhausted / fetch_incomplete / review_incomplete | 与选包独立；读者应同时看此字段和 review，例如限流时仍可能有快照线索 |
| substance | higher_substance / grounded / fragile / low_substance / not_determined | 所选包的内容证据。没有所选包就是 not_determined |
| content | audited_brief / not_returned | 这一响应有没有输出已审查摘要 |
| source | registered_local / online_reviewed / snapshot_metadata / none_selected | 所选包或元数据的来源类型，不是发布者身份认证 |
| publisher_attestation | not_asserted | 此响应不声明发布者证明 |
| task_outcome / execution | not_measured / not_performed | 检索不等于这项任务成功，也不运行包 |

完整但没有合格候选的查询为 abstained + no_eligible_match；网络/预算造成搜索不完整时，未选包的结果可以是 abstained + review_pending。元数据命中显示 candidate_only + review_pending，无 selected；无正文就没有质量结论。返回组 skipped_low_tier_fluff 保留了历史命名，里面的 candidate_state: below_minimum_tier 仅说明未达到调用方门槛，不能把全部降级项都算作水货。

## 检查与反馈

- inspect_skill 的本地结果附 quality_status、utility_evidence、candidate_state、execution_evidence 和 publisher_attestation。非规范笔记可以有 operational_signals，但缺少说明等条件仍属 review_pending，无权输出正文。保留原始等级（包括 D）是为了不破坏既有门禁。
- record_skill_outcome 的 reported_pass / reported_fail 是调用方报告并记录的效果证据；not_recorded 表示没有记入账本。execution_evidence: not_observed 表示该反馈入口没有观察运行过程。不能拿它替代 verify_skill_sandbox 的 executed、isolation_level 和 verdict。执行与来源都不由字面 A_verified 授权。
- 封闭枚举只用于解释，不参与放行决策。现有评估路径、静态硬拒绝、已验证清单和 MCP 正文投影仍是独立边界。这不是漏洞审计、语义审查或 300 条开放集评测的通过声明。
