use super::Progress;
use serde::Deserialize;
use serde_json::{json, Value};

fn waiting() -> Value {
    json!({
        "worker_id": "node", "member_id": "private-member", "trusted": false,
        "draft_state": "waiting", "formal_state": "waiting"
    })
}

fn message(reply: &Value) -> String {
    Progress::deserialize(reply).unwrap().message()
}

#[test]
fn old_replies_and_unconfirmed_exams_keep_the_waiting_message() {
    let mut reply = waiting();
    let old = message(&reply);
    assert!(old.contains("草稿验证等待条件满足，受限正式计算等待条件满足"));
    assert!(old.contains("实时复核") && old.contains("核准和积分另查"));
    assert!(!old.contains("private-member"));
    reply["future_field"] = json!(1);
    for evidence in [Value::Null, json!(false)] {
        reply["draft_exam_passed"] = evidence.clone();
        reply["formal_exam_passed"] = evidence;
        assert_eq!(message(&reply), old);
    }
    reply["formal_state"] = json!("unknown");
    assert!(Progress::deserialize(&reply).is_err());
}

#[test]
fn only_ready_counts_as_qualified_when_capacity_changes() {
    let mut reply = waiting();
    reply["draft_exam_passed"] = json!(true);
    let draft_only = message(&reply);
    assert!(draft_only.contains("草稿验证考核已通过，接单条件待确认"));
    assert!(draft_only.contains("受限正式计算等待条件满足"));
    reply["formal_exam_passed"] = json!(true);
    let both = message(&reply);
    assert_eq!(both.matches("考核已通过，接单条件待确认").count(), 2);
    assert!(!both.contains("具备资格"));

    reply["draft_state"] = json!("ready");
    for (formal, count) in [("ready", 2), ("waiting", 1), ("ready", 2)] {
        reply["formal_state"] = json!(formal);
        let text = message(&reply);
        assert!(text.contains("草稿验证具备资格"));
        assert_eq!(text.matches("具备资格").count(), count);
        if formal == "waiting" {
            assert!(text.contains("受限正式计算考核已通过，接单条件待确认"));
        } else {
            assert!(text.contains("受限正式计算具备资格"));
            assert!(!text.contains("考核已通过"));
        }
    }
}

#[test]
fn contradictory_exam_flags_cannot_override_stages() {
    let mut reply = waiting();
    reply["formal_exam_passed"] = json!(true);
    assert_eq!(message(&reply), message(&waiting()));
    reply["draft_state"] = json!("ready");
    assert!(message(&reply).contains("受限正式计算考核已通过"));
    reply["draft_exam_passed"] = json!(false);
    assert!(message(&reply).contains("受限正式计算等待条件满足"));

    reply["draft_exam_passed"] = json!(true);
    for stage in ["disabled", "testing", "pending", "blocked"] {
        for (draft, formal) in [(stage, "waiting"), ("ready", stage)] {
            reply["draft_state"] = json!(draft);
            reply["formal_state"] = json!(formal);
            let text = message(&reply);
            assert!(!text.contains("考核已通过"), "{text}");
            assert_eq!(
                text.matches("具备资格").count(),
                usize::from(draft == "ready")
            );
        }
    }
}

#[test]
fn trusted_role_keeps_its_own_explanation_even_with_exam_flags() {
    let mut reply = waiting();
    reply["trusted"] = json!(true);
    reply["draft_exam_passed"] = json!(true);
    reply["formal_exam_passed"] = json!(true);
    for formal in ["waiting", "ready"] {
        reply["formal_state"] = json!(formal);
        let text = message(&reply);
        assert!(text.contains("可信验证身份，未查询可信通道接单资格"));
        assert!(!text.contains("受限正式计算") && !text.contains("考核已通过"));
        assert!(!text.contains("具备资格"));
    }
}

fn memory_wait() -> Value {
    let mut reply = waiting();
    reply["draft_memory_wait"] =
        json!({"reason":"insufficient_memory","budget_mb":1822,"required_mb":2048});
    reply
}

fn check_hint(raw: &str, suffix: &str) {
    let state: Progress = serde_json::from_slice(raw.as_bytes()).unwrap();
    let expected = format!("{}{suffix}", state.message());
    assert_eq!(state.message_with_hint(raw.as_bytes()), expected, "{raw}");
}

const ADVICE: &str =
    "电脑实际要腾出的内存量可能不同。可先保存工作，退出闲置应用，稍后再查 progress。";

fn estimate(budget: u32, gap: u32, advice: &str) -> String {
    format!("按矿机上次报到的数据估算，草稿验证每题可用内存 {budget} MiB，本次检查需要 2048 MiB，额度还差 {gap} MiB。{advice}")
}

#[test]
fn memory_hint_distinguishes_the_cap_and_checks_both_budget_limits() {
    let mut reply = memory_wait();
    let cap = "矿机给任务的内存上限也低于要求，仅退出应用还不够。请核对矿机的内存设置。";
    for (reason, advice) in [("insufficient_memory", ADVICE), ("sandbox_cap", cap)] {
        reply["draft_memory_wait"]["reason"] = json!(reason);
        for (budget, gap) in [(256, 1792), (2047, 1)] {
            reply["draft_memory_wait"]["budget_mb"] = json!(budget);
            check_hint(&reply.to_string(), &estimate(budget, gap, advice));
        }
        for budget in [255, 2048, 2049] {
            reply["draft_memory_wait"]["budget_mb"] = json!(budget);
            check_hint(&reply.to_string(), "");
        }
    }
}

#[test]
fn memory_hint_preserves_exam_labels_and_checks_raw_flags() {
    let hint = estimate(1822, 226, ADVICE);
    let flags = [
        None,
        Some(Value::Null),
        Some(json!(false)),
        Some(json!(true)),
    ];
    for draft in &flags {
        for formal in &flags {
            let mut reply = memory_wait();
            for (key, flag) in [("draft_exam_passed", draft), ("formal_exam_passed", formal)] {
                if let Some(value) = flag {
                    reply[key] = value.clone();
                }
            }
            let passed = reply["formal_exam_passed"] == true;
            let conflict = passed && reply["draft_exam_passed"] != true;
            check_hint(&reply.to_string(), if conflict { "" } else { &hint });
            reply["formal_state"] = json!("disabled");
            check_hint(&reply.to_string(), if passed { "" } else { &hint });
        }
    }
}

#[test]
fn trusted_and_non_waiting_stages_ignore_memory_hints() {
    let mut reply = memory_wait();
    reply["trusted"] = json!(true);
    check_hint(&reply.to_string(), "");
    for stage in ["ready", "testing", "pending", "blocked", "disabled"] {
        let mut reply = memory_wait();
        reply["draft_state"] = json!(stage);
        check_hint(&reply.to_string(), "");
        if stage != "disabled" {
            reply["draft_state"] = json!("waiting");
            reply["formal_state"] = json!(stage);
            check_hint(&reply.to_string(), "");
        }
    }
}

#[test]
fn malformed_hints_keep_the_full_old_message_without_relaxing_progress() {
    let base = waiting().to_string();
    check_hint(&base, "");
    // 用原始 JSON 保留重复键和超出浮点范围的数值。
    let fields = base.strip_prefix('{').unwrap();
    for hint in [
        "null",
        r#"["insufficient_memory",1822,2048]"#,
        r#"{"reason":"private-response","budget_mb":1822,"required_mb":2048}"#,
        r#"{"reason":"sandbox_cap","budget_mb":1822}"#,
        r#"{"reason":"sandbox_cap","budget_mb":1822,"required_mb":2049}"#,
        r#"{"reason":"sandbox_cap","budget_mb":"1822","required_mb":2048}"#,
        r#"{"reason":"sandbox_cap","budget_mb":1e400,"required_mb":2048}"#,
        r#"{"reason":"sandbox_cap","budget_mb":1822,"required_mb":2048,"extra":1}"#,
        r#"{"reason":"sandbox_cap","reason":"insufficient_memory","budget_mb":1822,"required_mb":2048}"#,
        r#"{"reason":"sandbox_cap","budget_mb":256,"budget_\u006db":1822,"required_mb":2048}"#,
        r#"null,"draft_memory_wait":{"reason":"sandbox_cap","budget_mb":1822,"required_mb":2048}"#,
    ] {
        check_hint(&format!(r#"{{"draft_memory_wait":{hint},{fields}"#), "");
    }
    let raw = memory_wait().to_string();
    let fields = raw.strip_prefix('{').unwrap();
    for extra in [r#""worker_id":"other""#, r#""formal_exam_passed":"true""#] {
        assert!(serde_json::from_str::<Progress>(&format!("{{{extra},{fields}")).is_err());
    }
}
