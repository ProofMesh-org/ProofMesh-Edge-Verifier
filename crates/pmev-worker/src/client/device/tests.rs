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
