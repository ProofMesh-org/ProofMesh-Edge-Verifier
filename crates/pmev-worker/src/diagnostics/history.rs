//! 只解释本机上次报到后生成的记录，不参与领单或升级判断。
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use serde::de::{Error, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::{Map, Value};

use super::advice::explain;

// 直接解析为 Value 会让后一个同名字段悄悄覆盖前一个。只接受无版本标记的旧对象。
struct Record;

impl<'de> Visitor<'de> for Record {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("status object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut fields: M) -> Result<Value, M::Error> {
        let mut record = Map::new();
        while let Some((key, value)) = fields.next_entry::<String, Value>()? {
            if matches!(
                key.as_str(),
                "version"
                    | "schema"
                    | "$schema"
                    | "schema_version"
                    | "schemaVersion"
                    | "format"
                    | "format_version"
                    | "formatVersion"
                    | "status_version"
                    | "statusVersion"
                    | "status_format"
                    | "status_format_version"
                    | "status_schema"
                    | "status_schema_version"
            ) || record.insert(key, value).is_some()
            {
                return Err(M::Error::custom("unsupported or duplicate field"));
            }
        }
        Ok(Value::Object(record))
    }
}

fn read_record(bytes: &[u8]) -> serde_json::Result<Value> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let record = json.deserialize_map(Record)?;
    json.end()?;
    Ok(record)
}

// LeanEngine 的正式验证还要求可导出证明。不能由任务名称的一部分推断能力。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ability {
    None,
    Draft,
    Full,
    Unknown,
}

impl Ability {
    fn read(value: &Value) -> Self {
        const ALL: [&str; 4] = [
            DRAFT_CAPABILITY,
            "lean4:l1",
            "lean4:l1-glue",
            "lean4:dag-module",
        ];
        match value.as_array().map(Vec::as_slice) {
            Some([]) => Self::None,
            Some([only]) if only == DRAFT_CAPABILITY => Self::Draft,
            Some(items)
                if items.len() == ALL.len()
                    && ALL.iter().all(|cap| items.iter().any(|v| v == cap)) =>
            {
                Self::Full
            }
            _ => Self::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::None => "当时未报告可用验证环境",
            Self::Draft => "当时仅草稿验证可用，未报告正式验证能力",
            Self::Full => "当时报告了草稿和正式验证能力",
            Self::Unknown => "当时的验证能力待确认",
        }
    }
}

// 两个版本可以同时没有，但已知中心要求时不能假设本机满足。
// 显式空值与缺字段不同，详见 Runner::apply_heartbeat_admission。
fn trust_consistency(record: &Value) -> Option<bool> {
    let valid = |v: &Value| v.is_null() || v.as_u64().is_some_and(|n| n > 0);
    let min = record.get("min_trust_root_version");
    let local = record.get("trust_root_version");
    let outdated = record["trust_root_outdated"].as_bool()?;
    if !min.is_none_or(valid) || !local.is_none_or(valid) {
        return None;
    }
    match min {
        None => Some(true), // 兼容未记载最低版本的旧记录
        Some(Value::Null) => Some(!outdated),
        Some(required) => {
            let minimum = required.as_u64()?;
            let lower = local?.as_u64().is_none_or(|n| n < minimum);
            Some(lower == outdated)
        }
    }
}

pub(super) fn describe(bytes: &[u8], now_ms: u64, files_found: bool, allow_wait: bool) -> String {
    let Ok(record) = read_record(bytes) else {
        return "记录无效，无法确认当时的接单情况。请核对账号和程序版本。".into();
    };
    let age = record["updated_at_ms"]
        .as_u64()
        .filter(|&at| at > 0)
        .and_then(|at| now_ms.checked_sub(at));
    let recent = age.is_some_and(|ms| ms <= 60_000);
    let time = match age {
        Some(ms) => {
            let label = if recent {
                "近期记录"
            } else {
                "较早记录"
            };
            format!("{label}（约 {} 秒前生成）", ms.div_ceil(1000))
        }
        None if record["updated_at_ms"]
            .as_u64()
            .is_some_and(|at| at > now_ms) =>
        {
            "记录时间未知，时间戳晚于本机时钟，请核对系统时间".into()
        }
        None => "记录时间未知".into(),
    };

    // 本版 Config 将并发限制在 1..=64。只校验已有数字，不用上限减占用推算空位。
    let count = |key: &str| record[key].as_u64().filter(|&n| n <= 64);
    let used = count("running_jobs");
    let free = count("sandbox_slots_free");
    let limit = count("effective_slots").filter(|&n| n > 0);
    let configured = count("slots").filter(|&n| n > 0);
    let known_total: u64 = used.into_iter().chain(free).sum();
    let over_limit = known_total > 64
        || limit.is_some_and(|n| known_total > n)
        || configured.is_some_and(|n| known_total > n || limit.is_some_and(|l| l > n));

    let ability = Ability::read(&record["capabilities"]);
    let reason = record["capacity_reason"].as_str().unwrap_or_default();
    let drain = record["draining"].as_bool();
    let outdated = record["trust_root_outdated"].as_bool();
    let trust = trust_consistency(&record);

    // 按 capacity_snapshot 的顺序判定矛盾，不能用低优先级理由掩盖排空、信任或能力限制。
    let needs_tools = matches!(
        reason,
        "ok" | "host_busy" | "slots_busy" | "insufficient_memory"
    );
    let known_reason = needs_tools
        || matches!(
            reason,
            "draining" | "paused" | "trust_root" | "heartbeat_failed" | "no_capability"
        );
    let conflict = over_limit
        || trust == Some(false)
        || (drain == Some(true) && !matches!(reason, "" | "draining"))
        || (outdated == Some(true) && !matches!(reason, "" | "draining" | "paused" | "trust_root"))
        || (reason == "trust_root" && outdated == Some(false))
        || (needs_tools && ability == Ability::None)
        || (reason == "no_capability" && matches!(ability, Ability::Draft | Ability::Full))
        || (reason == "slots_busy" && used == Some(0) && limit.is_some())
        || (reason == "ok" && free == Some(0))
        || (free.is_some_and(|n| n > 0)
            && (!matches!(reason, "" | "ok")
                || ability == Ability::None
                || drain == Some(true)
                || outdated == Some(true)));

    let complete = known_reason
        && used.is_some()
        && free.is_some()
        && limit.is_some()
        && configured.is_some()
        && ability != Ability::Unknown
        && drain.is_some()
        && trust == Some(true);
    let checked = if conflict || !complete || (reason == "ok" && !recent) {
        ""
    } else {
        reason
    };
    let advice = explain(
        checked,
        drain == Some(true),
        allow_wait && files_found && ability == Ability::Full && used == Some(0),
    );
    // write_status 在收到心跳回复后重新采样，空位可能尚未上报，不能推断领单已恢复。
    let occupied = used.map_or_else(|| "占用未知".into(), |n| format!("占用 {n} 项"));
    let available = match free {
        Some(n) if n == 0 || checked == "ok" => format!("可接 {n} 项"),
        Some(n) if !conflict && recent => format!("记录写有“可接 {n} 项”，信息不完整"),
        Some(n) if !conflict => format!("记录空位 {n} 项"),
        _ => "可接数未知".into(),
    };
    let warning = if conflict { "记录不一致，" } else { "" };
    let mut lines = vec![
        format!("{time}。"),
        format!("{warning}{advice}"),
        format!("{}。本机记录显示{occupied}，{available}。", ability.label()),
    ];
    if !conflict && complete && age.is_some() && reason != "heartbeat_failed" {
        lines.push("这份记录表明程序曾收到中心回复。".into());
        lines.push("心跳和本机能力无法确认考核进度、草稿或正式接单资格。".into());
    }
    if !conflict && ability == Ability::Draft {
        lines.push("如需正式验证，请核对证明导出工具和运行账号对工具目录的访问权限。".into());
    }
    if checked == "ok" && !files_found {
        lines.push("请先核对下方配置和工具文件，旧记录不能说明本次环境正常。".into());
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "updated_at_ms": 100_000, "running_jobs": 0,
            "slots": 2, "effective_slots": 2, "sandbox_slots_free": 2,
            "draining": false, "trust_root_outdated": false, "capacity_reason": "ok",
            "capabilities": ["lean4:dag-module", "lean4:l1", DRAFT_CAPABILITY, "lean4:l1-glue"]
        })
    }

    fn report(record: &Value) -> String {
        describe(record.to_string().as_bytes(), 101_000, true, true)
    }

    #[test]
    fn age_is_checked_in_milliseconds_without_saturating_future_clocks() {
        let text = sample().to_string();
        for (now, label, recent) in [
            (160_000, "近期记录", true),
            (160_001, "较早记录", false),
            (99_999, "时间未知", false),
        ] {
            let s = describe(text.as_bytes(), now, true, true);
            assert!(s.contains(label));
            assert_eq!(s.contains("当时有接单余量"), recent);
            assert_eq!(s.contains("等候"), recent);
        }
        assert!(!describe(text.as_bytes(), 101_000, false, true).contains("等候"));
    }

    #[test]
    fn failed_isolation_check_only_suppresses_waiting_advice() {
        let text = sample().to_string();
        for files_found in [true, false] {
            let s = describe(text.as_bytes(), 101_000, files_found, false);
            assert!(!s.contains("等候"));
            assert_eq!(s.contains("核对下方配置和工具文件"), !files_found);
            assert!(s.contains("当时有接单余量") && s.contains("可接 2 项"));
            assert!(s.contains("草稿和正式") && s.contains("曾收到中心回复"));
        }
    }

    #[test]
    fn missing_fields_and_malformed_counts_cannot_assert_spare_capacity() {
        for name in [
            "slots",
            "effective_slots",
            "running_jobs",
            "sandbox_slots_free",
            "draining",
            "trust_root_outdated",
            "capabilities",
            "capacity_reason",
            "updated_at_ms",
        ] {
            let mut v = sample();
            v.as_object_mut().unwrap().remove(name);
            assert!(!report(&v).contains("当时有接单余量"), "{name}");
        }
        for n in [json!(-1), json!(true), json!("0"), json!(u64::MAX)] {
            let mut v = sample();
            v["running_jobs"] = n;
            let s = report(&v);
            assert!(!s.contains("占用 0 项") && !s.contains("等候"));
        }
    }

    #[test]
    fn contradictory_records_never_override_stop_conditions() {
        for (field, value) in [
            ("slots", json!(1)),
            ("running_jobs", json!(1)),
            ("draining", json!(true)),
            ("trust_root_outdated", json!(true)),
            ("capabilities", json!([])),
            ("capacity_reason", json!("paused")),
        ] {
            let mut v = sample();
            v[field] = value;
            let s = report(&v);
            assert!(
                s.contains("记录不一致") && !s.contains("可接 2 项"),
                "{field}"
            );
            assert!(!s.contains("当时有接单余量"));
        }
        let mut v = sample();
        v["capacity_reason"] = json!("host_busy");
        v["sandbox_slots_free"] = json!(0);
        v["running_jobs"] = json!(1);
        let s = report(&v);
        assert!(s.contains("让出") && s.contains("占用 1 项"));
        v["capabilities"] = json!([]);
        assert!(report(&v).contains("记录不一致"));
    }

    #[test]
    fn local_free_space_does_not_confirm_claim_admission() {
        let mut v = sample();
        for used in [0, 1] {
            v["running_jobs"] = json!(used);
            v["sandbox_slots_free"] = json!(2 - used);
            let s = report(&v);
            assert!(s.contains("本机估算") && s.contains("可能仍在等中心确认"));
        }
    }

    #[test]
    fn unknown_or_inconsistent_reasons_do_not_confirm_a_reply() {
        let mut v = sample();
        v["sandbox_slots_free"] = json!(0);
        for reason in ["unknown", "slots_busy"] {
            v["capacity_reason"] = json!(reason);
            let s = report(&v);
            assert!(s.contains("接单情况待确认"));
            assert!(!s.contains("曾收到中心回复") && !s.contains("名额已满"));
        }
    }

    #[test]
    fn known_minimum_trust_version_must_be_met() {
        let mut v = sample();
        v["min_trust_root_version"] = json!(2);
        assert!(!report(&v).contains("等候"));
        for version in [json!(null), json!(0), json!(1), json!("2"), json!(-1)] {
            v["trust_root_version"] = version;
            assert!(!report(&v).contains("当时有接单余量"));
        }
        v["trust_root_version"] = json!(2);
        assert!(report(&v).contains("当时有接单余量"));
    }

    #[test]
    fn invalid_duplicate_and_versioned_records_do_not_echo_input() {
        for bad in [
            br#"{"slots":2,"slo\u0074s":2,"extra":"private"}"#.as_slice(),
            br#"{"schema_version":"private"}"#,
            br#"{"state":"private"} {}"#,
            b"[]",
            b"\xff",
        ] {
            let s = describe(bad, 1, true, true);
            assert!(s.contains("记录无效") && !s.contains("private"));
        }
        let mut v = sample();
        v["capacity_reason"] = json!("unknown\nprivate");
        v["capabilities"] = json!(["lean4:l1", "private"]);
        let s = report(&v);
        assert!(
            s.contains("能力待确认") && !s.contains("private") && !s.contains("当时有接单余量")
        );
    }
}
