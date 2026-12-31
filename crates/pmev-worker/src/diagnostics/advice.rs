/// 只解释记录时接新任务的限制。调用方核实近期有余量后才传入 ok，零占用时才建议等候。
pub(super) fn explain(reason: &str, center_drain: bool, waiting: bool) -> &'static str {
    match reason {
        "draining" if center_drain => "当时中心要求暂停接新任务。",
        "draining" => "当时暂停接新任务，记录未说明具体原因。",
        "paused" => "当时因程序更新暂停接新任务。",
        "trust_root" => "当时信任文件未满足中心要求，暂停接新任务。",
        "heartbeat_failed" => "记录显示当时联系异常，无法确认现在的连接情况。",
        "no_capability" => "当时无法接单。请核对运行账号、Lean 目录和隔离环境。",
        "host_busy" => "当时按设置让出电脑资源，暂停接新任务。",
        "slots_busy" => "当时名额已满或已有任务需要独占，暂停接新任务。",
        "insufficient_memory" => "当时无法确认有足够的内存接新任务。",
        "ok" if !center_drain && waiting => {
            "本机估算当时有接单余量，可能仍在等中心确认。能否接下具体任务还要看每题的内存要求。请先确认仍用同一账号和配置连接着中心，再等候派单。"
        }
        "ok" if !center_drain => "本机估算当时有接单余量，可能仍在等中心确认。能否接下具体任务还要看每题的内存要求。是否派单由中心决定。",
        _ => "接单情况待确认。请先核对运行账号、配置和矿机是否仍在运行。",
    }
}

#[cfg(test)]
mod tests {
    use super::explain;

    #[test]
    fn only_suggest_waiting_for_idle_capacity() {
        assert!(explain("ok", false, true).contains("等候"));
        assert!(!explain("ok", false, false).contains("等候"));
        for message in [explain("ok", true, true), explain("unknown", false, true)] {
            assert!(message.starts_with("接单情况待确认。"));
            assert!(!message.contains("等候"));
        }
    }

    #[test]
    fn attribute_drain_only_with_center_flag() {
        assert!(explain("draining", true, false).contains("中心"));
        assert!(!explain("draining", false, false).contains("中心"));
    }
}
