//! 仅解释本机已观察到的事实，不参与准入。心跳和领单都不披露考核状态。
use crate::client::CallError;
use pmev_contract::edge_v2::EdgeErrorCode;

/// 用心跳成功后重新采样的本机状态。空位可能还没有上报。
pub(super) fn capacity_hint(reason: &str, center_drain: bool) -> &'static str {
    if center_drain {
        return "中心要求暂停接新任务。";
    }
    match reason {
        "no_capability" => {
            "本机验证环境尚未就绪。请用启动矿机的账号运行 pmev-worker diagnose 核对 Lean 配置。启动时若用了 --config，体检时也请用 --config 指定同一份本地 .json 文件的绝对路径。沙箱检查结果请看启动日志。"
        }
        "trust_root" => "本机信任文件未满足中心要求，更新前暂停接单。",
        "host_busy" => "矿机正在按设置让出电脑资源，暂不接新任务。",
        "insufficient_memory" => "暂时无法确认有足够的可用内存，请检查内存占用和矿机的内存上限。",
        "slots_busy" => "本机暂时没有空位，等待已有任务释放资源。",
        "paused" => "程序更新期间暂停接新任务。",
        "draining" => "本机暂停接新任务。",
        "ok" => "本机估算有接单余量，具体题目还要看单题内存要求。心跳无法确认考核进度或业务接单资格。",
        _ => "接单状态待确认，请查看矿机运行日志。",
    }
}

/// 401 也可能源于凭据失效，不能由此断定账号缺少某个角色。
pub(super) fn refusal_hint(error: &CallError) -> &'static str {
    match error {
        CallError::Edge(EdgeErrorCode::Unauthorized) => {
            " 本次请求未获授权。请核对登录凭据是否有效、账号是否有验证权限。"
        }
        CallError::Edge(EdgeErrorCode::WorkerQuarantined) => {
            " 中心限制当前节点接单，请联系管理员核对节点状态。"
        }
        CallError::Edge(EdgeErrorCode::UnsupportedVersion) => {
            " 矿机和中心的协议版本不匹配，请检查更新。"
        }
        _ => "",
    }
}

/// 首次连接也要报告暂时性故障，连续重试只提示一次。
#[derive(Default)]
pub(super) struct HeartbeatNotices {
    last_hint: Option<&'static str>,
    transient_reported: bool,
}

impl HeartbeatNotices {
    pub(super) fn success(&mut self, hint: Option<&'static str>) -> Option<&'static str> {
        self.transient_reported = false;
        let hint = hint?;
        (self.last_hint.replace(hint) != Some(hint)).then_some(hint)
    }

    pub(super) fn failure(&mut self, error: &CallError) -> Option<&'static str> {
        self.last_hint = None;
        let repeated = std::mem::replace(&mut self.transient_reported, error.is_transient());
        if error.is_transient() {
            (!repeated).then_some(
                " 暂未收到有效的心跳回复，矿机会自动重试。若持续失败，请核对网络和中心地址。",
            )
        } else {
            Some(refusal_hint(error))
        }
    }
}

/// 所有槽共用领单许可。每种提示在一次运行中最多出现一次。
#[derive(Default)]
pub(super) struct ClaimNotices {
    empty: bool,
    assigned: bool,
}

impl ClaimNotices {
    pub(super) fn note(&mut self, assigned: bool) -> Option<&'static str> {
        let (seen, message) = if assigned {
            (
                &mut self.assigned,
                "中心已派发本次任务。这次派单无法证明考核通过或已获得正式接单权限。",
            )
        } else {
            (
                &mut self.empty,
                "本轮未派单。中心未说明原因，仅凭本机估算无法判断是否在等待考核或已有业务接单资格。可另开窗口，用相同配置运行 pmev-worker progress 查询中心记录。",
            )
        };
        (!std::mem::replace(seen, true)).then_some(message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_does_not_guess_which_role_is_missing() {
        let auth = refusal_hint(&CallError::Edge(EdgeErrorCode::Unauthorized));
        assert!(
            auth.contains("请求未获授权")
                && auth.contains("凭据")
                && auth.contains("是否有验证权限")
        );
        let device = refusal_hint(&CallError::Edge(EdgeErrorCode::WorkerQuarantined));
        assert!(device.contains("限制当前节点") && !device.contains("账号"));
        for error in [
            CallError::Edge(EdgeErrorCode::InvalidRequest),
            CallError::Transient {
                reason: "private".into(),
                retry_after: None,
            },
            CallError::Protocol("private".into()),
        ] {
            assert_eq!(refusal_hint(&error), "");
        }
    }

    #[test]
    fn report_a_first_outage_once_and_reset_on_recovery() {
        let mut notices = HeartbeatNotices::default();
        let error = CallError::Transient {
            reason: "private".into(),
            retry_after: None,
        };
        let first = notices.failure(&error).unwrap();
        assert!(
            first.contains("自动重试") && !first.contains("private") && !first.contains("授权")
        );
        assert!(notices.failure(&error).is_none());
        assert!(notices.success(None).is_none());
        assert_eq!(notices.failure(&error), Some(first));
        let auth = notices
            .failure(&CallError::Edge(EdgeErrorCode::Unauthorized))
            .unwrap();
        assert!(auth.contains("请求未获授权"));
        let idle = Some(capacity_hint("ok", false));
        assert_eq!(notices.success(idle), idle);
        assert!(notices.success(idle).is_none());
        assert_eq!(notices.failure(&error), Some(first));
        assert_eq!(notices.success(idle), idle);
    }

    #[test]
    fn only_attribute_a_pause_to_the_center_when_explicit() {
        assert!(capacity_hint("draining", true).contains("中心要求"));
        assert!(!capacity_hint("draining", false).contains("中心"));
        let tools = capacity_hint("no_capability", false);
        for detail in [
            "启动矿机的账号",
            "--config",
            "同一份本地 .json 文件的绝对路径",
        ] {
            assert!(tools.contains(detail));
        }
        for (reason, expected) in [
            ("no_capability", "验证环境尚未就绪"),
            ("insufficient_memory", "内存"),
            ("trust_root", "信任文件"),
            ("host_busy", "让出电脑资源"),
            ("slots_busy", "没有空位"),
            ("paused", "程序更新"),
            ("private", "待确认"),
        ] {
            let hint = capacity_hint(reason, false);
            assert!(hint.contains(expected));
            assert!(!hint.contains("接单余量") && !hint.contains("private"));
        }
    }

    #[test]
    fn only_explain_the_first_empty_reply_and_first_lease() {
        let mut notices = ClaimNotices::default();
        let empty = notices.note(false).unwrap();
        assert!(empty.contains("本轮未派单") && empty.contains("中心未说明原因"));
        assert!(empty.contains("仅凭本机估算无法判断是否在等待考核"));
        assert!(empty.contains("相同配置") && empty.contains("pmev-worker progress"));
        let assigned = notices.note(true).unwrap();
        assert!(assigned.contains("本次任务") && assigned.contains("无法证明考核通过"));
        for _ in 0..10 {
            assert!(notices.note(false).is_none());
            assert!(notices.note(true).is_none());
        }
    }
}
