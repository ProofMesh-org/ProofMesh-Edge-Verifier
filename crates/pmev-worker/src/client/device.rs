//! 用户主动发起的设备登录与资格查询。中心心跳和领取协议保持不变。
use super::{header, EdgeClient, Token, CALL_TIMEOUT};
use crate::Outcome;
use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use serde::{de::DeserializeOwned, Deserialize};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

const UNKNOWN: &str =
    "无法确认签发结果，已停止轮询。请先到原站个人令牌页检查并撤销本次遗留令牌，再重新登录";
const EXPIRED: &str = "设备码已过期，未保存凭据";
const ROLE: &str = "draft_verifier";

// 错误只带 HTTP 状态码。0 表示网络、编码或格式错误，禁止回显原始响应。
fn post<T: DeserializeOwned>(
    agent: &ureq::Agent,
    url: String,
    auth: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<T, u16> {
    let bytes = post_bytes(agent, url, auth, body, timeout)?;
    serde_json::from_slice(&bytes).map_err(|_| 0)
}

fn post_bytes(
    agent: &ureq::Agent,
    url: String,
    auth: Option<&str>,
    body: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, u16> {
    let mut req = agent
        .post(url)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(value) = auth {
        req = req.header(header::AUTHORIZATION, value);
    }
    let reply = req
        .config()
        .timeout_global(Some(timeout))
        .build()
        .send(body)
        .map_err(|_| 0u16)?;
    if reply.status() != 200 {
        return Err(reply.status().as_u16());
    }
    let mut bytes = Vec::new();
    reply
        .into_body()
        .into_reader()
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| 0u16)?;
    if bytes.len() > 4096 {
        return Err(0);
    }
    Ok(bytes)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    device_code: String,
    user_code: String,
    interval: u64,
    expires_in: u64,
}

fn secret_shape(s: &str) -> bool {
    // pm-host 的句柄和 PAT 后缀均为 32 个随机字节的无填充 base64url。
    s.len() == 43
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Start {
    fn valid(&self) -> bool {
        (1..=3600).contains(&self.interval)
            && (1..=3600).contains(&self.expires_in)
            && secret_shape(&self.device_code)
            && self.user_code.len() == 9
            && self.user_code.bytes().enumerate().all(|(i, c)| {
                if i == 4 {
                    c == b'-'
                } else {
                    c.is_ascii_uppercase() || c.is_ascii_digit()
                }
            })
    }
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Poll {
    AuthorizationPending {},
    SlowDown {},
    Approved { member_id: String, issued: Issued },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issued {
    draft_verifier: Grant,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    member_id: String,
    role: String,
    token_id: String,
    token: String,
}

impl Grant {
    fn checked(self, member: &str) -> Result<Token, &'static str> {
        if member.trim().is_empty()
            || member != self.member_id
            || self.role != ROLE
            || !self
                .token_id
                .strip_prefix("pat_")
                .is_some_and(|id| id.len() == 12 && id.bytes().all(|c| c.is_ascii_hexdigit()))
            || !self.token.strip_prefix("pmt_").is_some_and(secret_shape)
        {
            return Err(UNKNOWN);
        }
        Token::parse(&self.token).map_err(|_| UNKNOWN)
    }
}

pub(crate) fn login(server: &str, file: &Path) -> Outcome {
    let (base, loopback) = EdgeClient::endpoint(server)?;
    let agent = EdgeClient::agent(loopback);
    let before = Instant::now();
    let start: Start = post(
        &agent,
        format!("{base}/auth/github/device/start"),
        None,
        br#"{"roles":["draft_verifier"]}"#,
        CALL_TIMEOUT,
    )
    .map_err(|status| match status {
        404 | 405 => "站点未提供设备登录，请核对地址或使用 enroll",
        429 => "登录请求过于频繁，请稍后手动重试",
        _ => "无法启动设备登录，请核对站点和网络",
    })?;
    if !start.valid() {
        return Err("站点返回的设备登录信息无效".into());
    }
    let deadline = before + Duration::from_secs(start.expires_in);
    let mut interval = Duration::from_secs(start.interval);
    let body = serde_json::to_vec(&serde_json::json!({"device_code":start.device_code}))
        .map_err(|_| "无法生成设备登录请求")?;
    println!("请在 https://github.com/login/device 输入 {}，确认授权给本机使用的 ProofMesh 应用。请勿转发验证码。", start.user_code);
    let token = loop {
        if deadline.saturating_duration_since(Instant::now()) <= interval {
            return Err(EXPIRED.into());
        }
        std::thread::sleep(interval);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(EXPIRED.into());
        }
        // poll 会消费句柄并可能已签发令牌。只有明确 pending / slow_down 才可继续。
        let poll = post(
            &agent,
            format!("{base}/auth/github/device/poll"),
            None,
            &body,
            CALL_TIMEOUT.min(left),
        )
        .map_err(|status| match status {
            403 => "主站未批准，请核对 GitHub 授权、账号和草稿权限",
            _ => UNKNOWN,
        })?;
        match poll {
            Poll::AuthorizationPending {} => (),
            Poll::SlowDown {} => interval += Duration::from_secs(5),
            Poll::Approved { member_id, issued } => {
                break issued.draft_verifier.checked(&member_id)?
            }
        }
    };
    token
        .save_with_site(file, Some(&base))
        .map_err(|_| "已签发但本机保存失败。请先在原站撤销本次令牌，核对本地身份和文件权限")?;
    println!(
        "已保存草稿验证身份，节点编号 {}。请运行 start，随后用 progress 查询中心资格。",
        pmev_contract::edge_v2::edge_worker_id(token.expose())
    );
    Ok(())
}

#[derive(Deserialize)]
struct Progress {
    worker_id: String,
    member_id: String,
    trusted: bool,
    draft_state: Stage,
    formal_state: Stage,
    draft_exam_passed: Option<bool>,
    formal_exam_passed: Option<bool>,
}

// 同一份回复单独解析提示，重键或格式错误不影响资格。具名的无标签变体只接受对象。
#[derive(Deserialize)]
struct ProgressHints {
    draft_memory_wait: DraftMemoryWait,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum DraftMemoryWait {
    Fields {
        reason: String,
        budget_mb: u32,
        required_mb: u32,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Disabled,
    Waiting,
    Testing,
    Pending,
    Ready,
    Blocked,
}

impl Stage {
    fn label(&self, exam_passed: bool) -> &'static str {
        match self {
            Self::Disabled => "未启用",
            Self::Waiting if exam_passed => "考核已通过，接单条件待确认",
            Self::Waiting => "等待条件满足",
            Self::Testing => "考核中",
            Self::Pending => "待中心确认",
            Self::Ready => "具备资格",
            Self::Blocked => "已暂停",
        }
    }
}

impl EdgeClient {
    pub(crate) fn progress(&self) -> Outcome {
        let invalid = "未得到有效的中心回复，资格未知";
        let bytes = post_bytes(
            &self.control_agent,
            format!("{}/edge/v2/me", self.base),
            Some(&self.authorization),
            b"{}",
            CALL_TIMEOUT,
        )
        .map_err(|status| match status {
            404 | 405 => "中心不支持此查询，资格未知。可用 status 查看本地历史",
            401 | 403 => "中心拒绝查询，资格未知。请核对本机身份及权限",
            _ => invalid,
        })?;
        let state: Progress = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
        if state.worker_id != self.worker_id || state.member_id.trim().is_empty() {
            return Err("中心身份不匹配，资格未知".into());
        }
        println!("{}", state.message_with_hint(&bytes));
        Ok(())
    }
}

impl Progress {
    fn message_with_hint(&self, bytes: &[u8]) -> String {
        let message = self.message();
        let conflicting_pass = self.formal_exam_passed == Some(true)
            && (self.draft_exam_passed != Some(true)
                || !matches!(self.formal_state, Stage::Waiting));
        if self.trusted
            || !matches!(self.draft_state, Stage::Waiting)
            || !matches!(self.formal_state, Stage::Disabled | Stage::Waiting)
            || conflicting_pass
        {
            return message;
        }
        let Ok(hints) = serde_json::from_slice::<ProgressHints>(bytes) else {
            return message;
        };
        let DraftMemoryWait::Fields {
            reason,
            budget_mb: budget,
            required_mb: required,
        } = hints.draft_memory_wait;
        if required != HOME_SMALL_LEAF_ESTIMATE_MB || !(256..required).contains(&budget) {
            return message;
        }
        let advice = match reason.as_str() {
            "insufficient_memory" => {
                "电脑实际要腾出的内存量可能不同。可先保存工作，退出闲置应用，稍后再查 progress。"
            }
            "sandbox_cap" => {
                "矿机给任务的内存上限也低于要求，仅退出应用还不够。请核对矿机的内存设置。"
            }
            _ => return message,
        };
        let gap = required - budget;
        format!("{message}按矿机上次报到的数据估算，草稿验证每题可用内存 {budget} MiB，本次检查需要 {required} MiB，额度还差 {gap} MiB。{advice}")
    }

    fn message(&self) -> String {
        let draft_passed = !self.trusted && self.draft_exam_passed == Some(true);
        let draft = if matches!(self.draft_state, Stage::Disabled) {
            "草稿考核未启用".to_owned()
        } else {
            format!("草稿验证{}", self.draft_state.label(draft_passed))
        };
        let formal = if self.trusted {
            "可信验证身份，未查询可信通道接单资格".to_owned()
        } else {
            let draft_valid = match self.draft_state {
                Stage::Ready => self.draft_exam_passed != Some(false),
                Stage::Waiting => draft_passed,
                _ => false,
            };
            let formal_passed = draft_valid && self.formal_exam_passed == Some(true);
            format!("受限正式计算{}", self.formal_state.label(formal_passed))
        };
        format!(
            "中心考核记录显示节点 {}，{draft}，{formal}。当前连接、授权和接单条件需实时复核。核准和积分另查。",
            self.worker_id
        )
    }
}

#[cfg(test)]
mod tests;
