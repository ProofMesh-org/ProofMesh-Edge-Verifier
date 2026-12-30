use super::{below, sha256_hex, RandomSource};
use pmev_contract::pm_v1::Request;

/// 伪造标识至少要有的随机十六进制位数。
const MIN_RANDOM_HEX: usize = 16;

pub(super) fn random_hex(rng: &mut dyn RandomSource, len: usize) -> String {
    let mut out = String::with_capacity(len + 16);
    while out.len() < len {
        out.push_str(&format!("{:016x}", rng.next_u64()));
    }
    out.truncate(len);
    out
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 末尾的小写十六进制段，要求前面是分隔符。纯数字可能是十进制编号，不认。
fn hex_tail(s: &str) -> Option<&str> {
    let tail = &s[s.rfind(['-', '_', ':', '.']).map_or(0, |i| i + 1)..];
    (tail.len() >= MIN_RANDOM_HEX
        && is_lower_hex(tail)
        && tail.bytes().any(|b| b.is_ascii_lowercase()))
    .then_some(tail)
}

fn is_uuid_v4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    s.is_ascii()
        && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|p| is_lower_hex(p))
        && parts[2].starts_with('4')
        && parts[3].starts_with(['8', '9', 'a', 'b'])
}

/// 按原标识的形式生成新标识。形式不认识时返回 `None`，宁可不用这个样本。
fn remint(id: &str, rng: &mut dyn RandomSource) -> Option<String> {
    if is_uuid_v4(id) {
        let h = random_hex(rng, 32);
        let variant = ["8", "9", "a", "b"][below(rng, 4)];
        return Some(format!(
            "{}-{}-4{}-{variant}{}-{}",
            &h[..8],
            &h[8..12],
            &h[13..16],
            &h[17..20],
            &h[20..]
        ));
    }
    let tail = hex_tail(id)?;
    Some(format!(
        "{}{}",
        &id[..id.len() - tail.len()],
        random_hex(rng, tail.len())
    ))
}

/// 与上游 `deterministic_v4_request_id` 相同。标识符字符集内没有需要 JSON 转义的字符。
fn v4_request_id(req: &Request, delivery_id: &str) -> String {
    let seed = format!(
        "[\"{}\",\"{}\",\"{}\",\"{}\"]",
        req.project_id, delivery_id, req.capability, req.environment_id
    );
    format!("v4-{}", &sha256_hex(seed.as_bytes())[..48])
}

/// 生成新的 `(request_id, delivery_id)`，保持上游两者之间可被节点验算的关系：
/// `pmjob-H` 对应 `vj_H`，`pmreplan-H` 与 delivery 相同，`v4-` 由其余字段推导。
/// `merge-…-<attempt>` 与任务代次绑定，不仿造。
pub(super) fn mint_identity(req: &Request, rng: &mut dyn RandomSource) -> Option<(String, String)> {
    if req.request_id.starts_with("merge-") {
        return None;
    }
    if req.request_id.starts_with("v4-") {
        let delivery = remint(&req.delivery_id, rng)?;
        let request = if req.request_id == v4_request_id(req, &req.delivery_id) {
            v4_request_id(req, &delivery)
        } else {
            remint(&req.request_id, rng)?
        };
        return Some((request, delivery));
    }
    let request = remint(&req.request_id, rng)?;
    let delivery = match (hex_tail(&req.request_id), hex_tail(&req.delivery_id)) {
        (Some(a), Some(b)) if a == b => {
            let prefix = &req.delivery_id[..req.delivery_id.len() - b.len()];
            format!("{prefix}{}", &request[request.len() - a.len()..])
        }
        _ => remint(&req.delivery_id, rng)?,
    };
    Some((request, delivery))
}
