use super::{put, JobBinding, Policy};
use pmev_cas::bao_verify::MAX_OBJECT_LEN;
use pmev_contract::{
    edge_v2::{LocalVerdict, ReceiptSummary, MAX_DIRECT_KPROOF_BYTES, MAX_SUMMARY_NAMES},
    pm_v1::is_valid_sha256_hex,
};
use serde::{Deserialize, Serialize};

const ALLOWED_AXIOMS: [&str; 3] = ["Classical.choice", "Quot.sound", "propext"];

const COMMIT_CONTEXT: &str = "pm-aegis quorum-das v1 ballot commitment";

// ---------------------------------------------------------------------------
// 选票与承诺
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Checker {
    Elaboration,
    Sieve,
    OfficialLean,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "vote", rename_all = "snake_case")]
// 每场最多 8 张票，不值得装箱。
#[allow(clippy::large_enum_variant)]
pub enum Ballot {
    /// 节点声称两个内核都接受了同一份证明。
    Accept {
        kproof_sha256: String,
        kproof_size_bytes: u64,
        /// 整个 `.kproof` 的 BLAKE3。抽查只能核对它，核对不了 `kproof_sha256`。
        bao_root_hash: String,
        public_olean_sha256: String,
        receipt_summary: ReceiptSummary,
        /// 重放所用官方 Lean 的提交。
        official_lean_commit: String,
    },
    Reject {
        rejected_by: Checker,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    /// 节点自选的随机数，使中心日志或旁观者无法由承诺猜出选票。
    pub nonce: [u8; 32],
    pub ballot: Ballot,
}

/// 节点与中心用同一算法计算承诺。`quorum_id` 防止跨场重放，`worker_id` 防止照抄他人。
pub fn commitment(
    quorum_id: &[u8; 32],
    job: &JobBinding,
    worker_id: &str,
    opening: &Opening,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(COMMIT_CONTEXT);
    put(&mut h, quorum_id);
    for field in [
        &job.lane_id,
        &job.request_id,
        &job.content_sha256,
        &job.environment_id,
    ] {
        put(&mut h, field.as_bytes());
    }
    put(&mut h, &(job.target_type_sha256.len() as u64).to_le_bytes());
    for digest in &job.target_type_sha256 {
        put(&mut h, digest.as_bytes());
    }
    put(&mut h, worker_id.as_bytes());
    put(&mut h, &opening.nonce);
    match &opening.ballot {
        Ballot::Accept {
            kproof_sha256,
            kproof_size_bytes,
            bao_root_hash,
            public_olean_sha256,
            receipt_summary: s,
            official_lean_commit,
        } => {
            put(&mut h, b"accept");
            put(&mut h, kproof_sha256.as_bytes());
            put(&mut h, &kproof_size_bytes.to_le_bytes());
            put(&mut h, bao_root_hash.as_bytes());
            put(&mut h, public_olean_sha256.as_bytes());
            put(&mut h, official_lean_commit.as_bytes());
            put(&mut h, s.kernel_git_rev.as_bytes());
            put(
                &mut h,
                match s.verdict {
                    LocalVerdict::Verified => b"verified",
                    LocalVerdict::TaintedVerified => b"tainted_verified",
                },
            );
            let mut list = |items: Vec<&String>| {
                put(&mut h, &(items.len() as u64).to_le_bytes());
                for item in items {
                    put(&mut h, item.as_bytes());
                }
            };
            list(s.target_type_sha256.iter().collect());
            list(s.axioms.iter().collect());
            list(s.taint_reasons.iter().collect());
        }
        Ballot::Reject { rejected_by } => {
            put(&mut h, b"reject");
            put(
                &mut h,
                match rejected_by {
                    Checker::Elaboration => b"elaboration",
                    Checker::Sieve => b"sieve",
                    Checker::OfficialLean => b"official_lean",
                },
            );
        }
    }
    *h.finalize().as_bytes()
}

/// 接受票自身是否成立。不成立的票按反对处理。
pub(super) fn accept_is_sound(ballot: &Ballot, job: &JobBinding, policy: &Policy) -> bool {
    let Ballot::Accept {
        kproof_sha256,
        kproof_size_bytes,
        bao_root_hash,
        public_olean_sha256,
        receipt_summary: s,
        official_lean_commit,
    } = ballot
    else {
        return false;
    };
    [kproof_sha256, bao_root_hash, public_olean_sha256]
        .into_iter()
        .all(|h| is_valid_sha256_hex(h))
        // 能直传的证明应当交给中心复核；超过 bao 上限的无法抽查。
        && (MAX_DIRECT_KPROOF_BYTES + 1..=MAX_OBJECT_LEN).contains(kproof_size_bytes)
        && policy.sieve_revisions.contains(&s.kernel_git_rev)
        && policy.lean_commits.contains(official_lean_commit)
        && s.target_type_sha256 == job.target_type_sha256
        && s.axioms.iter().all(|a| ALLOWED_AXIOMS.contains(&a.as_str()))
        && s.taint_reasons.len() <= MAX_SUMMARY_NAMES
        && (s.verdict == LocalVerdict::Verified) == s.taint_reasons.is_empty()
}

/// 两张接受票是否一致。内核提交可以不同，那正是异构的目的；证明字节也可以不同。
/// 公共 `.olean` 必须相同，因为下游会导入它。
pub(super) fn agree(a: &Ballot, b: &Ballot) -> bool {
    let key = |ballot: &Ballot| match ballot {
        Ballot::Accept {
            public_olean_sha256,
            receipt_summary: s,
            ..
        } => Some((
            public_olean_sha256.clone(),
            s.verdict,
            s.target_type_sha256.clone(),
            s.axioms.clone(),
            s.taint_reasons.clone(),
        )),
        Ballot::Reject { .. } => None,
    };
    key(a).is_some_and(|k| key(b) == Some(k))
}
