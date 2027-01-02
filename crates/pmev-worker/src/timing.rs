//! 可选的进程内计时。只有独立写线程接触文件，停机时不等待它排空。

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

use pmev_contract::pm_v1::is_valid_lease_id;
use sha2::{Digest, Sha256};

const MAX_ROWS: usize = 4096;
const MAX_LINE: usize = 320;
static SINK: OnceLock<Option<Sink>> = OnceLock::new();
static CLOSED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicUsize = AtomicUsize::new(0);

struct Sink {
    run: String,
    origin: OnceLock<Instant>,
    tx: mpsc::SyncSender<Sample>,
}

struct Sample {
    op: &'static str,
    key: Option<String>,
    from_us: u64,
    us: u64,
    status: &'static str,
    lean_ms: Option<u64>,
}

fn valid_config(run: &str, path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return false;
        };
        if !matches!(prefix.kind(), Prefix::Disk(_))
            || parts.any(|part| part.as_os_str().as_encoded_bytes().contains(&b':'))
        {
            return false;
        }
    }
    path.is_absolute()
        && path.file_name().is_some()
        && run.len() == 32
        && run.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn init() -> Option<Sink> {
    if std::env::var("PMEV_TIMING").ok().as_deref() != Some("1") {
        return None;
    }
    let run = std::env::var("PMEV_TIMING_RUN").ok()?;
    let path = PathBuf::from(std::env::var_os("PMEV_TIMING_FILE")?);
    if !valid_config(&run, &path) {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel(128);
    let _writer = std::thread::Builder::new()
        .name("worker-timing".into())
        .spawn(move || {
            let _ = write_log(path, rx);
            CLOSED.store(true, Relaxed);
        })
        .ok()?;
    Some(Sink {
        run,
        origin: OnceLock::new(),
        tx,
    })
}

pub(crate) fn begin() -> Option<Instant> {
    let sink = SINK.get_or_init(init).as_ref()?;
    if CLOSED.load(Relaxed) {
        return None;
    }
    let now = Instant::now();
    Some(now.max(*sink.origin.get_or_init(|| now)))
}

pub(crate) fn emit(
    op: &'static str,
    lease: Option<&str>,
    began: Option<Instant>,
    status: &'static str,
    lean_ms: Option<u64>,
) {
    let Some(began) = began else { return };
    let ended = Instant::now();
    let Some(Some(sink)) = SINK.get() else { return };
    let Some(&origin) = sink.origin.get() else {
        return;
    };
    let sample = sample(
        &sink.run,
        op,
        lease,
        status,
        lean_ms,
        began - origin,
        ended - began,
    );
    if sample.is_none_or(|row| sink.tx.try_send(row).is_err()) {
        DROPPED.fetch_add(1, Relaxed);
    }
}

fn sample(
    run: &str,
    op: &'static str,
    lease: Option<&str>,
    status: &'static str,
    lean_ms: Option<u64>,
    offset: Duration,
    elapsed: Duration,
) -> Option<Sample> {
    if !matches!(
        op,
        "claim" | "start" | "prepare" | "execute" | "submit" | "submit_all"
    ) || !matches!(status, "ok" | "empty" | "error" | "cancel")
        || (lean_ms.is_some() && op != "execute")
        || (lease.is_none() != (op == "claim" && status != "ok"))
    {
        return None;
    }
    let key = match lease {
        Some(id) if is_valid_lease_id(id) => {
            let mut hash = Sha256::new();
            hash.update(run.as_bytes());
            hash.update(b":");
            hash.update(id.as_bytes());
            Some(hex::encode(&hash.finalize()[..16]))
        }
        Some(_) => return None,
        None => None,
    };
    Some(Sample {
        op,
        key,
        from_us: offset.as_micros().try_into().ok()?,
        us: elapsed.as_micros().try_into().ok()?,
        status,
        lean_ms,
    })
}

fn line(row: Sample, seq: usize, dropped: usize) -> Option<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&serde_json::json!({
        "v": 1, "side": "worker", "seq": seq, "op": row.op, "key": row.key,
        "from_us": row.from_us, "us": row.us, "status": row.status,
        "lean_ms": row.lean_ms, "dropped": dropped,
    }))
    .ok()?;
    bytes.push(b'\n');
    (bytes.len() <= MAX_LINE).then_some(bytes)
}

fn write_log(path: PathBuf, rx: mpsc::Receiver<Sample>) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    // 并发调用按实际写出顺序编号，时间范围由各自的单调时钟读数给出。
    for (seq, row) in (1..=MAX_ROWS).zip(rx) {
        let Some(bytes) = line(row, seq, DROPPED.load(Relaxed)) else {
            break;
        };
        file.write_all(&bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "0123456789abcdef0123456789abcdef";
    const ID: &str = "lease-0000000000000001";

    #[test]
    fn config_requires_lower_hex_and_an_absolute_file() {
        let file = Path::new(if cfg!(windows) {
            r"C:\lab\w.jsonl"
        } else {
            "/lab/w.jsonl"
        });
        assert!(valid_config(RUN, file));
        assert!(!valid_config(&RUN[..31], file));
        assert!(!valid_config(&RUN.to_uppercase(), file));
        assert!(!valid_config(RUN, Path::new("w.jsonl")));
        #[cfg(windows)]
        {
            assert!(!valid_config(RUN, Path::new(r"\\server\lab\w.jsonl")));
            assert!(!valid_config(RUN, Path::new(r"C:\lab\existing:stream")));
        }
    }

    #[test]
    fn exact_redacted_line() {
        let row = sample(
            RUN,
            "execute",
            Some(ID),
            "ok",
            Some(2),
            Duration::from_nanos(1999),
            Duration::from_micros(2345),
        )
        .unwrap();
        let bytes = line(row, 7, 1).unwrap();
        assert_eq!(bytes.last(), Some(&b'\n'));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({
                "v": 1, "side": "worker", "seq": 7, "op": "execute",
                "key": "8251d4bf933ac794cd58bf024efece99", "from_us": 1, "us": 2345,
                "status": "ok", "lean_ms": 2, "dropped": 1,
            })
        );
    }

    #[test]
    fn reject_unknown_labels_and_bad_lease_links() {
        let make =
            |op, id, status| sample(RUN, op, id, status, None, Duration::ZERO, Duration::ZERO);
        assert!(make("claim", None, "empty").unwrap().key.is_none());
        assert!(make("claim", None, "error").is_some());
        assert!(make("claim", None, "ok").is_none());
        assert!(make("claim", Some(ID), "empty").is_none());
        assert!(make("submit", None, "ok").is_none());
        assert!(make("submit", Some("lease-0000000000000000"), "ok").is_none());
        assert!(make("submit", Some("lease-000000000000000A"), "ok").is_none());
        assert!(make("other", Some(ID), "ok").is_none());
        assert!(make("execute", Some(ID), "other").is_none());
    }

    #[test]
    fn largest_numbers_fit_in_one_line() {
        let d = Duration::from_micros(u64::MAX);
        let row = sample(RUN, "execute", Some(ID), "cancel", Some(u64::MAX), d, d).unwrap();
        assert!(line(row, MAX_ROWS, usize::MAX).is_some());
        assert!(sample(RUN, "start", Some(ID), "ok", Some(1), d, d).is_none());
    }
}
