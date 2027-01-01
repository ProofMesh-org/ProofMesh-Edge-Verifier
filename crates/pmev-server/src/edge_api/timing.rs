//! Opt-in local timings. The handler ends when its response is ready for Axum.

use axum::response::Response;
use pmev_contract::pm_v1::is_valid_lease_id;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_ROWS: usize = 4096;
static SINK: OnceLock<Option<Sink>> = OnceLock::new();

struct Sink {
    run: String,
    origin: OnceLock<Instant>,
    sender: mpsc::Sender<Sample>,
    dropped: Arc<AtomicU64>,
}

struct Sample {
    op: &'static str,
    from_us: u64,
    us: u64,
    status: u16,
    key: Option<String>,
    marks: BTreeMap<&'static str, u64>,
}

struct Request {
    run: &'static str,
    began: Instant,
    key: Option<String>,
    marks: BTreeMap<&'static str, u64>,
}

tokio::task_local! {
    static REQUEST: RefCell<Request>;
}

fn micros(duration: Duration) -> u64 {
    duration.as_micros().try_into().unwrap_or(u64::MAX)
}

fn operation(endpoint: &'static str) -> Option<&'static str> {
    match endpoint {
        "claim" | "start" => Some(endpoint),
        "submit_result" => Some("submit"),
        _ => None,
    }
}

pub(super) async fn observe<F: Future<Output = Response>>(op: &'static str, fut: F) -> Response {
    let Some(op) = operation(op) else {
        return fut.await;
    };
    let Some(sink) = SINK.get_or_init(Sink::start) else {
        return fut.await;
    };
    if sink.sender.is_closed() {
        return fut.await;
    }
    let began = Instant::now();
    let origin = *sink.origin.get_or_init(|| began);
    let request = RefCell::new(Request {
        run: &sink.run,
        began,
        key: None,
        marks: BTreeMap::new(),
    });
    REQUEST
        .scope(request, async {
            let response = fut.await;
            let us = micros(began.elapsed());
            let _ = REQUEST.try_with(|cell| {
                let Ok(mut request) = cell.try_borrow_mut() else {
                    return;
                };
                let sample = Sample {
                    op,
                    from_us: micros(began.saturating_duration_since(origin)),
                    us,
                    status: response.status().as_u16(),
                    key: request.key.take(),
                    marks: std::mem::take(&mut request.marks),
                };
                if sink.sender.try_send(sample).is_err() {
                    sink.dropped.fetch_add(1, Ordering::Relaxed);
                }
            });
            response
        })
        .await
}

// Delivery consumes the offer. Do not bind an ID to a failed or superseded poll.
pub(super) fn delivery_id(id: &str) -> Option<String> {
    REQUEST.try_with(|_| id.to_owned()).ok()
}

pub(super) fn bind(id: &str) {
    let _ = REQUEST.try_with(|cell| {
        let Ok(mut request) = cell.try_borrow_mut() else {
            return;
        };
        if request.key.is_none() && is_valid_lease_id(id) {
            let digest = Sha256::new()
                .chain_update(request.run.as_bytes())
                .chain_update(b":")
                .chain_update(id.as_bytes())
                .finalize();
            request.key = Some(hex::encode(&digest[..16]));
        }
    });
}

pub(super) fn mark(label: &'static str) {
    if !matches!(
        label,
        "admitted" | "decoded" | "ready" | "delivered" | "processed" | "known" | "committing"
    ) {
        return;
    }
    let _ = REQUEST.try_with(|cell| {
        if let Ok(mut request) = cell.try_borrow_mut() {
            let us = micros(request.began.elapsed());
            request.marks.entry(label).or_insert(us);
        }
    });
}

fn valid_run(run: &str) -> bool {
    run.len() == 32 && run.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn local_file(path: &Path) -> bool {
    if !path.is_absolute() || path.file_name().is_none() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return false;
        };
        if !matches!(prefix.kind(), Prefix::Disk(_))
            || parts.any(|p| p.as_os_str().as_encoded_bytes().contains(&b':'))
        {
            return false;
        }
    }
    true
}

impl Sink {
    fn start() -> Option<Self> {
        if std::env::var("PMEV_TIMING").ok()?.as_str() != "1" {
            return None;
        }
        let run = std::env::var("PMEV_TIMING_RUN").ok()?;
        let path = PathBuf::from(std::env::var_os("PMEV_TIMING_FILE")?);
        if !valid_run(&run) || !local_file(&path) {
            return None;
        }
        let (sender, receiver) = mpsc::channel(128);
        let dropped = Arc::new(AtomicU64::new(0));
        let count = dropped.clone();
        std::thread::Builder::new()
            .name("center-timing".into())
            .spawn(move || {
                let _ = write_rows(path, receiver, &count);
            })
            .ok()?;
        Some(Self {
            run,
            origin: OnceLock::new(),
            sender,
            dropped,
        })
    }
}

// Assign sequence numbers only here so concurrent completions cannot reorder them.
fn write_rows(
    path: PathBuf,
    mut receiver: mpsc::Receiver<Sample>,
    dropped: &AtomicU64,
) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    for seq in 1..=MAX_ROWS {
        let Some(sample) = receiver.blocking_recv() else {
            break;
        };
        let mut line = serde_json::to_vec(&serde_json::json!({
            "v": 1, "side": "center", "seq": seq, "op": sample.op,
            "key": sample.key, "from_us": sample.from_us, "us": sample.us,
            "status": sample.status, "marks": sample.marks,
            "dropped": dropped.load(Ordering::Relaxed),
        }))?;
        if line.len() >= 1024 {
            break;
        }
        line.push(b'\n');
        file.write_all(&line)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn validates_local_inputs_and_operations() {
        assert!(valid_run(RUN));
        assert!(!valid_run(&RUN[1..]));
        assert!(!valid_run(&RUN.to_ascii_uppercase()));
        assert!(!local_file(Path::new("relative.jsonl")));
        #[cfg(windows)]
        {
            assert!(local_file(Path::new(r"D:\logs\run.jsonl")));
            assert!(!local_file(Path::new(r"\\server\share\run.jsonl")));
            assert!(!local_file(Path::new(r"D:\logs\old.txt:run")));
        }
        assert_eq!(operation("submit_result"), Some("submit"));
        assert_eq!(operation("heartbeat"), None);
    }

    #[test]
    fn request_keeps_only_first_allowed_marks_and_pseudonymous_key() {
        let request = RefCell::new(Request {
            run: RUN,
            began: Instant::now(),
            key: None,
            marks: BTreeMap::from([("decoded", 42)]),
        });
        REQUEST.sync_scope(request, || {
            let id = delivery_id("lease-0000000000000001").unwrap();
            assert_eq!(id, "lease-0000000000000001");
            REQUEST.with(|cell| assert!(cell.borrow().key.is_none()));
            mark("decoded");
            mark("untrusted");
            bind("lease-0000000000000000");
            bind("lease-000000000000000A");
            REQUEST.with(|cell| assert!(cell.borrow().key.is_none()));
            bind("lease-0000000000000001");
            bind("lease-0000000000000002");
            let digest = Sha256::digest(b"0123456789abcdef0123456789abcdef:lease-0000000000000001");
            REQUEST.with(|cell| {
                let state = cell.borrow();
                assert_eq!(state.key, Some(hex::encode(&digest[..16])));
                assert_eq!(state.marks, BTreeMap::from([("decoded", 42)]));
            });
        });
        assert!(delivery_id("lease-0000000000000001").is_none());
        mark("ready");
        bind("lease-0000000000000001");
    }
}
