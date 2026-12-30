use super::*;

#[derive(Default, Clone)]
pub(super) struct MemorySnapshot {
    pub(super) peak_server_tree_kib: u64,
    pub(super) peak_worker_tree_kib: u64,
    pub(super) peak_combined_tree_kib: u64,
    pub(super) server_by_name_hwm_kib: BTreeMap<String, u64>,
    pub(super) worker_by_name_hwm_kib: BTreeMap<String, u64>,
}

/// Samples Linux `/proc/<pid>/status` every 200 ms to observe real process-tree RSS and
/// per-process `VmHWM` for server (including `kproof-replay` and `CenterCompiler` sandbox)
/// and worker (including `lean` and `kproof-export`).
pub(super) struct ProcessTreeMonitor {
    worker_pid: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    stats: Arc<Mutex<MemorySnapshot>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ProcessTreeMonitor {
    pub(super) fn start(server_pid: u32) -> Self {
        let worker_pid = Arc::new(AtomicU32::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(Mutex::new(MemorySnapshot::default()));
        let worker_ref = Arc::clone(&worker_pid);
        let stop_ref = Arc::clone(&stop);
        let stats_ref = Arc::clone(&stats);
        let thread = std::thread::spawn(move || {
            while !stop_ref.load(Ordering::Relaxed) {
                sample_proc_trees(server_pid, worker_ref.load(Ordering::Relaxed), &stats_ref);
                std::thread::sleep(Duration::from_millis(200));
            }
            sample_proc_trees(server_pid, worker_ref.load(Ordering::Relaxed), &stats_ref);
        });
        Self {
            worker_pid,
            stop,
            stats,
            thread: Some(thread),
        }
    }

    pub(super) fn set_worker_pid(&self, pid: u32) {
        self.worker_pid.store(pid, Ordering::Relaxed);
    }

    pub(super) fn finish(mut self) -> MemorySnapshot {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.stats.lock().unwrap().clone()
    }
}

impl Drop for ProcessTreeMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(target_os = "linux")]
fn sample_proc_trees(server_pid: u32, worker_pid: u32, stats: &Mutex<MemorySnapshot>) {
    struct ProcEntry {
        ppid: u32,
        name: String,
        rss_kib: u64,
        hwm_kib: u64,
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let mut table: HashMap<u32, ProcEntry> = HashMap::new();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Ok(text) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut proc_name = String::new();
        let mut ppid = 0u32;
        let mut rss_kib = 0u64;
        let mut hwm_kib = 0u64;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Name:") {
                proc_name = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("PPid:") {
                ppid = rest.trim().parse().unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(0);
            }
        }
        children.entry(ppid).or_default().push(pid);
        table.insert(
            pid,
            ProcEntry {
                ppid,
                name: proc_name,
                rss_kib,
                hwm_kib,
            },
        );
    }

    let collect_tree = |root: u32, by_name: &mut BTreeMap<String, u64>| -> u64 {
        if root == 0 {
            return 0;
        }
        let mut total_rss = 0u64;
        let mut stack = vec![root];
        let mut seen = BTreeSet::new();
        while let Some(pid) = stack.pop() {
            if !seen.insert(pid) {
                continue;
            }
            if let Some(info) = table.get(&pid) {
                let _ = info.ppid;
                total_rss += info.rss_kib;
                let peak = info.hwm_kib.max(info.rss_kib);
                let slot = by_name.entry(info.name.clone()).or_insert(0);
                *slot = (*slot).max(peak);
            }
            if let Some(kids) = children.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        }
        total_rss
    };

    let mut snap = stats.lock().unwrap();
    let server_rss = collect_tree(server_pid, &mut snap.server_by_name_hwm_kib);
    let worker_rss = collect_tree(worker_pid, &mut snap.worker_by_name_hwm_kib);
    snap.peak_server_tree_kib = snap.peak_server_tree_kib.max(server_rss);
    snap.peak_worker_tree_kib = snap.peak_worker_tree_kib.max(worker_rss);
    snap.peak_combined_tree_kib = snap
        .peak_combined_tree_kib
        .max(server_rss.saturating_add(worker_rss));
}

#[cfg(not(target_os = "linux"))]
fn sample_proc_trees(_server_pid: u32, _worker_pid: u32, _stats: &Mutex<MemorySnapshot>) {}
