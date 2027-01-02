use super::*;

#[test]
fn parses_kernel_text() {
    let host = parse_meminfo("MemTotal:  16 kB\nMemFree: 1 kB\nMemAvailable:   8 kB\n").unwrap();
    assert_eq!((host.total_bytes, host.available_bytes), (16384, 8192));
    assert_eq!(parse_meminfo("MemTotal: 16 kB\n"), None);
    assert_eq!(
        parse_meminfo("MemTotal: 99999999999999999999 kB\nMemAvailable: 1 kB"),
        None
    );

    let stat = "anon 10\nanon_thp 99\nshmem 5\n";
    assert_eq!(stat_value(stat, "anon"), Some(10));
    assert_eq!(stat_value(stat, "anon_"), None);
    assert_eq!(stat_value("max 3\noom_kill x\n", "oom_kill"), None);

    let psi = "some avg10=20.50 avg60=1.00 avg300=0.00 total=9\nfull avg10=7.00 total=1\n";
    assert_eq!(parse_pressure(psi), Some(20.5));
    assert_eq!(parse_pressure("full avg10=7.00"), None);
    assert_eq!(parse_pressure("some avg10=NaN"), None);
}

#[test]
fn only_zram_counts_as_compressed_swap() {
    let header = "Filename Type Size Used Priority\n";
    assert_eq!(parse_swaps(header), Some(SwapDevices::default()));
    let text = format!("{header}/dev/zram0 partition 4 0 100\n/swap.img file 8 0 -2\n");
    assert_eq!(
        parse_swaps(&text),
        Some(SwapDevices {
            zram_bytes: 4096,
            other_bytes: 8192
        })
    );
    assert_eq!(
        parse_swaps(&format!("{header}/dev/zram0 partition x")),
        None
    );

    let devices = |zram_bytes, other_bytes| SwapDevices {
        zram_bytes,
        other_bytes,
    };
    assert_eq!(devices(0, 0).allowance(100), 0);
    assert_eq!(devices(0, 500).allowance(100), 0);
    assert_eq!(devices(500, 1).allowance(100), 0);
    assert_eq!(devices(500, 0).allowance(100), 100);
    assert_eq!(devices(50, 0).allowance(100), 50);
}

#[test]
fn hybrid_or_foreign_hierarchies_are_refused() {
    assert_eq!(
        parse_own_cgroup("0::/user.slice/a.scope\n"),
        Some("user.slice/a.scope")
    );
    assert_eq!(parse_own_cgroup("0::/\n"), Some(""));
    assert_eq!(parse_own_cgroup("12:pids:/x\n0::/x\n"), None);
    assert_eq!(parse_own_cgroup("0::/x\n1:name=systemd:/x\n"), None);
    assert_eq!(parse_own_cgroup("0::/../x\n"), None);
    assert_eq!(parse_own_cgroup("0:://outside\n"), None);
    assert_eq!(parse_own_cgroup("0::/x/./y\n"), None);
}

/// Model a cgroup mount with ordinary files. These tests need no delegation.
fn sample(host: HostMemory, relative: &str, files: &[(&str, &str)]) -> io::Result<HostMemory> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mount = std::env::temp_dir().join(format!(
        "pmev-memory-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&mount).unwrap();
    fs::create_dir_all(mount.join(relative)).unwrap();
    for (name, value) in files {
        fs::write(mount.join(name), value).unwrap();
    }
    let result = effective_memory(&mount, Path::new(relative), host);
    fs::remove_dir_all(mount).unwrap();
    result
}

const BIG_HOST: HostMemory = HostMemory {
    total_bytes: 256 << 30,
    available_bytes: 128 << 30,
};

#[test]
fn delegated_limit_survives_supervisor_move_and_warm_cache() {
    let controls = [
        ("user/memory.max", "max\n"),
        ("user/unit/memory.max", "8589934592\n"), // 8 GiB
        ("user/unit/memory.current", "7516192768\n"), // 7 GiB
        (
            "user/unit/memory.stat",
            "inactive_file 6442450944\nfile_dirty 536870912\nfile_writeback 536870912\n",
        ),
    ];
    let before = sample(BIG_HOST, "user/unit", &controls).unwrap();
    let mut moved = controls.to_vec();
    moved.push(("user/unit/pmev-supervisor/memory.max", "1024"));
    let after = sample(BIG_HOST, "user/unit/pmev-supervisor", &moved).unwrap();
    assert_eq!(before, after);
    assert_eq!(after.total_bytes, 8 << 30);
    assert_eq!(after.available_bytes, 6 << 30);
    assert_eq!(aggregate_jobs_memory_cap(after), 4 << 30);
    assert_eq!(after.sandbox_cap(), (6 << 30) * 3 / 5);
}

#[test]
fn home_unit_is_already_half_the_machine_and_stays_a_hard_limit() {
    let config = [
        ("vm/memory.max", "8589934592"),
        ("vm/memory.current", "1342177280"),
        ("vm/pmev-worker.service/memory.max", "4294967296"),
        ("vm/pmev-worker.service/memory.current", "134217728"),
    ];
    for relative in [
        "vm/pmev-worker.service",
        "vm/pmev-worker.service/pmev-supervisor",
    ] {
        let host = sample(BIG_HOST, relative, &config).unwrap();
        assert_eq!(host.total_bytes, 8 << 30);
        assert_eq!(host.sandbox_cap(), (4 << 30) - SUPERVISOR_RESERVE);
        let mut busy = config;
        busy[3].1 = "3221225472";
        let host = sample(BIG_HOST, relative, &busy).unwrap();
        assert!((1 << 30) - host.sandbox_cap() <= 1);
        // If the outer host has less than this, the 60% rule still binds.
        let low = HostMemory {
            available_bytes: 1 << 30,
            ..BIG_HOST
        };
        assert_eq!(
            sample(low, relative, &busy).unwrap().sandbox_cap(),
            low.sandbox_cap()
        );
    }
    // The percentage may have been rounded down by half a page.
    assert!(is_home_ceiling((8 << 30) + 4096, 4 << 30));
    assert!(!is_home_ceiling(8 << 30, 3 << 30));
    let mut smaller = config;
    smaller[2].1 = "3221225472";
    let host = sample(BIG_HOST, "vm/pmev-worker.service", &smaller).unwrap();
    assert_eq!(host.total_bytes, 3 << 30);
    assert_eq!(host.sandbox_cap(), 3 << 29);
    // An identically sized generic cgroup is still a 4 GiB container.
    let other = sample(
        HostMemory {
            total_bytes: 8 << 30,
            available_bytes: 7 << 30,
        },
        "other.service",
        &[
            ("other.service/memory.max", "4294967296"),
            ("other.service/memory.current", "0"),
        ],
    )
    .unwrap();
    assert_eq!(other.total_bytes, 4 << 30);
}

#[test]
fn idle_home_service_can_reuse_active_unmapped_cache_without_overcounting() {
    let stats = "file 6442450944\ninactive_file 2147483648\nfile_dirty 0\nfile_writeback 0\nshmem 0\nfile_mapped 1073741824\nunevictable 0\n";
    let mut config = vec![
        ("vm/memory.max", "17179869184"),
        ("vm/memory.current", "9663676416"),
        ("vm/pmev-worker.service/memory.max", "8589934592"),
        ("vm/pmev-worker.service/memory.current", "7516192768"),
        ("vm/pmev-worker.service/memory.stat", stats),
    ];
    let sample_cap = |files: &[(&str, &str)]| {
        sample(BIG_HOST, "vm/pmev-worker.service", files)
            .unwrap()
            .sandbox_cap()
    };
    // Parent has 7 GiB available. Its 60% rule binds even on a warm cache.
    assert_eq!(sample_cap(&config), (7u64 << 30) * 3 / 5);
    config[1].1 = "7516192768";
    config.push((
        "vm/memory.stat",
        "inactive_file 6442450944\nfile_dirty 0\nfile_writeback 0\n",
    ));
    let cap = sample_cap(&config);
    // 8 GiB service - 7 GiB current + 5 GiB clean and unmapped.
    assert!(((6 << 30) - 1..=(6 << 30)).contains(&cap));
    config.push(("vm/pmev-worker.service/memory.high", "8053063680"));
    assert_eq!(sample_cap(&config), (1u64 << 29) * 3 / 5);
    assert_eq!(clean_unmapped_file(stats, 1), None);
    assert_eq!(clean_unmapped_file("file 1\nshmem 0", 1), None);
    assert_eq!(
        clean_unmapped_file(
            "file 100\nfile_dirty 1\nfile_writeback 2\nshmem 4\nfile_mapped 8\nunevictable 16",
            100
        ),
        Some(69)
    );
}

#[test]
fn high_does_not_count_inactive_pages_as_immediately_free() {
    let host = sample(
        BIG_HOST,
        "unit",
        &[
            ("unit/memory.max", "8589934592"),
            ("unit/memory.high", "6442450944"),
            ("unit/memory.current", "5368709120"),
            (
                "unit/memory.stat",
                "inactive_file 4294967296\nfile_dirty 0\nfile_writeback 0\n",
            ),
        ],
    )
    .unwrap();
    assert_eq!(host.total_bytes, 8 << 30);
    assert_eq!(host.available_bytes, 1 << 30);
}

#[test]
fn ancestor_pressure_can_bind_more_tightly_than_the_leaf() {
    let controls = [
        ("memory.max", "16000"),
        ("memory.high", "14000"),
        ("memory.current", "12000"),
        ("unit/memory.max", "8000"),
        ("unit/memory.high", "max"),
        ("unit/memory.current", "1000"),
    ];
    let host = sample(BIG_HOST, "unit", &controls).unwrap();
    assert_eq!(host.total_bytes, 8000);
    assert_eq!(host.available_bytes, 2000);
    let physical = HostMemory {
        total_bytes: 4000,
        available_bytes: 750,
    };
    assert_eq!(sample(physical, "unit", &controls).unwrap(), physical);
    assert_eq!(sample(physical, "", &[]).unwrap(), physical);
}

#[test]
fn malformed_limits_and_stale_stats_never_raise_the_budget() {
    assert!(sample(BIG_HOST, "", &[("memory.max", "not a number")]).is_err());
    assert!(sample(BIG_HOST, "", &[("memory.max", "1")]).is_err());
    let host = sample(
        BIG_HOST,
        "",
        &[
            ("memory.max", "2048"),
            ("memory.current", "2049"),
            (
                "memory.stat",
                "inactive_file 9999\nfile_dirty 0\nfile_writeback 0\n",
            ),
        ],
    )
    .unwrap();
    assert_eq!(host.total_bytes, 2048);
    assert_eq!(host.available_bytes, 0);
    assert_eq!(clean_inactive_file("inactive_file invalid", 42), None);
    assert_eq!(
        clean_inactive_file(
            "inactive_file 100\nfile_dirty 18446744073709551615\nfile_writeback 1\n",
            100
        ),
        Some(0)
    );
}

#[test]
fn aggregate_cap_is_half_of_host_total_memory() {
    assert_eq!(
        aggregate_jobs_memory_cap(HostMemory {
            total_bytes: 32 << 30,
            available_bytes: 20 << 30,
        }),
        16 << 30
    );
    assert_eq!(
        aggregate_jobs_memory_cap(HostMemory {
            total_bytes: 0,
            available_bytes: 0,
        }),
        0
    );
}

#[test]
fn stale_jobs_are_removed_from_both_jobs_subdir_and_legacy_root() {
    let nonce = std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_nanos();
    let base =
        std::env::temp_dir().join(format!("pmev-cgroup-stale-{}-{nonce}", std::process::id()));
    let jobs = base.join(JOBS);
    fs::create_dir_all(&jobs).unwrap();

    // Pick a PID that does not exist on this host.
    let dead_pid = (999_000_000u32..999_001_000u32)
        .find(|pid| !Path::new(&format!("/proc/{pid}")).exists())
        .expect("unused pid");
    let self_pid = std::process::id();

    let stale_new = jobs.join(format!("{JOB_PREFIX}{dead_pid}-0"));
    let stale_legacy = base.join(format!("{JOB_PREFIX}{dead_pid}-1"));
    let live_job = jobs.join(format!("{JOB_PREFIX}{self_pid}-0"));
    let supervisor = base.join(SUPERVISOR);
    for d in [&stale_new, &stale_legacy, &live_job, &supervisor] {
        fs::create_dir(d).unwrap();
    }

    let root = CgroupRoot {
        dir: base.clone(),
        jobs_dir: jobs.clone(),
    };
    root.remove_stale_jobs();

    assert!(!stale_new.exists());
    assert!(!stale_legacy.exists());
    assert!(live_job.exists());
    assert!(supervisor.exists());

    let _ = fs::remove_dir_all(&base);
}
