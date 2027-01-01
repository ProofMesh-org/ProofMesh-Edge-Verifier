//! Pure checks on synthetic Job records. No Windows API calls or child processes.

use super::*;

#[test]
fn job_memory_rounds_down_to_the_supplied_page_size() {
    let min = crate::limits::MIN_MEMORY_BYTES;
    for page in [4096_u32, 16 * 1024, 64 * 1024] {
        let next = min + u64::from(page);
        for (bytes, expected) in [
            (min, min),
            (min + 1, min),
            (next - 1, min),
            (next, next),
            (next + 1, next),
        ] {
            assert_eq!(
                aligned_job_memory(bytes, page).unwrap(),
                usize::try_from(expected).unwrap(),
                "bytes={bytes}, page={page}"
            );
        }
    }
}

#[test]
fn job_memory_rejects_invalid_pages_and_limits_below_the_minimum() {
    let min = crate::limits::MIN_MEMORY_BYTES;
    for page in [0, 1, 4095, 4097, 6144, u32::MAX] {
        assert!(
            aligned_job_memory(crate::limits::GIB, page).is_err(),
            "page={page}"
        );
    }
    for bytes in [0, min - 4096, min - 1] {
        assert!(aligned_job_memory(bytes, 4096).is_err(), "bytes={bytes}");
    }
    // A lease at the minimum cannot fund even one page of this size.
    assert!(aligned_job_memory(min, 128 * 1024 * 1024).is_err());
}

#[test]
fn job_memory_respects_the_native_pointer_width() {
    assert_eq!(
        aligned_job_memory(usize::MAX as u64, 4096).unwrap(),
        usize::MAX - 4095
    );
    // Truncation to 32 bits would leave a seemingly valid lease.
    let four_gib = 4 * crate::limits::GIB;
    let bytes = four_gib + crate::limits::MIN_MEMORY_BYTES + 1;
    #[cfg(target_pointer_width = "32")]
    for overflow in [four_gib, bytes, u64::MAX] {
        assert!(
            aligned_job_memory(overflow, 4096).is_err(),
            "bytes={overflow}"
        );
    }
    #[cfg(target_pointer_width = "64")]
    assert_eq!(aligned_job_memory(bytes, 4096).unwrap() as u64, bytes - 1);
}

#[test]
fn job_limits_require_all_five_flags_and_exact_values() {
    use windows_sys::Win32::System::JobObjects::{
        JOBOBJECT_BASIC_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_AFFINITY,
    };

    let required = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    assert_eq!(JOB_LIMIT_FLAGS, required);
    let memory = 128 * 1024 * 1024;
    let processes = 7;
    let limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION {
            LimitFlags: required,
            ActiveProcessLimit: processes,
            PriorityClass: NORMAL_PRIORITY_CLASS,
            ..Default::default()
        },
        JobMemoryLimit: memory,
        PeakJobMemoryUsed: 4096,
        ..Default::default()
    };
    let valid =
        |info: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION| valid_job_limits(info, memory, processes);
    // Only ordinary affinity may be added. Flip every bit to cover missing limits,
    // both breakaway flags, subset affinity and unknown flags in either case.
    for flags in [required, required | JOB_OBJECT_LIMIT_AFFINITY] {
        let mut info = limits;
        info.BasicLimitInformation.LimitFlags = flags;
        assert!(valid(&info));
        for bit in 0..u32::BITS {
            let change = 1u32 << bit;
            info.BasicLimitInformation.LimitFlags = flags ^ change;
            assert_eq!(valid(&info), change == JOB_OBJECT_LIMIT_AFFINITY, "{bit}");
        }
    }
    for delta in [1, 4096, 65536] {
        for actual in [memory - delta, memory + delta] {
            let mut info = limits;
            info.JobMemoryLimit = actual;
            assert!(!valid(&info), "{actual}");
        }
    }
    for actual in [processes - 1, processes + 1] {
        let mut info = limits;
        info.BasicLimitInformation.ActiveProcessLimit = actual;
        assert!(!valid(&info), "{actual}");
    }
    for priority in [
        0,
        windows_sys::Win32::System::Threading::HIGH_PRIORITY_CLASS,
    ] {
        let mut info = limits;
        info.BasicLimitInformation.PriorityClass = priority;
        assert!(!valid(&info), "{priority}");
    }
}

#[test]
fn job_ui_requires_every_requested_bit_even_with_extra_protection() {
    assert_eq!(JOB_OBJECT_UILIMIT_ALL & 0x1ff, 0x1ff);
    for mask in [JOB_OBJECT_UILIMIT_ALL, JOB_OBJECT_UILIMIT_ALL | 0x200] {
        assert!(valid_job_ui(mask));
        for bit in 0..u32::BITS {
            let flag = 1u32 << bit;
            if JOB_OBJECT_UILIMIT_ALL & flag != 0 {
                assert!(!valid_job_ui(mask & !flag), "missing {flag:#x}");
            }
        }
    }
}

#[test]
fn job_cpu_requires_the_same_group_and_exact_nonzero_mask() {
    let mask = (1usize << (usize::BITS - 1)) | 1;
    let processors = ProcessorSet { group: 1, mask };
    let cpu = |group, mask| GROUP_AFFINITY {
        Group: group,
        Mask: mask,
        Reserved: [0; 3],
    };
    assert!(valid_job_cpu(&cpu(1, mask), processors));
    assert!(!valid_job_cpu(&cpu(0, mask), processors));
    for actual in [0, 1, mask | 2, mask ^ 3] {
        assert!(!valid_job_cpu(&cpu(1, actual), processors), "{actual:#x}");
    }
    let empty = ProcessorSet { group: 1, mask: 0 };
    assert!(!valid_job_cpu(&cpu(1, 0), empty));
}

#[test]
fn job_query_preserves_the_first_error_and_checks_length_before_fields() {
    // Use the target ABI's sizes without constructing partially filled Win32 records.
    fn check_query<const N: usize>(stage: &'static str, verify: &'static str) {
        for code in [87, 5, 122] {
            let failed = Err(io::Error::from_raw_os_error(code));
            let result = validate_job_query::<[u8; N]>(failed, stage, verify, |_| {
                panic!("{stage} inspected a failed query")
            });
            assert!(matches!(
                result,
                Err(SandboxError::Io { context, source })
                    if context == stage && source.raw_os_error() == Some(code)
            ));
        }

        let bytes = N as u32;
        let value = [0x5au8; N];
        for returned in [0, bytes - 1, bytes + 1, 2 * bytes, u32::MAX] {
            let result = validate_job_query(Ok((value, returned)), stage, verify, |_| {
                panic!("{stage} inspected {returned} bytes, expected {bytes}")
            });
            assert!(matches!(
                result,
                Err(SandboxError::Unsupported { capability, .. }) if capability == verify
            ));
        }

        let result = validate_job_query(Ok((value, bytes)), stage, verify, |_| false);
        assert!(matches!(
            result,
            Err(SandboxError::Unsupported { capability, .. }) if capability == verify
        ));
        validate_job_query(Ok((value, bytes)), stage, verify, |actual| actual == &value).unwrap();
    }

    check_query::<{ size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() }>(
        "job_limits_query",
        "job_limits_verify",
    );
    check_query::<{ size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() }>(
        "job_ui_query",
        "job_ui_verify",
    );
    check_query::<{ size_of::<GROUP_AFFINITY>() }>("job_cpu_query", "job_cpu_verify");
}
