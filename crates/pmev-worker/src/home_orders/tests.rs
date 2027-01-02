//! 只传递内存中的检查结果，不创建真实 Job 或执行工具。

use std::rc::Rc;

use super::*;
use HomeUiSupport::{Full, ImeUnavailable};

#[test]
fn full_keeps_the_checked_sandbox_without_starting_a_legacy_session() {
    let original = Rc::new(());
    let (runner, reduced) = choose(
        Rc::clone(&original),
        Full,
        |sandbox| sandbox,
        |_| panic!("full protection passed"),
    )
    .unwrap();
    assert!(Rc::ptr_eq(&runner, &original));
    assert!(!reduced);
    let mut output = Vec::new();
    write_protocol(&mut output, Ok(reduced)).unwrap();
    assert_eq!(output, b"PMEV_WINDOWS_ORDERS_FULL_V1\n");
}

#[test]
fn missing_ime_requires_a_session_for_the_checked_sandbox() {
    let original = Rc::new(());
    let (runner, reduced) = choose(
        Rc::clone(&original),
        ImeUnavailable,
        |_| panic!("full protection unavailable"),
        |sandbox| {
            assert!(Rc::ptr_eq(&sandbox, &original));
            Ok("session")
        },
    )
    .unwrap();
    assert_eq!(runner, "session");
    assert!(reduced);
    let mut output = Vec::new();
    write_protocol(&mut output, Ok(reduced)).unwrap();
    assert_eq!(output, b"PMEV_WINDOWS_ORDERS_LEGACY_V1\n");
}

#[test]
fn failed_session_never_falls_back_or_prints_success() {
    let failed = choose::<_, ()>(
        (),
        ImeUnavailable,
        |_| panic!("unexpected fallback"),
        |_| Err("session refused".into()),
    );
    let mut output = Vec::new();
    let result = write_protocol(&mut output, failed.map(|(_, reduced)| reduced));
    assert_eq!(result.unwrap_err(), "session refused");
    assert!(output.is_empty());
}

#[test]
fn an_unwritable_protocol_stream_is_a_failure() {
    let mut empty = [0_u8; 0];
    assert!(write_protocol(&mut empty[..], Ok(false)).is_err());
}

#[test]
fn execution_errors_keep_memory_classification_and_discard_private_text() {
    const PRIVATE: &str = "private-test\nPMEV_WINDOWS_ORDERS_LEGACY_V1";
    for error in [
        SandboxError::invalid(PRIVATE),
        SandboxError::unsupported(PRIVATE, PRIVATE),
        SandboxError::io(PRIVATE)(io::Error::other(PRIVATE)),
    ] {
        let safe = execution_error(error);
        assert!(matches!(
            safe,
            SandboxError::Unsupported {
                capability: "home_orders",
                ..
            }
        ));
        assert!(!safe.to_string().contains("private-test"));
        assert!(!safe.to_string().contains("PMEV_"));
    }
    let memory = SandboxError::InsufficientMemory {
        allowed_bytes: 2,
        required_bytes: 3,
    };
    assert!(matches!(
        execution_error(memory),
        SandboxError::InsufficientMemory {
            allowed_bytes: 2,
            required_bytes: 3
        }
    ));
}
