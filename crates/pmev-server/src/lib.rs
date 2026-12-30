//! Center-side server: Host-facing lanes, callbacks and operator metrics.
#![forbid(unsafe_code)]

pub mod admin_metrics;
pub mod app;
pub mod callback;
pub mod canary_checker;
pub mod central_review;
pub mod central_setup;
pub mod config;
pub mod dag_api;
pub mod dag_driver;
pub mod edge_api;
pub mod http_util;
pub mod internal_api;
pub mod metrics;
pub mod plans;
mod points;
pub mod r2;
pub mod scheduling;
pub mod shadow;
pub mod statement_compiler;

/// Unix milliseconds. A clock before 1970 reads as zero.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Resolves when the operator or the service manager asks the process to stop.
#[cfg(unix)]
pub fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

/// Resolves when the operator asks the process to stop.
#[cfg(windows)]
pub fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    let mut ctrl_c = tokio::signal::windows::ctrl_c()?;
    let mut ctrl_break = tokio::signal::windows::ctrl_break()?;
    Ok(async move {
        tokio::select! {
            _ = ctrl_c.recv() => {}
            _ = ctrl_break.recv() => {}
        }
    })
}
