//! The build range is a local policy. Job probes separately establish IME support.

use super::{Result, SandboxError};
use std::mem::size_of;
use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOEXW;
use windows_sys::Win32::System::SystemServices::VER_NT_WORKSTATION;

const VERSION_SIZE: u32 = size_of::<OSVERSIONINFOEXW>() as u32;
const VER_PLATFORM_WIN32_NT: u32 = 2;

pub(super) fn ensure_legacy_client() -> Result<()> {
    let mut version = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: VERSION_SIZE,
        ..Default::default()
    };
    // SAFETY: RtlGetVersion accepts the extended structure through its common prefix.
    // The size names the full, aligned, writable buffer, live for the entire call.
    let status = unsafe { RtlGetVersion((&raw mut version).cast()) };
    check_version(status, &version)
}

fn check_version(status: i32, version: &OSVERSIONINFOEXW) -> Result<()> {
    if status == 0
        && version.dwOSVersionInfoSize == VERSION_SIZE
        && version.dwPlatformId == VER_PLATFORM_WIN32_NT
        && u32::from(version.wProductType) == VER_NT_WORKSTATION
        && version.dwMajorVersion == 10
        && version.dwMinorVersion == 0
        && (10_240..=22_000).contains(&version.dwBuildNumber)
    {
        Ok(())
    } else {
        Err(SandboxError::unsupported(
            "legacy_client",
            "could not confirm an eligible Windows client build",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(build: u32) -> OSVERSIONINFOEXW {
        OSVERSIONINFOEXW {
            dwOSVersionInfoSize: VERSION_SIZE,
            dwMajorVersion: 10,
            dwMinorVersion: 0,
            dwBuildNumber: build,
            dwPlatformId: 2,
            wProductType: 1,
            ..Default::default()
        }
    }

    fn rejected(status: i32, version: &OSVERSIONINFOEXW) {
        assert!(matches!(
            check_version(status, version),
            Err(SandboxError::Unsupported {
                capability: "legacy_client",
                detail,
            }) if detail == "could not confirm an eligible Windows client build"
        ));
    }

    #[test]
    fn build_limits_are_inclusive() {
        for build in [10_240, 19_045, 22_000] {
            check_version(0, &client(build)).unwrap();
        }
        for build in [0, 10_239, 22_001, 22_621, u32::MAX] {
            rejected(0, &client(build));
        }
    }

    #[test]
    fn rejects_servers_domain_controllers_and_other_versions() {
        let mut version = client(22_000);
        for product in [0, 2, 3, u8::MAX] {
            version.wProductType = product;
            rejected(0, &version);
        }
        let mut version = client(22_000);
        for (major, minor) in [(0, 0), (6, 3), (9, 0), (10, 1), (11, 0)] {
            version.dwMajorVersion = major;
            version.dwMinorVersion = minor;
            rejected(0, &version);
        }
    }

    #[test]
    fn rejects_uncertain_or_inconsistent_results() {
        let mut version = client(22_000);
        rejected(-1, &version);
        rejected(1, &version);
        rejected(0, &OSVERSIONINFOEXW::default());
        for size in [0, VERSION_SIZE - 1, VERSION_SIZE + 1] {
            version.dwOSVersionInfoSize = size;
            rejected(0, &version);
        }
        version = client(22_000);
        for platform in [0, 1, u32::MAX] {
            version.dwPlatformId = platform;
            rejected(0, &version);
        }
    }
}
