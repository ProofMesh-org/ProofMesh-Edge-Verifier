//! Offline diagnostics only. Resolve a drive once, then open each child relative to
//! its checked parent handle. Never pass an untrusted DOS path to a filesystem API.

use std::fs::File;
use std::io;
use std::mem::{size_of, size_of_val};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::Path;
use std::ptr::{from_mut, null_mut};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileFsFullSizeInformation, NtOpenFile, NtQueryVolumeInformationFile, FILE_DIRECTORY_FILE,
    FILE_NON_DIRECTORY_FILE, FILE_OPEN_NO_RECALL, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_FULL_SIZE_INFORMATION;
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
    UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, QueryDosDeviceW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DEVICE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_UNPINNED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn check(status: i32) -> io::Result<()> {
    if status < 0 {
        // SAFETY: Pure translation of a native status code, including missing files.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

fn volume(letter: u8) -> io::Result<String> {
    let drive = [u16::from(letter.to_ascii_uppercase()), u16::from(b':'), 0];
    let mut names = [0u16; 512];
    // SAFETY: The drive name is terminated and the buffer length is in UTF-16 units.
    if unsafe { QueryDosDeviceW(drive.as_ptr(), names.as_mut_ptr(), names.len() as u32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // Only the first mapping is current. Reject network redirectors, SUBST and devices
    // before opening anything. Use this native name even if the drive is remapped later.
    let end = names.iter().position(|&c| c == 0).ok_or_else(denied)?;
    let mut name = String::from_utf16(&names[..end]).map_err(|_| denied())?;
    let id = name
        .strip_prefix(r"\Device\HarddiskVolume")
        .ok_or_else(denied)?;
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return Err(denied());
    }
    name.push('\\');
    Ok(name)
}

fn open_component(
    parent: Option<&File>,
    name: &str,
    directory: bool,
    pin: bool,
) -> io::Result<File> {
    let mut wide: Vec<_> = name.encode_utf16().collect();
    let length = u16::try_from(size_of_val(wide.as_slice())).map_err(|_| denied())?;
    let object_name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: wide.as_mut_ptr(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.map_or(null_mut(), AsRawHandle::as_raw_handle),
        ObjectName: &object_name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        ..Default::default()
    };
    // FILE_OPEN_NO_RECALL is invalid for a directory. No component may be a
    // reparse point, and offline attributes are checked before continuing.
    let (access, kind) = if directory {
        (FILE_TRAVERSE, FILE_DIRECTORY_FILE)
    } else {
        (
            FILE_READ_DATA,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_NO_RECALL,
        )
    };
    let mut handle = null_mut();
    // SAFETY: The parent, name and buffers outlive this synchronous, open-only call.
    check(unsafe {
        NtOpenFile(
            &mut handle,
            access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attrs,
            &mut IO_STATUS_BLOCK::default(),
            if pin && !directory {
                FILE_SHARE_READ
            } else {
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            },
            kind | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
        )
    })?;
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(denied());
    }
    // SAFETY: NtOpenFile succeeded and ownership transfers exactly once.
    let file = unsafe { File::from_raw_handle(handle) };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The file owns this handle and info is a valid writable output buffer.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let unsafe_attributes = FILE_ATTRIBUTE_DEVICE
        | FILE_ATTRIBUTE_OFFLINE
        | FILE_ATTRIBUTE_REPARSE_POINT
        | FILE_ATTRIBUTE_UNPINNED
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
        | FILE_ATTRIBUTE_RECALL_ON_OPEN;
    if info.dwFileAttributes & unsafe_attributes != 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && info.nNumberOfLinks != 1)
    {
        return Err(denied());
    }
    Ok(file)
}

fn valid_component(part: &str) -> bool {
    if part.is_empty()
        || part.ends_with(['.', ' '])
        || part.contains([':', '"', '<', '>', '|', '*', '?'])
        || part.chars().any(char::is_control)
    {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) && !port.is_some_and(|n| {
        matches!(n, "¹" | "²" | "³") || (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    })
}

fn open_checked(path: &Path, directory: bool, pin: bool) -> io::Result<File> {
    let path = path.to_str().ok_or_else(denied)?;
    let [letter, b':', b'\\' | b'/', ..] = path.as_bytes() else {
        return Err(denied());
    };
    let parts = path[3..].split(['\\', '/']);
    if !letter.is_ascii_alphabetic() || !parts.clone().all(valid_component) {
        return Err(denied());
    }
    let mut current = open_component(None, &volume(*letter)?, true, false)?;
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        current = open_component(
            Some(&current),
            part,
            directory || parts.peek().is_some(),
            pin,
        )?;
    }
    Ok(current)
}

/// Return the same read-only, single-link local file that passed the checks.
pub fn open_local(path: &Path) -> io::Result<File> {
    open_checked(path, false, false)
}

/// Keep the same checked file open for shared reading only, without reopening by name.
pub fn open_pinned_local(path: &Path) -> io::Result<File> {
    open_checked(path, false, true)
}

/// Query the caller's free bytes on the existing cache directory's volume.
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let dir = open_checked(path, true, false)?;
    let mut size = FILE_FS_FULL_SIZE_INFORMATION::default();
    // SAFETY: Synchronous directory handle, matching information class and buffer size.
    check(unsafe {
        NtQueryVolumeInformationFile(
            dir.as_raw_handle(),
            &mut IO_STATUS_BLOCK::default(),
            from_mut(&mut size).cast(),
            size_of::<FILE_FS_FULL_SIZE_INFORMATION>() as u32,
            FileFsFullSizeInformation,
        )
    })?;
    u64::try_from(size.CallerAvailableAllocationUnits)
        .ok()
        .and_then(|n| n.checked_mul(u64::from(size.SectorsPerAllocationUnit)))
        .and_then(|n| n.checked_mul(u64::from(size.BytesPerSector)))
        .ok_or_else(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read;

    #[test]
    fn rejects_ambiguous_names_before_lookup() {
        for path in [
            r"relative",
            r"C:file",
            r"\\server\share",
            r"\\.\pipe\p",
            r"\\?\C:\file",
            r"C:\..\file",
            r"C:\file:stream",
            r"C:\NUL.txt",
            r"C:\a\COM¹",
            "C:\\a\0b",
        ] {
            assert_eq!(
                open_local(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn local_file_and_cache_reject_aliases_and_wrong_types() -> io::Result<()> {
        let dir = std::env::temp_dir().join(format!("pmev-diag-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let path = dir.join("示例.json");
        let alias = dir.join("alias");
        fs::write(&path, "test")?;
        let mut text = String::new();
        open_local(&path)?.read_to_string(&mut text)?;
        assert_eq!(text, "test");
        let pinned = open_pinned_local(&path)?;
        assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::remove_file(&path).is_err());
        assert!(open_local(&path).is_ok());
        drop(pinned);
        fs::OpenOptions::new().write(true).open(&path)?;
        available_bytes(&dir)?;
        assert!(open_local(&dir).is_err());
        assert!(available_bytes(&path).is_err());
        assert!(available_bytes(&alias).is_err() && !alias.exists());
        fs::hard_link(&path, &alias)?;
        assert!(open_local(&path).is_err() && open_local(&alias).is_err());
        fs::remove_file(alias)?;
        fs::remove_file(path)?;
        fs::remove_dir(dir)
    }
}
