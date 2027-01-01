//! Enumerate a single, complete CPU set snapshot. Affinity selection is unchanged.

use super::{check, Processor, Result, SandboxError};
use std::io;
use std::mem::size_of;
use std::ptr::null_mut;
use windows_sys::Win32::System::SystemInformation::{
    CpuSetInformation, GetSystemCpuSetInformation, SYSTEM_CPU_SET_INFORMATION,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

// Bound allocation independently of the size reported by the system.
const MAX_CPU_LIST_BYTES: u32 = 1024 * 1024;

pub(super) fn host_processors() -> Result<Vec<Processor>> {
    query_cpu_list(|buffer, returned| {
        let capacity = u32::try_from(buffer.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let data = if buffer.is_empty() {
            null_mut()
        } else {
            let ptr = buffer.as_mut_ptr().cast::<SYSTEM_CPU_SET_INFORMATION>();
            if !ptr.is_aligned() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            ptr
        };
        // SAFETY: the sizing call uses null and zero. Otherwise data is aligned and
        // writable for capacity bytes. The output count is a separate live integer.
        check(unsafe {
            GetSystemCpuSetInformation(data, capacity, returned, GetCurrentProcess(), 0)
        })
    })
    .and_then(|bytes| parse_cpu_list(&bytes))
    .map_err(SandboxError::io("list processors"))
}

fn query_cpu_list(
    mut query: impl FnMut(&mut [u8], &mut u32) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;

    // A zero-capacity sizing call, one fill and at most two more if the list grows.
    let mut fills_left = 3;
    let mut capacity = 0u32;
    loop {
        let len = usize::try_from(capacity).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(len)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        buffer.resize(len, 0);
        let mut returned = 0;
        match query(&mut buffer, &mut returned) {
            Ok(()) => {
                if returned == 0 || returned > capacity {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let used = usize::try_from(returned).map_err(|_| io::ErrorKind::InvalidData)?;
                buffer.truncate(used);
                return Ok(buffer);
            }
            Err(error)
                if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER as i32)
                    && returned > capacity
                    && returned <= MAX_CPU_LIST_BYTES
                    && fills_left > 0 =>
            {
                capacity = returned;
                fills_left -= 1;
            }
            Err(error) => return Err(error),
        }
    }
}

fn parse_cpu_list(bytes: &[u8]) -> io::Result<Vec<Processor>> {
    let invalid = io::ErrorKind::InvalidData;
    if bytes.is_empty() {
        return Err(invalid.into());
    }
    let mut found = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        let size = u32::from_ne_bytes(*rest.first_chunk::<4>().ok_or(invalid)?) as usize;
        let (record, next) = rest.split_at_checked(size).ok_or(invalid)?;
        // Even unknown records must contain both Size and Type within their own bounds.
        let kind = record.get(4..8).ok_or(invalid)?;
        rest = next;
        if kind != CpuSetInformation.to_ne_bytes() {
            continue;
        }
        if record.len() < size_of::<SYSTEM_CPU_SET_INFORMATION>() {
            return Err(invalid.into());
        }
        // SAFETY: the complete integer-only prefix is present, possibly unaligned.
        // The checked Type selects the CpuSet member of the union.
        let cpu = unsafe {
            record
                .as_ptr()
                .cast::<SYSTEM_CPU_SET_INFORMATION>()
                .read_unaligned()
                .Anonymous
                .CpuSet
        };
        found
            .try_reserve(1)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        found.push(Processor {
            group: cpu.Group,
            number: cpu.LogicalProcessorIndex,
            class: cpu.EfficiencyClass,
        });
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each response gives the reported byte count and Win32 error (zero for success).
    fn mock_cpu_list(responses: &[(u32, i32)]) -> io::Result<Vec<u8>> {
        let mut responses = responses.iter();
        let mut capacity = 0;
        let result = query_cpu_list(|buffer, bytes| {
            assert_eq!(buffer.len(), capacity);
            assert_eq!(*bytes, 0);
            let &(reported, code) = responses.next().expect("unexpected CPU list retry");
            *bytes = reported;
            capacity = reported as usize;
            if code == 0 {
                buffer.fill(42);
                Ok(())
            } else {
                buffer.fill(99);
                Err(io::Error::from_raw_os_error(code))
            }
        });
        assert!(responses.next().is_none(), "missing CPU list query");
        result
    }

    #[test]
    fn cpu_list_accepts_only_the_successful_prefix_after_growth() {
        assert_eq!(mock_cpu_list(&[(4, 122), (4, 0)]).unwrap(), [42; 4]);
        let replies = [(4, 122), (8, 122), (16, 122), (10, 0)];
        assert_eq!(mock_cpu_list(&replies).unwrap(), [42; 10]);
        assert_eq!(mock_cpu_list(&[(1 << 20, 122), (1, 0)]).unwrap(), [42]);
    }

    #[test]
    fn cpu_list_stops_on_other_errors_invalid_sizes_or_three_failed_fills() {
        let too_large = (1 << 20) + 1;
        let cases: &[&[(u32, i32)]] = &[
            &[(4, 87)],
            &[(0, 122)],
            &[(too_large, 122)],
            &[(4, 122), (too_large, 122)],
            &[(4, 122), (8, 5)],
            &[(4, 122), (4, 122)],
            &[(4, 122), (3, 122)],
            &[(4, 122), (8, 122), (16, 122), (32, 122)],
        ];
        for &replies in cases {
            let error = mock_cpu_list(replies).unwrap_err();
            assert_eq!(error.raw_os_error(), Some(replies.last().unwrap().1));
        }
    }

    #[test]
    fn cpu_list_rejects_zero_or_excessive_success_lengths() {
        for replies in [&[(4, 0)][..], &[(4, 122), (0, 0)], &[(4, 122), (5, 0)]] {
            let error = mock_cpu_list(replies).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    fn cpu_record_header(size: u32, kind: i32) -> Vec<u8> {
        [size.to_ne_bytes(), kind.to_ne_bytes()].concat()
    }

    #[test]
    fn cpu_list_skips_unknown_records_and_checks_the_entire_tail() {
        use std::mem::offset_of;
        let size = size_of::<SYSTEM_CPU_SET_INFORMATION>();
        let mut cpu = cpu_record_header(size as u32, CpuSetInformation);
        cpu.resize(size, 0);
        let group = offset_of!(SYSTEM_CPU_SET_INFORMATION, Anonymous.CpuSet.Group);
        cpu[group..group + 2].copy_from_slice(&2u16.to_ne_bytes());
        cpu[offset_of!(
            SYSTEM_CPU_SET_INFORMATION,
            Anonymous.CpuSet.LogicalProcessorIndex
        )] = 3;
        cpu[offset_of!(SYSTEM_CPU_SET_INFORMATION, Anonymous.CpuSet.EfficiencyClass)] = 5;
        let expected = Processor {
            group: 2,
            number: 3,
            class: 5,
        };
        let mut bytes = cpu_record_header(9, 99);
        bytes.push(0);
        assert!(parse_cpu_list(&bytes).unwrap().is_empty());
        bytes.extend_from_slice(&cpu);
        assert_eq!(parse_cpu_list(&bytes).unwrap(), [expected]);
        let empty = parse_cpu_list(&[]).unwrap_err();
        assert_eq!(empty.kind(), io::ErrorKind::InvalidData);
        for tail in [
            vec![1],
            cpu_record_header(0, 99),
            cpu_record_header(7, 99),
            cpu_record_header(9, 99),
            cpu_record_header(8, CpuSetInformation),
            cpu[..size - 1].to_vec(),
            [cpu_record_header(8, CpuSetInformation), cpu].concat(),
        ] {
            let invalid = [bytes.as_slice(), &tail].concat();
            let error = parse_cpu_list(&invalid).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }
}
