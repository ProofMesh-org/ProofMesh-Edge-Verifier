use std::io::{self, Read};

use super::{MAX_INIT_STREAM_ALLOC, MAX_ZSTD_WINDOW_LOG};

/// Read exactly one ordinary, dictionary-free zstd frame. Leave the extra
/// byte in the result so each caller can report its own expansion error.
pub(crate) fn decode_zstd(input: &[u8], limit: usize, window: u32) -> io::Result<Vec<u8>> {
    if !input.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || input.get(4).is_none_or(|f| f & 0x1b != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid zstd header or window",
        ));
    }
    decode_zstd_frame(input, limit, window, None)
}

/// Shared by PMOZ streams and singleton LCAS frames. Only LCAS may carry
/// a prepared dictionary. Return at most one byte past the signed length.
pub(crate) fn decode_zstd_frame(
    input: &[u8],
    limit: usize,
    window: u32,
    dictionary: Option<&zstd::dict::DecoderDictionary<'_>>,
) -> io::Result<Vec<u8>> {
    use zstd::stream::read::Decoder;
    use zstd::zstd_safe::{get_frame_header, FrameHeaderStatus, FrameType};

    let window = window.min(MAX_ZSTD_WINDOW_LOG);
    // Zstd may use single-pass decoding before checking the streaming
    // window limit when input and output both fit in the first call.
    match get_frame_header(input) {
        Ok(FrameHeaderStatus::Complete(header))
            if header.frameType == FrameType::ZSTD_frame
                && window >= 10
                && header.windowSize <= 1u64 << window => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid zstd header or window",
            ))
        }
    }
    let mut decoder = match dictionary {
        Some(dict) => Decoder::with_prepared_dictionary(input, dict)?,
        None => Decoder::with_buffer(input)?,
    }
    .single_frame();
    decoder.window_log_max(window)?;
    let mut out = Vec::new();
    out.try_reserve_exact(limit.min(MAX_INIT_STREAM_ALLOC))
        .map_err(io::Error::other)?;
    let mut chunk = [0; 16384];
    while out.len() <= limit {
        let want = chunk.len().min(limit + 1 - out.len());
        let n = decoder.read(&mut chunk[..want])?;
        if n == 0 {
            if !decoder.into_inner().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra zstd frame or trailing bytes",
                ));
            }
            break;
        }
        if out.capacity() - out.len() < n {
            let next = (limit + 1).min(out.capacity().saturating_mul(2).max(out.len() + n));
            out.try_reserve_exact(next - out.len())
                .map_err(io::Error::other)?;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub(crate) fn encode_zstd(
    encoder: &mut zstd::bulk::Compressor<'_>,
    raw: &[u8],
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(zstd::zstd_safe::compress_bound(raw.len()))
        .map_err(io::Error::other)?;
    encoder.compress_to_buffer(raw, &mut bytes)?;
    Ok(bytes)
}

pub(crate) fn compressor(level: i32, window: u32) -> io::Result<zstd::bulk::Compressor<'static>> {
    let mut encoder = zstd::bulk::Compressor::new(level)?;
    // Preserve the default level-4 parameters and byte stream.
    if window < MAX_ZSTD_WINDOW_LOG || level > 4 {
        if window < 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zstd window too small",
            ));
        }
        encoder.window_log(window.min(MAX_ZSTD_WINDOW_LOG))?;
    }
    Ok(encoder)
}
