use super::{BlobEncoding, PartSpec, StoredPart, UploadError, HEAD_BYTES, LOG_TARGET};
use axum::body::Bytes;
use pmev_contract::kpz2::Kpz2StreamDecoder;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use tokio::sync::mpsc;

/// Large enough for every level up to 19 and far below what a hostile frame can ask for.
const MAX_ZSTD_WINDOW_LOG: u32 = 24;
const TEMP_PREFIX: &str = ".upload-";
const COPY_BYTES: usize = 256 * 1024;

/// Remove files a crashed process left behind.
pub fn clean_directory(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let ours = entry.file_name().to_string_lossy().starts_with(TEMP_PREFIX);
        if ours && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Hashes and stores output, and refuses to grow past the announced size.
struct Sink {
    file: NamedTempFile,
    hasher: Sha256,
    size: u64,
    limit: u64,
    head: Vec<u8>,
    disk_failed: bool,
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.limit - self.size {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if let Err(error) = self.file.write_all(bytes) {
            self.disk_failed = true;
            return Err(error);
        }
        self.hasher.update(bytes);
        self.size += bytes.len() as u64;
        let missing = HEAD_BYTES.saturating_sub(self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..missing]);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Unpack {
    Identity(Sink),
    Zstd(Box<zstd::stream::write::Decoder<'static, Sink>>),
    KproofZ2(Box<zstd::stream::write::Decoder<'static, Kpz2StreamDecoder<Sink>>>),
}

impl Unpack {
    fn new(encoding: BlobEncoding, sink: Sink) -> io::Result<Self> {
        Ok(match encoding {
            BlobEncoding::Identity => Self::Identity(sink),
            BlobEncoding::Zstd => {
                let mut decoder = zstd::stream::write::Decoder::new(sink)?;
                decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
                Self::Zstd(Box::new(decoder))
            }
            BlobEncoding::KproofZ2 => {
                let mut decoder = zstd::stream::write::Decoder::new(Kpz2StreamDecoder::new(sink))?;
                decoder.window_log_max(MAX_ZSTD_WINDOW_LOG)?;
                Self::KproofZ2(Box::new(decoder))
            }
        })
    }

    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Self::Identity(sink) => sink,
            Self::Zstd(decoder) => decoder,
            Self::KproofZ2(decoder) => decoder,
        }
    }

    fn finish_into_sink(self, already_failed: bool) -> (Sink, io::Result<()>) {
        match self {
            Self::Identity(sink) => (sink, Ok(())),
            Self::Zstd(decoder) => (decoder.into_inner(), Ok(())),
            Self::KproofZ2(decoder) => {
                let kpz2 = decoder.into_inner();
                if already_failed {
                    (kpz2.into_inner(), Ok(()))
                } else {
                    match kpz2.finish() {
                        Ok(sink) => (sink, Ok(())),
                        Err((sink, err)) => (sink, Err(err)),
                    }
                }
            }
        }
    }
}

/// Shared streaming decoder for authenticated multipart and R2 transports.
/// A dropped sender terminates the writer and removes incomplete staging files.
pub(in crate::edge_api) fn part_writer(
    spec: PartSpec,
    dir: &Path,
) -> (
    mpsc::Sender<Bytes>,
    tokio::task::JoinHandle<Result<StoredPart, UploadError>>,
) {
    let (chunks, mut input) = mpsc::channel(4);
    let dir = dir.to_owned();
    let writer = tokio::task::spawn_blocking(move || {
        store_part(|| input.blocking_recv().map(Ok), spec, &dir)
    });
    (chunks, writer)
}

/// Unpack and check an attachment that arrived in several files.
pub fn join(files: Vec<File>, spec: PartSpec, dir: &Path) -> Result<StoredPart, UploadError> {
    let mut files = files.into_iter();
    let mut current = files.next();
    let next = || loop {
        let mut piece = Vec::with_capacity(COPY_BYTES);
        let read = current
            .as_mut()?
            .take(COPY_BYTES as u64)
            .read_to_end(&mut piece);
        match read {
            Ok(0) => current = files.next(),
            read => return Some(read.map(|_| Bytes::from(piece))),
        }
    };
    store_part(next, spec, dir)
}

fn store_part(
    mut next: impl FnMut() -> Option<io::Result<Bytes>>,
    spec: PartSpec,
    dir: &Path,
) -> Result<StoredPart, UploadError> {
    let disk = |error: io::Error| {
        tracing::error!(target: LOG_TARGET, kind = ?error.kind(), "cannot store an upload");
        UploadError::Storage
    };
    let file = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempfile_in(dir)
        .map_err(disk)?;
    let sink = Sink {
        file,
        hasher: Sha256::new(),
        size: 0,
        limit: spec.size,
        head: Vec::new(),
        disk_failed: false,
    };
    let mut unpack = Unpack::new(spec.encoding, sink).map_err(disk)?;
    let mut received: u64 = 0;
    let mut unpacked = Ok(());
    while let Some(chunk) = next() {
        let chunk = chunk.map_err(disk)?;
        received += chunk.len() as u64;
        if received > spec.encoded_size {
            return Err(UploadError::Invalid);
        }
        unpacked = unpack.writer().write_all(&chunk);
        if unpacked.is_err() {
            break;
        }
    }
    if unpacked.is_ok() {
        unpacked = unpack.writer().flush();
    }
    let (sink, finish_res) = unpack.finish_into_sink(unpacked.is_err());
    let unpacked = unpacked.and(finish_res);
    if let Err(error) = unpacked {
        return Err(if sink.disk_failed {
            disk(error)
        } else {
            UploadError::Invalid
        });
    }
    if received != spec.encoded_size
        || sink.size != spec.size
        || !hex_matches(&sink.hasher.finalize(), &spec.sha256)
    {
        return Err(UploadError::Invalid);
    }
    sink.file.as_file().sync_all().map_err(disk)?;
    Ok(StoredPart {
        file: sink.file,
        head: sink.head,
    })
}

fn hex_matches(digest: &[u8], expected: &str) -> bool {
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    hex == expected
}
