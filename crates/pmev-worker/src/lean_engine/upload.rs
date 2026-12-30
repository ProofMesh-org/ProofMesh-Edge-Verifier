//! 将凭证编码到可重传的附件。摘要始终覆盖原文，直传阈值按编码后长度计算。

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, Write};
use std::path::Path;

use pmev_contract::edge_v2::{
    BlobEncoding, EdgeResult, KproofReport, KPROOF_Z2_MIN_BYTES, MAX_DIRECT_KPROOF_BYTES,
    PART_KPROOF,
};
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES};
use pmev_contract::kpz2::encode_kpz2_io;
use pmev_contract::pm_v1::FailureClass;
use sha2::{Digest, Sha256};

use crate::loop_runner::{infra_fault, Submission};

const BLOCK: usize = 128 * 1024;

pub(crate) fn open_regular_file(path: &Path) -> io::Result<(fs::File, u64)> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    let mut options = fs::File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("output is not a regular file"));
    }
    Ok((file, metadata.len()))
}

#[cfg(test)]
fn read_output(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let (file, size) = open_regular_file(path)?;
    if size > limit {
        return Err(io::Error::other("output is too large"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("output is too large"));
    }
    Ok(bytes)
}

/// 已知长度的分块直传从第一个字节起写入匿名文件。压缩时长度未知，
/// 超过直传上限后复制一次前缀并释放向量，只保留文件句柄。
#[derive(Default)]
struct PackedBody {
    bytes: Vec<u8>,
    file: Option<fs::File>,
    len: usize,
    limit: usize,
    not_smaller: bool,
    storage_failed: bool,
}

impl PackedBody {
    fn for_encoding(size: u64, encoding: BlobEncoding) -> io::Result<Self> {
        let plain = encoding == BlobEncoding::Identity;
        let file = if plain && size > MAX_DIRECT_KPROOF_BYTES {
            Some(tempfile::tempfile()?)
        } else {
            None
        };
        Ok(Self {
            file,
            limit: (if plain { size } else { size.saturating_sub(1) }) as usize,
            ..Self::default()
        })
    }

    fn append(&mut self, buf: &[u8], needed: usize) -> io::Result<()> {
        let direct = MAX_DIRECT_KPROOF_BYTES as usize;
        if needed > direct && self.file.is_none() {
            let mut file = tempfile::tempfile()?;
            file.write_all(&self.bytes)?;
            self.bytes = Vec::new();
            self.file = Some(file);
        }
        if let Some(file) = &mut self.file {
            file.write_all(buf)?;
        } else {
            if needed > self.bytes.capacity() {
                let capacity = needed.max(self.bytes.capacity().saturating_mul(2));
                self.bytes
                    .try_reserve_exact(capacity.min(self.limit).min(direct) - self.len)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
            }
            self.bytes.extend_from_slice(buf);
        }
        self.len = needed;
        Ok(())
    }

    fn submission(self, size: u64, digest: String, encoding: BlobEncoding) -> Submission {
        let report = KproofReport {
            kproof_sha256: digest,
            kproof_size_bytes: size,
            encoding,
            encoded_size_bytes: self.len as u64,
        };
        debug_assert_eq!(report.is_chunked(), self.file.is_some());
        let mut submission = Submission::from(EdgeResult::KproofUploaded(report));
        if let Some(file) = self.file {
            submission.chunk_file = Some(file);
        } else {
            submission.attachments.push((PART_KPROOF, self.bytes));
        }
        submission
    }
}

impl Write for PackedBody {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.len.saturating_add(buf.len());
        if needed > self.limit {
            self.not_smaller = true;
            return Err(io::Error::other(
                "compression did not reduce the certificate",
            ));
        }
        self.append(buf, needed)
            .inspect_err(|_| self.storage_failed = true)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 放在 BufReader 之下，连同已预读但解码器尚未消费的字节一起计入摘要。
struct RawInput<R> {
    source: R,
    digest: Sha256,
    len: u64,
    failed: bool,
}

impl<R: Read> Read for RawInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = loop {
            match self.source.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.failed = true;
                    return Err(e);
                }
                Ok(n) => break n,
            }
        };
        self.digest.update(&buf[..n]);
        self.len += n as u64;
        Ok(n)
    }
}

fn unreadable_certificate() -> Submission {
    infra_fault(FailureClass::Environment, "cannot read the certificate")
}

fn storage_fault(error: io::Error) -> Submission {
    use std::io::ErrorKind::{OutOfMemory, QuotaExceeded, StorageFull};
    let class = match error.kind() {
        OutOfMemory | QuotaExceeded | StorageFull => FailureClass::ResourceLimit,
        _ => FailureClass::Environment,
    };
    infra_fault(class, "cannot store the certificate for upload")
}

fn write_encoded(
    input: &mut impl BufRead,
    output: &mut PackedBody,
    size: u64,
    encoding: BlobEncoding,
) -> io::Result<()> {
    match encoding {
        BlobEncoding::Identity => {
            io::copy(input, output)?;
        }
        BlobEncoding::Zstd => {
            let mut encoder = zstd::stream::write::Encoder::new(output, 3)?;
            encoder.set_pledged_src_size(Some(size))?;
            io::copy(input, &mut encoder)?;
            encoder.finish()?;
        }
        BlobEncoding::KproofZ2 => {
            // 单帧 zstd-1。内层变换后的长度事先未知，不能用原文长度作承诺。
            let mut encoder = zstd::stream::write::Encoder::new(output, 1)?;
            encode_kpz2_io(input, &mut encoder)?;
            encoder.finish()?;
        }
    }
    Ok(())
}

pub(super) fn upload(
    path: &Path,
    use_kpz2: bool,
    prefer_identity: bool,
) -> Result<Submission, Submission> {
    let (mut file, size) = open_regular_file(path).map_err(|_| unreadable_certificate())?;
    encode_certificate(&mut file, size, use_kpz2, prefer_identity)
}

fn encode_certificate(
    file: &mut (impl Read + Seek),
    size: u64,
    use_kpz2: bool,
    prefer_identity: bool,
) -> Result<Submission, Submission> {
    use BlobEncoding::{Identity, KproofZ2, Zstd};
    if size > MAX_KPROOF_BYTES {
        return Err(infra_fault(
            FailureClass::ResourceLimit,
            &format!("the certificate has {size} bytes, more than the center accepts"),
        ));
    }
    let invalid = || {
        infra_fault(
            FailureClass::Environment,
            "the exporter wrote something else than a certificate",
        )
    };
    if size < KPROOF_MAGIC.len() as u64 {
        return Err(invalid());
    }
    let mut encoding = if prefer_identity {
        Identity
    } else if use_kpz2 && size >= KPROOF_Z2_MIN_BYTES {
        KproofZ2
    } else {
        Zstd
    };
    let mut expected = None;
    loop {
        let mut magic = [0; KPROOF_MAGIC.len()];
        file.read_exact(&mut magic)
            .map_err(|_| unreadable_certificate())?;
        if &magic != KPROOF_MAGIC {
            return Err(invalid());
        }
        // 多读一字节以检出增长，不跟随不断追加的输出。
        let rest = (&mut *file).take(size - magic.len() as u64 + 1);
        let mut raw = RawInput {
            source: io::Cursor::new(magic).chain(rest),
            digest: Sha256::new(),
            len: 0,
            failed: false,
        };
        let mut packed = PackedBody::for_encoding(size, encoding).map_err(storage_fault)?;
        let mut input = BufReader::with_capacity(BLOCK.min(size as usize), &mut raw);
        let result = write_encoded(&mut input, &mut packed, size, encoding);
        if input.get_ref().failed {
            return Err(unreadable_certificate());
        }
        let retry = match result {
            Ok(()) => false,
            Err(e) if packed.storage_failed => return Err(storage_fault(e)),
            Err(_) if encoding != Identity && packed.not_smaller => true,
            Err(e)
                if encoding == KproofZ2
                    && matches!(
                        e.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
                    ) =>
            {
                true
            }
            Err(_) => return Err(unreadable_certificate()),
        };
        if retry {
            // 即使 KPZ2 在前几字节就不能编码，重读时也要核对完整原文。
            io::copy(&mut input, &mut io::sink()).map_err(|_| unreadable_certificate())?;
        }
        if !matches!(input.read(&mut [0]), Ok(0)) || raw.len != size {
            return Err(unreadable_certificate());
        }
        let digest = hex::encode(raw.digest.finalize());
        if expected.as_ref().is_some_and(|first| first != &digest) {
            return Err(unreadable_certificate());
        }
        if !retry {
            return Ok(packed.submission(size, digest, encoding));
        }
        expected = Some(digest);
        encoding = if encoding == KproofZ2 { Zstd } else { Identity };
        file.rewind().map_err(|_| unreadable_certificate())?;
    }
}

#[cfg(test)]
mod tests;
