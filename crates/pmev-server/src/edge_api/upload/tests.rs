use super::*;
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap};
use futures_util::StreamExt;
use pmev_contract::edge_v2::PART_META;
use sha2::{Digest, Sha256};
use std::io::{self, Write};
use std::path::Path;

const TIMEOUTS: UploadTimeouts = UploadTimeouts {
    idle: Duration::from_millis(300),
    total: Duration::from_secs(5),
};

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn spec(plain: &[u8], encoded: &[u8], encoding: BlobEncoding) -> PartSpec {
    PartSpec::kproof(&KproofReport {
        kproof_sha256: hex(plain),
        kproof_size_bytes: plain.len() as u64,
        encoding,
        encoded_size_bytes: encoded.len() as u64,
    })
}

fn part(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut out =
        format!("--XX\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n").into_bytes();
    out.extend_from_slice(bytes);
    out.extend_from_slice(b"\r\n");
    out
}

fn form(parts: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = parts.iter().flat_map(|(n, b)| part(n, b)).collect();
    out.extend_from_slice(b"--XX--\r\n");
    out
}

/// Small chunks, so budgets are enforced while streaming.
fn body(bytes: Vec<u8>) -> Body {
    let chunks: Vec<io::Result<Bytes>> = bytes
        .chunks(8 * 1024)
        .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
        .collect();
    Body::from_stream(futures_util::stream::iter(chunks))
}

fn headers() -> HeaderMap {
    let mut map = HeaderMap::new();
    map.insert(
        header::CONTENT_TYPE,
        "multipart/form-data; boundary=XX".parse().unwrap(),
    );
    map
}

async fn run(
    form: Vec<u8>,
    specs: Vec<PartSpec>,
    dir: &Path,
) -> Result<Vec<StoredPart>, UploadError> {
    let (_, upload) = Upload::open(&headers(), body(form), TIMEOUTS).await?;
    upload.receive(specs, dir).await
}

fn files(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

#[tokio::test]
async fn stores_plain_and_compressed_attachments() {
    let dir = tempfile::tempdir().unwrap();
    let plain: Vec<u8> = (0..300_000u32).flat_map(|n| n.to_le_bytes()).collect();
    let packed = zstd::bulk::compress(&plain, 3).unwrap();
    for (encoded, encoding) in [
        (&plain, BlobEncoding::Identity),
        (&packed, BlobEncoding::Zstd),
    ] {
        let form = form(&[(PART_META, b"{}"), (PART_KPROOF, encoded)]);
        let stored = run(form, vec![spec(&plain, encoded, encoding)], dir.path())
            .await
            .unwrap();
        assert_eq!(std::fs::read(stored[0].file.path()).unwrap(), plain);
        assert_eq!(stored[0].head, plain[..HEAD_BYTES]);
        drop(stored);
        assert_eq!(files(dir.path()), 0);
    }
}

#[tokio::test]
async fn refuses_anything_that_differs_from_the_announcement() {
    let dir = tempfile::tempdir().unwrap();
    let plain = vec![7u8; 100_000];
    let packed = zstd::bulk::compress(&plain, 3).unwrap();
    let good = spec(&plain, &packed, BlobEncoding::Zstd);
    let cut = &packed[..packed.len() / 2];
    let cases: Vec<(&str, Vec<u8>, PartSpec)> = vec![
        (
            "digest",
            form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
            PartSpec {
                sha256: hex(b"x"),
                ..good.clone()
            },
        ),
        (
            "short",
            form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
            PartSpec {
                size: good.size + 1,
                ..good.clone()
            },
        ),
        (
            "encoded size",
            form(&[(PART_META, b""), (PART_KPROOF, &packed)]),
            PartSpec {
                encoded_size: good.encoded_size + 1,
                ..good.clone()
            },
        ),
        (
            "not zstd",
            form(&[(PART_META, b""), (PART_KPROOF, &plain)]),
            PartSpec {
                encoded_size: plain.len() as u64,
                ..good.clone()
            },
        ),
        (
            "truncated frame",
            form(&[(PART_META, b""), (PART_KPROOF, cut)]),
            PartSpec {
                encoded_size: cut.len() as u64,
                ..good.clone()
            },
        ),
        (
            "wrong name",
            form(&[(PART_META, b""), ("other", &packed)]),
            good.clone(),
        ),
        ("missing", form(&[(PART_META, b"")]), good.clone()),
        (
            "extra",
            form(&[(PART_META, b""), (PART_KPROOF, &packed), ("x", b"1")]),
            good.clone(),
        ),
        (
            "cut off",
            part(PART_META, b"")
                .into_iter()
                .chain(part(PART_KPROOF, cut))
                .collect(),
            good.clone(),
        ),
    ];
    for (name, form, spec) in cases {
        let result = run(form, vec![spec], dir.path()).await;
        assert_eq!(result.err(), Some(UploadError::Invalid), "{name}");
        assert_eq!(files(dir.path()), 0, "{name}");
    }
}

#[tokio::test]
async fn a_compression_bomb_stops_at_the_announced_size() {
    let dir = tempfile::tempdir().unwrap();
    let bomb = zstd::bulk::compress(&vec![0u8; 256 * 1024 * 1024], 3).unwrap();
    assert!(bomb.len() < 64 * 1024);
    let small = PartSpec {
        size: 1_000,
        ..spec(b"", &bomb, BlobEncoding::Zstd)
    };
    let form = form(&[(PART_META, b""), (PART_KPROOF, &bomb)]);
    assert_eq!(
        run(form, vec![small], dir.path()).await.err(),
        Some(UploadError::Invalid)
    );
    assert_eq!(files(dir.path()), 0);
}

#[tokio::test]
async fn an_oversized_window_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let plain = vec![1u8; 1024];
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    encoder.window_log(27).unwrap();
    encoder.write_all(&plain).unwrap();
    let packed = encoder.finish().unwrap();
    let spec = spec(&plain, &packed, BlobEncoding::Zstd);
    let form = form(&[(PART_META, b""), (PART_KPROOF, &packed)]);
    assert_eq!(
        run(form, vec![spec], dir.path()).await.err(),
        Some(UploadError::Invalid)
    );
}

#[tokio::test]
async fn budgets_apply_before_and_after_the_announcement() {
    let dir = tempfile::tempdir().unwrap();
    let big = vec![b'a'; 1024 * 1024];
    let open = Upload::open(&headers(), body(form(&[(PART_META, &big)])), TIMEOUTS).await;
    assert_eq!(open.err().unwrap(), UploadError::TooLarge);
    // Endless part headers count as well.
    let mut endless = b"--XX\r\nX-A: ".to_vec();
    endless.extend_from_slice(&big);
    let open = Upload::open(&headers(), body(endless), TIMEOUTS).await;
    assert_eq!(open.err().unwrap(), UploadError::TooLarge);

    let form = form(&[(PART_META, b""), (PART_KPROOF, &big)]);
    let small = spec(b"abc", b"abc", BlobEncoding::Identity);
    let error = run(form, vec![small], dir.path()).await.err();
    assert_eq!(error, Some(UploadError::Invalid));
    assert_eq!(files(dir.path()), 0);
}

#[tokio::test]
async fn a_stalled_client_times_out_and_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut start = part(PART_META, b"");
    start.extend_from_slice(&part(PART_KPROOF, &[0; 4096])[..2048]);
    let stream = futures_util::stream::iter([Ok::<_, io::Error>(Bytes::from(start))])
        .chain(futures_util::stream::pending());
    let (_, upload) = Upload::open(&headers(), Body::from_stream(stream), TIMEOUTS)
        .await
        .unwrap();
    let spec = spec(&[0; 4096], &[0; 4096], BlobEncoding::Identity);
    assert_eq!(
        upload.receive(vec![spec], dir.path()).await.err(),
        Some(UploadError::Timeout)
    );
    assert_eq!(files(dir.path()), 0);
}

#[tokio::test]
async fn a_missing_or_absurd_boundary_is_refused() {
    for value in [
        "application/json",
        "multipart/form-data",
        &format!("multipart/form-data; boundary={}", "x".repeat(71)),
    ] {
        let mut map = HeaderMap::new();
        map.insert(header::CONTENT_TYPE, value.parse().unwrap());
        let open = Upload::open(&map, Body::empty(), TIMEOUTS).await;
        assert_eq!(open.err(), Some(UploadError::Invalid));
    }
}

#[test]
fn startup_removes_only_leftover_uploads() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".upload-old"), b"x").unwrap();
    std::fs::write(dir.path().join("keep"), b"x").unwrap();
    clean_directory(dir.path()).unwrap();
    assert_eq!(files(dir.path()), 1);
    assert!(dir.path().join("keep").exists());
}
