//! Reproducible PMOZ and sealed PMPL regression matrix. No external corpus
//! or native harness is needed. The separate real-corpus test is opt-in.
#![forbid(unsafe_code)]

use pmev_cas::{
    inflight_gate::InflightRawGate,
    local_store::LocalStore,
    oleanz::{
        compress_group, decompress_group_checked, DecodeLimits, OleanzError as Oz,
        TransformMode as Mode,
    },
    oleanz_appendpack::{
        AppendPackError as Pack, FrameCodec, GroupKind, GroupMemberInput, OleanzAppendPack,
        PackLimits,
    },
    packfile::FileKind,
    Hash,
};
use std::{
    collections::HashSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const SEED: u64 = 0x20261227A1BEEF;
const MODES: [Mode; 2] = [Mode::S4, Mode::S11];
const KINDS: [FileKind; 3] = [
    FileKind::Olean,
    FileKind::OleanServer,
    FileKind::OleanPrivate,
];
const CASES: usize = 250;
const CLASSES: [&str; 10] = [
    "truncate",
    "header",
    "overflow",
    "expansion",
    "window",
    "orig_len",
    "splice",
    "flags",
    "dictionary",
    "payload",
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn crc(bytes: &[u8]) -> u32 {
    let mut v = !0u32;
    for &b in bytes {
        v ^= u32::from(b);
        for _ in 0..8 {
            v = (v >> 1) ^ if v & 1 == 0 { 0 } else { 0xedb88320 };
        }
    }
    !v
}

fn put(n: u64) -> Vec<u8> {
    let mut out = vec![];
    let mut x = n;
    while x >= 128 {
        out.push(x as u8 | 128);
        x >>= 7;
    }
    out.push(x as u8);
    out
}

fn get(bytes: &[u8], at: &mut usize) -> usize {
    let mut v = 0;
    for i in 0..10 {
        let b = bytes[*at];
        *at += 1;
        v |= usize::from(b & 127) << (7 * i);
        if b < 128 {
            return v;
        }
    }
    panic!("bad test fixture")
}

struct Column {
    table: usize,
    next: usize,
    start: usize,
    end: usize,
    raw: usize,
}

fn columns(frame: &[u8]) -> Vec<Column> {
    let mut at = 7;
    for _ in 0..frame[6] {
        get(frame, &mut at);
    }
    let mut cols = vec![];
    for _ in 0..26 {
        let table = at;
        let len = get(frame, &mut at);
        let raw = get(frame, &mut at);
        cols.push(Column {
            table,
            next: at,
            start: 0,
            end: len,
            raw,
        });
    }
    for c in &mut cols {
        c.start = at;
        c.end += at;
        at = c.end;
    }
    assert_eq!(at, frame.len());
    cols
}

fn replace(frame: &mut Vec<u8>, col: &Column, body: &[u8], raw: u64) {
    frame.splice(col.start..col.end, body.iter().copied());
    frame.splice(
        col.table..col.next,
        put(body.len() as u64).into_iter().chain(put(raw)),
    );
}

fn streaming(raw: &[u8], log: u32) -> Vec<u8> {
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 4).unwrap();
    encoder.window_log(log).unwrap();
    encoder.write_all(raw).unwrap();
    let frame = encoder.finish().unwrap();
    assert_eq!(frame[4] & 32, 0);
    assert_eq!(10 + u32::from(frame[5] >> 3), log);
    frame
}

// 64 constructors with one unpredictable scalar each. The scalar column
// is stored in a literal zstd block, making targeted bit flips decodable.
fn region(base: u64, rng: &mut Rng) -> Vec<u8> {
    let mut bytes = b"olean\x02\x01".to_vec();
    bytes.resize(80, 0);
    bytes.extend(base.to_le_bytes());
    bytes.extend((base + 96 + 63 * 16).to_le_bytes());
    for _ in 0..64 {
        bytes.extend([0, 0, 0, 0, 16, 0, 0, 9]);
        bytes.extend(rng.next().to_le_bytes());
    }
    bytes
}

fn codec(mode: Mode) -> FrameCodec {
    match mode {
        Mode::S4 => FrameCodec::OleanzS4,
        Mode::S11 => FrameCodec::OleanzS11,
    }
}

fn limits() -> DecodeLimits {
    DecodeLimits {
        max_segment_bytes: u64::MAX,
        max_group_bytes: u64::MAX,
        max_window_log: 31,
    }
}

// Layout of the two-member fixture for module "A". Offsets are checked
// against actual writer output before mutations are run.
const MEMBER: usize = 54;
const MEMBER_LEN: usize = 41;
const BODY: usize = MEMBER + 2 * MEMBER_LEN + 4;
const FOOTER: usize = 46;
const TRAILER: usize = 24;

fn fix_frame(bytes: &mut [u8], end: usize) {
    let mut covered = bytes[4..44].to_vec();
    covered.extend(&bytes[48..end]);
    let sum = crc(&covered);
    bytes[44..48].copy_from_slice(&sum.to_le_bytes());
}

fn fix_index(bytes: &mut [u8], index: usize) {
    let end = bytes.len() - TRAILER;
    let sum = crc(&bytes[index..end - 4]);
    bytes[end - 4..end].copy_from_slice(&sum.to_le_bytes());
    let size = (end - index) as u64;
    bytes[end + 8..end + 16].copy_from_slice(&(index as u64).to_le_bytes());
    bytes[end + 16..].copy_from_slice(&size.to_le_bytes());
}

fn rekey(bytes: &mut [u8]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(b"pmev.oleanz_appendpack.group.v1");
    h.update(&1u32.to_le_bytes()).update(b"A").update(&[0, 2]);
    h.update(&bytes[MEMBER..BODY - 4]);
    let key = h.finalize();
    bytes[4..36].copy_from_slice(key.as_bytes());
    key
}

struct Fixture {
    raw: [Vec<u8>; 2],
    hashes: [Hash; 2],
    frame: Vec<u8>,
    cols: Vec<Column>,
    sealed: Vec<u8>,
    key: Hash,
    mode: Mode,
}

impl Fixture {
    fn new(path: &Path, mode: Mode, rng: &mut Rng) -> Self {
        let raw = [region(0x10_0000_0000, rng), region(0x11_0000_0000, rng)];
        let hashes = raw.each_ref().map(|b| blake3::hash(b));
        let frame = compress_group(&[&raw[0], &raw[1]], &[], mode, 4, true)
            .unwrap()
            .unwrap();
        let cols = columns(&frame);
        let members = std::array::from_fn::<_, 2, _>(|i| GroupMemberInput {
            file_kind: KINDS[i],
            bytes: &raw[i],
        });
        let pack = OleanzAppendPack::create(path, PackLimits::default()).unwrap();
        let stats = pack
            .append_module_group("A", GroupKind::Olean, &members, mode, 4)
            .unwrap();
        assert_eq!(stats.codec, codec(mode));
        assert_eq!(pack.seal_index().unwrap(), FOOTER as u64);
        let digest = pack.index_digest().unwrap();
        drop(pack);
        let sealed = fs::read(path).unwrap();
        let end = sealed.len() - FOOTER - TRAILER;
        assert_eq!(&sealed[BODY..end], frame);
        let reader = OleanzAppendPack::open_verified(path, PackLimits::default(), digest).unwrap();
        let group = reader
            .read_module_group_verified("A", GroupKind::Olean, stats.key)
            .unwrap();
        assert_eq!(group.disk_bytes_read, stats.frame_bytes);
        for (m, r) in group.members.iter().zip(&raw) {
            assert_eq!(&m.bytes, r);
        }
        let fixture = Self {
            raw,
            hashes,
            frame,
            cols,
            sealed,
            key: stats.key,
            mode,
        };
        assert_eq!(fixture.decode(&fixture.frame).unwrap(), fixture.raw);
        assert_eq!(fixture.wrap(&fixture.frame), fixture.sealed);
        fixture
    }

    fn decode(&self, frame: &[u8]) -> Result<Vec<Vec<u8>>, Oz> {
        decompress_group_checked(
            frame,
            self.mode,
            &self.raw.each_ref().map(|s| s.len() as u64),
            &self.hashes,
            &[],
            limits(),
        )
    }

    fn wrap(&self, frame: &[u8]) -> Vec<u8> {
        let mut b = self.sealed[..BODY].to_vec();
        b.extend(frame);
        let index = b.len();
        b.extend(&self.sealed[self.sealed.len() - FOOTER - TRAILER..]);
        let len = ((index - 48) as u32).to_le_bytes();
        b[40..44].copy_from_slice(&len);
        b[BODY - 4..BODY].copy_from_slice(&(frame.len() as u32).to_le_bytes());
        b[index + 30..index + 34].copy_from_slice(&len);
        fix_frame(&mut b, index);
        fix_index(&mut b, index);
        b
    }

    fn read(
        &self,
        path: &Path,
        b: &[u8],
        store: &LocalStore,
        gate: &InflightRawGate,
    ) -> Result<(), Pack> {
        fs::write(path, b).unwrap();
        let limits = PackLimits {
            max_window_log: 31,
            max_frame_bytes: u64::MAX,
            max_index_bytes: u64::MAX,
            max_segment_bytes: u64::MAX,
            max_group_bytes: u64::MAX,
        };
        let reader = OleanzAppendPack::open_readonly(path, limits)?;
        reader.hydrate_into_local_store(
            "A",
            GroupKind::Olean,
            self.key,
            store,
            gate,
            &false.into(),
        )?;
        Ok(())
    }
}

fn cut(len: usize, boundaries: &[usize], i: usize, rng: &mut Rng) -> usize {
    if i < boundaries.len() * 3 {
        let boundary = boundaries[i / 3];
        (boundary + i % 3).saturating_sub(1).min(len - 1)
    } else {
        rng.below(len)
    }
}

fn mutate_oz(
    f: &Fixture,
    class: usize,
    i: usize,
    rng: &mut Rng,
    bomb: &[u8],
    windows: &[Vec<u8>],
) -> Vec<u8> {
    let mut b = f.frame.clone();
    let meta = &f.cols[0];
    let empty = f.cols.iter().find(|c| c.raw == 0).unwrap();
    match class {
        0 => {
            let mut bounds = vec![0, 4, 5, 6, 7, b.len()];
            for c in &f.cols {
                bounds.extend([c.table, c.start]);
            }
            b.truncate(cut(b.len(), &bounds, i, rng));
        }
        1 => match i % 6 {
            0 => b[rng.below(4)] ^= 1 << rng.below(8),
            1 => b[4] ^= 1 + rng.below(255) as u8,
            2 => b[6] ^= 1 << rng.below(8),
            3 => b[5] ^= 1,
            4 => b[empty.table] = 1,
            _ => b[empty.table + 1] = 1,
        },
        2 => {
            let (pos, bytes) = match i % 6 {
                0 => (7, put(u64::MAX - 7)),
                1 => (meta.table, put(u32::MAX as u64)),
                2 => (meta.table, put(u64::MAX)),
                3 => (empty.table, vec![0x80, 0]),
                4 => (7, vec![0xff; 10]),
                _ => (7, put((256 << 20) + 8)),
            };
            let mut at = pos;
            get(&b, &mut at);
            b.splice(pos..at, bytes);
        }
        3 => replace(
            &mut b,
            meta,
            bomb,
            if i.is_multiple_of(3) {
                64 << 20
            } else {
                1 + rng.below(4096) as u64
            },
        ),
        4 => replace(&mut b, meta, &windows[i % 7], 4096),
        5 => {
            if i.is_multiple_of(2) {
                let mut at = 7;
                let n = get(&b, &mut at);
                b.splice(7..at, put((n + 8 * (1 + i)) as u64));
            } else {
                replace(
                    &mut b,
                    meta,
                    &f.frame[meta.start..meta.end],
                    (meta.raw + i + 1) as u64,
                );
            }
        }
        6 => match i % 4 {
            0 => b.push(1),
            1 => b.extend(&f.frame),
            _ => {
                let mut stream = b[meta.start..meta.end].to_vec();
                if i % 4 == 2 {
                    stream.extend(zstd::bulk::compress(&[], 4).unwrap());
                } else {
                    stream.push(rng.next() as u8);
                }
                replace(&mut b, meta, &stream, meta.raw as u64);
            }
        },
        7 => {
            if i.is_multiple_of(2) {
                b[5] |= 4 + rng.below(252) as u8;
            } else {
                b[5] ^= 2;
            }
        }
        8 => {
            if i.is_multiple_of(2) {
                b[meta.start..meta.start + 4].copy_from_slice(&0xec30a437u32.to_le_bytes());
            } else {
                let mut stream = b[meta.start..meta.end].to_vec();
                stream[4] |= 3;
                let at = if stream[4] & 32 == 0 { 6 } else { 5 };
                stream.splice(at..at, 0xec30a437u32.to_le_bytes());
                replace(&mut b, meta, &stream, meta.raw as u64);
            }
        }
        9 => {
            let literal = &f.cols[16];
            assert_eq!(literal.raw, 1024);
            let pos = literal.end - literal.raw + rng.below(literal.raw);
            b[pos] ^= 1 << rng.below(8);
            // Still a complete zstd frame. The trusted transport CRC and
            // member BLAKE3 must both distinguish it from the original.
            assert_eq!(
                zstd::bulk::decompress(&b[literal.start..literal.end], literal.raw)
                    .unwrap()
                    .len(),
                literal.raw
            );
            assert_ne!(crc(&b), crc(&f.frame));
        }
        _ => unreachable!(),
    }
    b
}

fn mutate_pack(f: &Fixture, inner: &[u8], class: usize, i: usize, rng: &mut Rng) -> Vec<u8> {
    let mut b = f.sealed.clone();
    let t = b.len() - TRAILER;
    let ix = t - FOOTER;
    match class {
        0 => b.truncate(cut(
            b.len(),
            &[
                0,
                4,
                36,
                40,
                44,
                48,
                MEMBER,
                BODY,
                ix,
                ix + 16,
                t - 4,
                t,
                t + 8,
                t + 16,
                b.len(),
            ],
            i,
            rng,
        )),
        1 => {
            let pos = [0, 4, 48, 53, ix, ix + 4, ix + 5, t][i % 8];
            b[pos] ^= 1 << rng.below(8);
            if pos < ix {
                fix_frame(&mut b, ix);
            } else if pos < t {
                fix_index(&mut b, ix);
            }
        }
        2 => {
            match i % 8 {
                0 => b[t + 8..t + 16].fill(255),
                1 => b[t + 16..].fill(255),
                2 => b[ix + 22..ix + 30].fill(255),
                3 => b[ix + 30..ix + 34].fill(255),
                4 => b[ix + 8..ix + 12].fill(255),
                5 => b[ix + 12..ix + 16].fill(255),
                6 => b[40..44].fill(255),
                _ => b[MEMBER + 1..MEMBER + 9].fill(255),
            }
            if i % 8 >= 2 {
                fix_index(&mut b, ix);
                fix_frame(&mut b, ix);
            }
        }
        3 | 4 | 8 if (i / 2).is_multiple_of(2) => {
            // Also reach the plain zstd path through a sealed, CRC-valid
            // fallback envelope with a matching index and group key.
            let c = &columns(inner)[0];
            let mut fallback = f.wrap(&inner[c.start..c.end]);
            let index = fallback.len() - TRAILER - FOOTER;
            fallback[36] = 3;
            fallback[index + 21] = 3;
            fix_frame(&mut fallback, index);
            fix_index(&mut fallback, index);
            return fallback;
        }
        3 | 4 | 8 => return f.wrap(inner),
        5 => {
            b[ix + 34..ix + 42].copy_from_slice(&(1 + rng.below(2048) as u64).to_le_bytes());
            fix_index(&mut b, ix);
        }
        6 => match i % 9 {
            0 => b.push(1),
            1 => b.extend_from_slice(&f.sealed[ix..]),
            2 => {
                b[MEMBER + MEMBER_LEN] = 0;
                rekey(&mut b);
                fix_frame(&mut b, ix);
            }
            3 => {
                b[52] = b'B';
                fix_frame(&mut b, ix);
            }
            4 => {
                b[ix + 18] = b'B';
                fix_index(&mut b, ix);
            }
            5 | 6 => {
                let mut alias = b[ix + 16..t - 4].to_vec();
                if i % 9 == 5 {
                    alias[2] = b'B';
                }
                b.splice(t - 4..t - 4, alias);
                b[ix + 8] = 2;
                fix_index(&mut b, ix);
            }
            7 => {
                b[ix + 22] = 1;
                b[ix + 30..ix + 34].copy_from_slice(&((ix - 49) as u32).to_le_bytes());
                fix_index(&mut b, ix);
            }
            _ => return f.wrap(inner),
        },
        7 => {
            match i % 4 {
                0 => b[36] = 4 + rng.below(252) as u8,
                1 => b[37 + rng.below(3)] = 1,
                2 => b[36] ^= 3,
                _ => {
                    b[ix + 21] = 0;
                    fix_index(&mut b, ix);
                }
            }
            fix_frame(&mut b, ix);
        }
        9 => {
            b[BODY..ix].copy_from_slice(inner);
            if i % 3 == 2 {
                // Forge all in-band hashes, including the group key.
                let c = &f.cols[16];
                let at = inner
                    .iter()
                    .zip(&f.frame)
                    .position(|(x, y)| x != y)
                    .unwrap();
                let changed = at - (c.end - c.raw);
                let member = changed / 512;
                let mut raw = f.raw[member].clone();
                let scalar = changed % 512;
                raw[96 + 16 * (scalar / 8) + 8 + scalar % 8] ^= inner[at] ^ f.frame[at];
                let start = MEMBER + member * MEMBER_LEN + 9;
                b[start..start + 32].copy_from_slice(blake3::hash(&raw).as_bytes());
                assert_ne!(rekey(&mut b), f.key);
            }
            if !i.is_multiple_of(3) {
                fix_frame(&mut b, ix);
            }
        }
        _ => unreachable!(),
    }
    b
}

fn oz_error(class: usize, e: &Oz) -> bool {
    match class {
        0 => matches!(e, Oz::UnexpectedEof(_)),
        1 => matches!(
            e,
            Oz::InvalidMagic
                | Oz::UnsupportedVersion(_)
                | Oz::SegmentCountMismatch { .. }
                | Oz::ModeMismatch { .. }
                | Oz::CorruptData(_)
        ),
        2 => matches!(
            e,
            Oz::CorruptData(_) | Oz::SegmentTooLarge { .. } | Oz::UnexpectedEof(_)
        ),
        3 => matches!(
            e,
            Oz::DecompressionBomb { .. } | Oz::StreamBudgetExceeded { .. }
        ),
        4 | 8 => matches!(e, Oz::Zstd(_)),
        5 => matches!(
            e,
            Oz::SegmentLenMismatch { .. } | Oz::StreamLengthMismatch { .. }
        ),
        6 => matches!(e, Oz::TrailingBytes(_) | Oz::Zstd(_)),
        7 => matches!(e, Oz::InvalidFlags(_) | Oz::CorruptData(_)),
        9 => matches!(e, Oz::HashMismatch),
        _ => false,
    }
}

fn pack_error(class: usize, i: usize, e: &Pack) -> bool {
    match class {
        0 => matches!(e, Pack::Truncated(_) | Pack::InvalidMagic),
        1 => matches!(
            e,
            Pack::InvalidMagic
                | Pack::UnsupportedVersion(_)
                | Pack::InvalidReserved
                | Pack::HashMismatch
                | Pack::InvalidMemberCount(_)
                | Pack::Truncated(_)
                | Pack::InvalidMetadata(_)
        ),
        2 => matches!(
            e,
            Pack::InvalidMetadata(_)
                | Pack::IndexTooLarge { .. }
                | Pack::Truncated(_)
                | Pack::FrameTooLarge { .. }
                | Pack::SegmentTooLarge { .. }
        ),
        3 if (i / 2).is_multiple_of(2) => matches!(e, Pack::DecompressionBomb { .. }),
        4 | 8 if (i / 2).is_multiple_of(2) => matches!(e, Pack::Zstd(_)),
        3 | 4 | 8 => matches!(e, Pack::Oleanz(o) if oz_error(class,o)),
        5 => matches!(e, Pack::LengthMismatch { .. }),
        6 => {
            matches!(
                e,
                Pack::InvalidMagic | Pack::InvalidMetadata(_) | Pack::GroupNotFound { .. }
            ) || matches!(e,Pack::Oleanz(o) if oz_error(class,o))
        }
        7 => matches!(e, Pack::InvalidFlags(_) | Pack::InvalidReserved),
        9 if i.is_multiple_of(3) => matches!(e, Pack::CrcMismatch { .. }),
        9 => matches!(e, Pack::HashMismatch),
        _ => false,
    }
}

fn offset(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()))
}

#[test]
fn phase2_matrix() {
    assert_eq!(crc(b"123456789"), 0xcbf43926);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attack");
    let gate = InflightRawGate::constrained_edge();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let bomb = zstd::bulk::compress(&vec![0; 64 << 20], 4).unwrap();
    eprintln!(
        "seed={SEED:#x} 64 MiB zeros compressed to {} bytes",
        bomb.len()
    );
    let windows: Vec<_> = (25..=31).map(|log| streaming(&[7; 4096], log)).collect();
    let mut ids = HashSet::new();
    let mut rng = Rng(SEED);
    for mode in MODES {
        for i in 0..CASES {
            let f = Fixture::new(&dir.path().join(format!("{mode:?}-{i}")), mode, &mut rng);
            for (class, label) in CLASSES.iter().enumerate() {
                let oz = mutate_oz(&f, class, i, &mut rng, &bomb, &windows);
                let pack = mutate_pack(&f, &oz, class, i, &mut rng);
                let ctx = format!("seed={SEED:#x} {mode:?} class={label} case={i}");
                let err = f.decode(&oz).err();
                assert!(
                    err.as_ref().is_some_and(|e| oz_error(class, e)),
                    "{ctx} PMOZ offset={} {err:?}",
                    offset(&oz, &f.frame)
                );
                assert!(ids.insert((0, mode as u8, class, i)));
                let err = f.read(&path, &pack, &store, &gate).err();
                assert_eq!(gate.inflight_bytes(), 0);
                assert_eq!(store.usage().objects, 0);
                assert!(
                    err.as_ref().is_some_and(|e| pack_error(class, i, e)),
                    "{ctx} PMPL offset={} {err:?}",
                    offset(&pack, &f.sealed)
                );
                if class == 9 && i % 3 == 2 {
                    // Confirm the forgery passes in-band integrity alone.
                    let local =
                        OleanzAppendPack::open_readonly(&path, PackLimits::default()).unwrap();
                    let forged = local.read_module_group("A", GroupKind::Olean).unwrap();
                    assert!(forged
                        .members
                        .iter()
                        .zip(&f.raw)
                        .any(|(m, r)| &m.bytes != r));
                }
                assert!(ids.insert((1, mode as u8, class, i)));
            }
        }
        for (format, name) in ["PMOZ", "PMPL"].iter().enumerate() {
            for (class, label) in CLASSES.iter().enumerate() {
                let n = ids
                    .iter()
                    .filter(|&&(p, m, c, _)| p == format && m == mode as u8 && c == class)
                    .count();
                assert_eq!(n, CASES);
                eprintln!("{name} {mode:?} {label} rejected {n}/{CASES}");
            }
        }
    }
    assert_eq!(ids.len(), 10_000);
}

#[test]
#[ignore = "requires PMEV_LEAN_LIB pointing to Lean 4.36.0 lib/lean"]
fn lean_436_seeds() {
    let root = PathBuf::from(std::env::var_os("PMEV_LEAN_LIB").expect("set PMEV_LEAN_LIB"));
    let dir = tempfile::tempdir().unwrap();
    for mode in MODES {
        let path = dir.path().join(format!("{mode:?}"));
        let pack = OleanzAppendPack::create(&path, PackLimits::default()).unwrap();
        let mut receipts = vec![];
        let mut ir_receipts = vec![];
        for name in ["Arg", "AutoBound"] {
            let raw = ["", ".server", ".private"].map(|suffix| {
                fs::read(root.join(format!("Lean/Elab/{name}.olean{suffix}"))).unwrap()
            });
            let slices = raw.each_ref().map(Vec::as_slice);
            let hashes = slices.map(blake3::hash);
            let lengths = slices.map(|s| s.len() as u64);
            let frame = compress_group(&slices, &[], mode, 4, true)
                .unwrap()
                .unwrap();
            let decoded = decompress_group_checked(
                &frame,
                mode,
                &lengths,
                &hashes,
                &[],
                DecodeLimits::default(),
            )
            .unwrap();
            assert_eq!(decoded, raw);
            let module = format!("Lean.Elab.{name}");
            let members = std::array::from_fn::<_, 3, _>(|i| GroupMemberInput {
                file_kind: KINDS[i],
                bytes: slices[i],
            });
            let stats = pack
                .append_module_group(&module, GroupKind::Olean, &members, mode, 4)
                .unwrap();
            assert_eq!(stats.codec, codec(mode));
            eprintln!(
                "{module} {mode:?} raw={} PMOZ={} PMPL={}",
                stats.raw_bytes,
                frame.len(),
                stats.frame_bytes
            );
            let ir = [".ir.sig", ".ir"]
                .map(|suffix| fs::read(root.join(format!("Lean/Elab/{name}{suffix}"))).unwrap());
            let kinds = [FileKind::IrSig, FileKind::Ir];
            let members = std::array::from_fn::<_, 2, _>(|i| GroupMemberInput {
                file_kind: kinds[i],
                bytes: &ir[i],
            });
            let ir_stats = pack
                .append_module_group(&module, GroupKind::Ir, &members, mode, 4)
                .unwrap();
            assert_eq!(ir_stats.codec, codec(mode));
            ir_receipts.push((module.clone(), ir, ir_stats));
            receipts.push((module, raw, stats));
        }
        pack.seal_index().unwrap();
        let digest = pack.index_digest().unwrap();
        drop(pack);
        let reader = OleanzAppendPack::open_verified(&path, PackLimits::default(), digest).unwrap();
        for (module, raw, stats) in receipts {
            let g = reader
                .read_module_group_verified(&module, GroupKind::Olean, stats.key)
                .unwrap();
            assert_eq!(g.disk_bytes_read, stats.frame_bytes);
            assert_eq!(g.codec, stats.codec);
            assert_eq!(g.members.len(), 3);
            for (i, m) in g.members.iter().enumerate() {
                assert_eq!(m.file_kind, KINDS[i]);
                assert_eq!(m.bytes, raw[i]);
            }
        }
        for (module, ir, stats) in ir_receipts {
            let g = reader
                .read_module_group_verified(&module, GroupKind::Ir, stats.key)
                .unwrap();
            assert_eq!(g.disk_bytes_read, stats.frame_bytes);
            assert_eq!(g.members.len(), 2);
            assert_eq!(g.members[0].bytes, ir[0]);
            assert_eq!(g.members[1].bytes, ir[1]);
        }
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[1]).unwrap();
        assert!(OleanzAppendPack::open_readonly(&path, PackLimits::default()).is_err());
    }
}

#[test]
fn delta_matrix_and_standalone_only_bases() {
    use pmev_cas::oleanz_delta::*;
    let mut rng = Rng(SEED);
    let limits = DeltaLimits {
        max_group_bytes: u64::MAX,
        max_segment_bytes: u64::MAX,
        max_window_log: 31,
        max_stream_dict_bytes: usize::MAX,
    };
    let windows: Vec<_> = (25..=31).map(|w| streaming(&[1; 4096], w)).collect();
    let bomb = zstd::bulk::compress(&vec![0; 64 << 20], 4).unwrap();
    let mut checked = HashSet::new();
    for i in 0..CASES {
        let base = region(0x10_0000_0000, &mut rng);
        let mut target = base.clone();
        target[104 + rng.below(8)] ^= 1;
        let old = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &base,
        }];
        let new = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &target,
        }];
        let meta = [(FileKind::Olean, base.len() as u64, blake3::hash(&base))];
        let pmoz = compress_group(&[&base], &[], Mode::S11, 4, true)
            .unwrap()
            .unwrap();
        let (delta, stats) = encode_delta_from_raw(&old, &new, 4, limits)
            .unwrap()
            .unwrap();
        assert_eq!(
            encode_delta_from_pmoz_v1(&meta, &pmoz, &new, 4, limits)
                .unwrap()
                .unwrap()
                .0,
            delta
        );
        assert!(stats.patched_streams > 0);
        assert_eq!(
            apply_delta_from_pmoz_v1(&delta, &meta, &pmoz, limits).unwrap()[0].bytes,
            target
        );
        assert!(matches!(
            apply_delta_from_pmoz_v1(&delta, &meta, &delta, limits),
            Err(DeltaError::MultiHopDisallowed(2))
        ));
        let wrong = compress_group(&[&target], &[], Mode::S11, 4, true)
            .unwrap()
            .unwrap();
        assert!(matches!(
            apply_delta_from_pmoz_v1(&delta, &meta, &wrong, limits),
            Err(DeltaError::DeltaMissFallback {
                reason: FallbackReason::BaseDigestMismatch,
                ..
            })
        ));
        let table = 76 + 41;
        let start = table + 26 * 8;
        let end = start + u32::from_le_bytes(delta[table..table + 4].try_into().unwrap()) as usize;
        assert!(end > start);
        for (class, label) in CLASSES.iter().enumerate() {
            let mut bad = delta.clone();
            let replace_first = |bad: &mut Vec<u8>, frame: &[u8]| {
                bad[table..table + 4].copy_from_slice(&(frame.len() as u32).to_le_bytes());
                bad.splice(start..end, frame.iter().copied());
            };
            match class {
                0 => bad.truncate(rng.below(delta.len())),
                // Wave 13 case 151, byte 74 bit 6 marks empty column 22.
                1 if i == 151 => {
                    assert_eq!(&bad[table + 22 * 8..table + 23 * 8], &[0; 8]);
                    bad[74] ^= 1 << 6;
                }
                1 if i % 2 == 0 => bad[75] |= 0x80,
                1 => bad[6] |= 2,
                2 => bad[77..85].copy_from_slice(&u64::MAX.to_le_bytes()),
                3 if i % 2 == 0 => bad[table + 4..table + 8].fill(255),
                3 => replace_first(&mut bad, &bomb),
                4 => replace_first(&mut bad, &windows[i % windows.len()]),
                5 => bad[77..85].copy_from_slice(&(target.len() as u64 + 8).to_le_bytes()),
                6 => replace_first(&mut bad, &[&delta[start..end], &delta[start..end]].concat()),
                7 => bad[5] = if i == 0 { 0 } else { (i + 1) as u8 },
                8 => bad[start + 4] |= 1, // forbidden zstd dictionary ID
                _ => {
                    // A decodable change inside the scalar column must fail
                    // against the original member digest, even with valid zstd.
                    let mut changed = target.clone();
                    changed[120 + rng.below(8)] ^= 2;
                    let forged = [GroupMemberInput {
                        file_kind: FileKind::Olean,
                        bytes: &changed,
                    }];
                    bad = encode_delta_from_raw(&old, &forged, 4, limits)
                        .unwrap()
                        .unwrap()
                        .0;
                    bad[40..72].copy_from_slice(&delta[40..72]);
                    bad[85..117].copy_from_slice(&delta[85..117]);
                }
            }
            use DeltaError as E;
            for (source, result) in [
                ("raw", apply_delta_from_raw_v1(&bad, &old, limits)),
                ("PMOZ", apply_delta_from_pmoz_v1(&bad, &meta, &pmoz, limits)),
            ] {
                let err = result.err();
                let expected = matches!(
                    (class, err.as_ref()),
                    (0, Some(E::Truncated(_)))
                        | (
                            1,
                            Some(E::Corrupt(_) | E::InvalidFlags(_) | E::InvalidPatchMask(_))
                        )
                        | (2, Some(E::SegmentTooLarge { .. }))
                        | (
                            3,
                            Some(E::DecompressionBomb { .. } | E::StreamBudgetExceeded { .. })
                        )
                        | (4 | 6, Some(E::Zstd(_)))
                        | (5 | 9, Some(E::HashMismatch))
                        | (7, Some(E::MultiHopDisallowed(_)))
                        | (8, Some(E::Corrupt(_)))
                );
                assert!(
                    expected,
                    "seed={SEED:#x} PMD1 {source} class={label} case={i} offset={} {err:?}",
                    offset(&bad, &delta)
                );
                assert!(checked.insert((source, class, i)));
            }
        }
    }
    for (class, label) in CLASSES.iter().enumerate() {
        let n = checked.iter().filter(|(_, c, _)| *c == class).count();
        assert_eq!(n, 2 * CASES);
        eprintln!("PMD1 {label} rejected {n}/500");
    }
    assert_eq!(checked.len(), 5000);
}
