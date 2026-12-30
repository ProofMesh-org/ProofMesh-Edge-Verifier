use super::*;

fn synthetic_kproof(n_exprs: u64) -> Vec<u8> {
    let mut raw = KPRF_MAGIC.to_vec();
    // 3 names: anon, Foo, Foo.bar
    put_var_u64(&mut raw, 3);
    raw.push(1);
    put_var_u64(&mut raw, 0);
    put_var_u64(&mut raw, 3);
    raw.extend_from_slice(b"Foo");
    raw.push(1);
    put_var_u64(&mut raw, 1);
    put_var_u64(&mut raw, 3);
    raw.extend_from_slice(b"bar");
    // 1 level: zero
    put_var_u64(&mut raw, 1);
    // n_exprs expressions spanning multiple blocks when n_exprs > DEFAULT_BLOCK_EXPRS
    put_var_u64(&mut raw, n_exprs);
    for i in 0..n_exprs {
        if i == 0 {
            raw.push(0);
            put_var_u64(&mut raw, 0);
        } else if i == 1 {
            raw.push(2);
            put_var_u64(&mut raw, 2);
            put_var_u64(&mut raw, 1);
            put_var_u64(&mut raw, 0);
        } else {
            raw.push(3);
            put_var_u64(&mut raw, i - 1);
            put_var_u64(&mut raw, i - 2);
        }
    }
    // empty module/decl tail
    put_var_u64(&mut raw, 0);
    raw
}

#[test]
fn stream_matches_v020_wire_bytes_with_fragmented_reads() {
    // Both name tags, every level and expression tag, a nat exceeding
    // u64, and a verbatim declaration tail. The reference was emitted
    // by the original slice encoder in bc9861b.
    let mut raw = KPRF_MAGIC.to_vec();
    raw.extend([
        3, 1, 0, 1, b'A', 2, 1, 129, 1, 5, 1, 0, 2, 0, 1, 3, 1, 2, 4, 1, 10, 0, 0, 1, 1, 2, 2, 2,
        0, 1, 3, 2, 1, 4, 1, 1, 3, 0, 5, 2, 1, 3, 1, 6, 1, 1, 2, 4, 0, 7, 128, 128, 128, 128, 128,
        128, 128, 128, 128, 128, 3, 8, 3, b'x', b'y', b'z', 9, 1, 0, 5, 4, 5, 6, 7,
    ]);
    let wire = [
        75, 80, 90, 50, 2, 14, 3, 2, 2, 1, 1, 2, 1, 2, 1, 1, 1, 65, 129, 1, 11, 5, 1, 0, 2, 0, 1,
        3, 1, 2, 4, 1, 10, 128, 128, 4, 61, 10, 1, 1, 4, 3, 3, 3, 1, 3, 1, 1, 18, 0, 1, 2, 3, 4, 5,
        6, 7, 8, 9, 1, 2, 1, 2, 1, 1, 3, 4, 5, 1, 2, 2, 0, 1, 0, 2, 2, 0, 1, 0, 1, 4, 128, 128,
        128, 128, 128, 128, 128, 128, 128, 128, 3, 3, 120, 121, 122, 0, 4, 4, 4, 5, 6, 7,
    ];
    for size in [1, 2, 3, 9, 10, 11, 32, 256] {
        let mut actual = Vec::new();
        encode_kpz2_io(io::BufReader::with_capacity(size, &raw[..]), &mut actual).unwrap();
        assert_eq!(actual, wire);
    }
    let mut decoded = Kpz2StreamDecoder::new(Vec::new());
    decoded.write_all(&wire).unwrap();
    assert_eq!(decoded.finish().unwrap(), raw);
}

#[test]
fn streaming_encoder_bounds_lengths_and_propagates_writer_failure() {
    let mut prefix = KPRF_MAGIC.to_vec();
    prefix.extend([1, 1, 1, 8]); // one string literal
    put_var_u64(&mut prefix, u64::MAX);
    assert_eq!(
        encode_kpz2_io(&prefix[..], io::sink()).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let mut short = synthetic_kproof(100);
    short.truncate(short.len() - 2);
    assert!(encode_kpz2_io(&short[..], io::sink()).is_err());
    let raw = synthetic_kproof(DEFAULT_BLOCK_EXPRS + 1);
    let mut small = [0; 100];
    assert_eq!(
        encode_kpz2_io(&raw[..], &mut small[..]).unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
}

#[test]
fn multi_block_roundtrip_is_bit_exact() {
    let raw = synthetic_kproof(DEFAULT_BLOCK_EXPRS + 123);
    let encoded = encode_kpz2_stream(&raw).unwrap();
    let mut decoder = Kpz2StreamDecoder::new(Vec::new());
    // Feed tiny 113-byte slices to stress every cross-boundary varint & section split.
    for chunk in encoded.chunks(113) {
        decoder.write_all(chunk).unwrap();
    }
    let decoded = decoder.finish().unwrap();
    assert_eq!(decoded, raw);
}

#[test]
fn rejects_oversized_section_and_truncated_stream() {
    let mut bomb = KPZ2_MAGIC.to_vec();
    put_var_u64(&mut bomb, (MAX_SECTION_BYTES as u64) + 1);
    let mut decoder = Kpz2StreamDecoder::new(Vec::new());
    assert!(decoder.write_all(&bomb).is_err());

    let raw = synthetic_kproof(32);
    let encoded = encode_kpz2_stream(&raw).unwrap();
    let mut trunc = Kpz2StreamDecoder::new(Vec::new());
    trunc.write_all(&encoded[..encoded.len() - 1]).unwrap();
    assert!(trunc.finish().is_err());
}

#[test]
fn accepts_exact_8mib_section_in_128kib_zstd_chunks() {
    // Regression for ZSTD_DStreamOutSize() == 128 KiB boundary: both `8 MiB - 32 KiB`
    // and exact `8 MiB` framed NameBody and streamed DeclsBody must succeed cleanly.
    for target_section_len in [MAX_SECTION_BYTES - 32 * 1024, MAX_SECTION_BYTES] {
        // 1. Construct a legal KPRF\x01 whose NameBody section equals `target_section_len`
        //    (single long string name) and feed KPZ2\x02 in 128 KiB chunks.
        //    NameBody header overhead for 2 names (anon + 1 str) with ~8 MiB string:
        //    n_names(1) + 5 stream lens(1+1+1+4+1=8) + tag(1) + par_d(1) + slen(4) = 15 B.
        let overhead = 15usize;
        let str_len = target_section_len - overhead;
        let mut raw = KPRF_MAGIC.to_vec();
        put_var_u64(&mut raw, 2);
        raw.push(1);
        put_var_u64(&mut raw, 0);
        put_var_u64(&mut raw, str_len as u64);
        raw.resize(raw.len() + str_len, b'A');
        put_var_u64(&mut raw, 1); // levels
        put_var_u64(&mut raw, 0); // exprs
                                  // Also attach a legal exact `target_section_len` Decls tail to exercise streaming passthrough.
        let tail_start = raw.len();
        raw.resize(tail_start + target_section_len, 0x5Au8);

        let encoded = encode_kpz2_stream(&raw).unwrap();
        let mut decoder = Kpz2StreamDecoder::new(Vec::new());
        for chunk in encoded.chunks(128 * 1024) {
            decoder.write_all(chunk).unwrap();
        }
        let decoded = decoder.finish().unwrap();
        assert_eq!(decoded, raw);
    }
}
