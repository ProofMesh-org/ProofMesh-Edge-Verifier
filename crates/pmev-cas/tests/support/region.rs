/// 构造合法的 Lean 4 v2 compacted region（含链表式构造子与指向 `ext_ptr` 的跨段引用）。
pub fn valid_olean_region(base: u64, n_ctors: usize, ext_ptr: Option<u64>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"olean\x02\x01");
    out.resize(80, 0);
    out.extend_from_slice(&base.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    let mut prev = ext_ptr.unwrap_or(1);
    for i in 0..n_ctors {
        let at = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.push(2);
        out.push(5);
        out.extend_from_slice(&prev.to_le_bytes());
        out.extend_from_slice(&(((i as u64 & 7) << 1) | 1).to_le_bytes());
        out.extend_from_slice(&((i as u64).wrapping_mul(0x9e37_79b9)).to_le_bytes());
        prev = base + at as u64;
    }
    out[88..96].copy_from_slice(&prev.to_le_bytes());
    out
}
