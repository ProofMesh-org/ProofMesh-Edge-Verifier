//! Predict cached hashes and metadata from constructor tags and recorded references.

use super::{mix_hash, mk_lvl, RefVal, SemState, F_EXPR, F_LIT, F_LVL, F_NAME, F_STR};

#[inline(always)]
fn mk_ed(h: u64, br: u64, ad: u64, hf: bool, hem: bool, hlm: bool, hlp: bool) -> u64 {
    u64::from(h as u32)
        | (ad.min(255) << 32)
        | (u64::from(hf) << 40)
        | (u64::from(hem) << 41)
        | (u64::from(hlm) << 42)
        | (u64::from(hlp) << 43)
        | ((br & 0x000f_ffff) << 44)
}

impl SemState {
    pub(crate) fn predict(
        &self,
        tag: u8,
        nobj: u8,
        sc_len: u16,
        refs: &[RefVal],
    ) -> ([(u8, u64); 2], usize) {
        let mut out = [(0u8, 0u64); 2];
        let mut n = 0usize;
        let mut push = |k: u8, v: u64| {
            out[n] = (k, v);
            n += 1;
        };
        match (tag, nobj, sc_len) {
            (1, 2, 8) => {
                if let (Some(nh), RefVal::Obj(sid)) = (self.get_name_hash(refs[0]), refs[1]) {
                    if self.flags[sid as usize] & F_STR != 0 {
                        push(F_NAME, mix_hash(nh, self.val[sid as usize]));
                    }
                }
            }
            (2, 2, 8) => {
                if let (Some(nh), Some((v, small))) =
                    (self.get_name_hash(refs[0]), self.get_nat_u64(refs[1]))
                {
                    push(F_NAME, mix_hash(nh, if small { v } else { 17 }));
                }
                if let (Some(d1), Some(d2)) =
                    (self.get_lvl_data(refs[0]), self.get_lvl_data(refs[1]))
                {
                    let h = mix_hash(2251, mix_hash(u64::from(d1 as u32), u64::from(d2 as u32)));
                    let dd = ((d1 >> 40) & 0x00ff_ffff).max((d2 >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            h,
                            dd,
                            ((d1 | d2) >> 32) & 1 != 0,
                            ((d1 | d2) >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (1, 1, 8) => {
                if let Some(d) = self.get_lvl_data(refs[0]) {
                    let dd = ((d >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            mix_hash(2243, u64::from(d as u32)),
                            dd,
                            (d >> 32) & 1 != 0,
                            (d >> 33) & 1 != 0,
                        ),
                    );
                }
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(13, nh), 0, 0, true, false, false, false),
                    );
                }
            }
            (3, 2, 8) => {
                if let (Some(d1), Some(d2)) =
                    (self.get_lvl_data(refs[0]), self.get_lvl_data(refs[1]))
                {
                    let h = mix_hash(2267, mix_hash(u64::from(d1 as u32), u64::from(d2 as u32)));
                    let dd = ((d1 >> 40) & 0x00ff_ffff).max((d2 >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            h,
                            dd,
                            ((d1 | d2) >> 32) & 1 != 0,
                            ((d1 | d2) >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (4, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(F_LVL, mk_lvl(mix_hash(2239, nh), 0, false, true));
                }
            }
            (5, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(F_LVL, mk_lvl(mix_hash(2237, nh), 0, true, false));
                }
            }
            (0, 1, 8) => {
                if let RefVal::Scalar(idx) = refs[0] {
                    if idx < 1_048_575 {
                        push(
                            F_EXPR,
                            mk_ed(mix_hash(7, idx), idx + 1, 0, false, false, false, false),
                        );
                    }
                }
            }
            (2, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(17, nh), 0, 0, false, true, false, false),
                    );
                }
            }
            (3, 1, 8) => {
                if let Some(ld) = self.get_lvl_data(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(
                            mix_hash(11, u64::from(ld as u32)),
                            0,
                            0,
                            false,
                            false,
                            (ld >> 32) & 1 != 0,
                            (ld >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (4, 2, 8) => {
                if let (Some(nh), Some((lh, hm, hp))) =
                    (self.get_name_hash(refs[0]), self.eval_lvl_list(refs[1]))
                {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(5, mix_hash(nh, lh)), 0, 0, false, false, hm, hp),
                    );
                }
            }
            (5, 2, 8) => {
                if let (Some(fd), Some(ad)) =
                    (self.get_expr_data(refs[0]), self.get_expr_data(refs[1]))
                {
                    let d = (((fd >> 32) & 255).max((ad >> 32) & 255) + 1).min(255);
                    let r = (fd >> 44).max(ad >> 44);
                    let h = u64::from(mix_hash(fd, ad) as u32);
                    push(
                        F_EXPR,
                        ((fd | ad) & (15u64 << 40)) | h | (d << 32) | (r << 44),
                    );
                }
            }
            (6, 3, 16) | (7, 3, 16) => {
                if let (Some(td), Some(bd)) =
                    (self.get_expr_data(refs[1]), self.get_expr_data(refs[2]))
                {
                    let d = ((td >> 32) & 255).max((bd >> 32) & 255) + 1;
                    let h = mix_hash(d, mix_hash(u64::from(td as u32), u64::from(bd as u32)));
                    let br = (td >> 44).max((bd >> 44).saturating_sub(1));
                    let fl = (td | bd) >> 40;
                    push(
                        F_EXPR,
                        mk_ed(h, br, d, fl & 1 != 0, fl & 2 != 0, fl & 4 != 0, fl & 8 != 0),
                    );
                }
            }
            (8, 4, 16) => {
                if let (Some(td), Some(vd), Some(bd)) = (
                    self.get_expr_data(refs[1]),
                    self.get_expr_data(refs[2]),
                    self.get_expr_data(refs[3]),
                ) {
                    let d = ((td >> 32) & 255)
                        .max((vd >> 32) & 255)
                        .max((bd >> 32) & 255)
                        + 1;
                    let h = mix_hash(
                        d,
                        mix_hash(
                            u64::from(td as u32),
                            mix_hash(u64::from(vd as u32), u64::from(bd as u32)),
                        ),
                    );
                    let br = (td >> 44).max(vd >> 44).max((bd >> 44).saturating_sub(1));
                    let fl = (td | vd | bd) >> 40;
                    push(
                        F_EXPR,
                        mk_ed(h, br, d, fl & 1 != 0, fl & 2 != 0, fl & 4 != 0, fl & 8 != 0),
                    );
                }
            }
            (9, 1, 8) => {
                if let RefVal::Obj(lid) = refs[0] {
                    if self.flags[lid as usize] & F_LIT != 0 {
                        push(
                            F_EXPR,
                            mk_ed(
                                mix_hash(3, self.val[lid as usize]),
                                0,
                                0,
                                false,
                                false,
                                false,
                                false,
                            ),
                        );
                    }
                }
            }
            (10, 2, 8) => {
                if let Some(ed) = self.get_expr_data(refs[1]) {
                    let d = ((ed >> 32) & 255) + 1;
                    let h = mix_hash(d, u64::from(ed as u32));
                    let fl = ed >> 40;
                    push(
                        F_EXPR,
                        mk_ed(
                            h,
                            ed >> 44,
                            d,
                            fl & 1 != 0,
                            fl & 2 != 0,
                            fl & 4 != 0,
                            fl & 8 != 0,
                        ),
                    );
                }
            }
            (11, 3, 8) => {
                if let (Some(nh), Some((idx, _)), Some(ed)) = (
                    self.get_name_hash(refs[0]),
                    self.get_nat_u64(refs[1]),
                    self.get_expr_data(refs[2]),
                ) {
                    let d = ((ed >> 32) & 255) + 1;
                    let h = mix_hash(d, mix_hash(nh, mix_hash(idx, u64::from(ed as u32))));
                    let fl = ed >> 40;
                    push(
                        F_EXPR,
                        mk_ed(
                            h,
                            ed >> 44,
                            d,
                            fl & 1 != 0,
                            fl & 2 != 0,
                            fl & 4 != 0,
                            fl & 8 != 0,
                        ),
                    );
                }
            }
            _ => {}
        }
        (out, n)
    }
}
