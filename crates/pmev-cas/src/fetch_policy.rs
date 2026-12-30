//! “算力换带宽”决策：缺失模块是下发源码让边缘自编，还是下发预编译产物。
//!
//! 一个模块的 `.olean`、侧车和 `.ir` 必须成套（docs/DECISIONS.md D7），
//! 所以下载与解包代价按整组文件中节点尚缺的压缩字节（`zst_bytes`）与解压后原始字节
//! （`raw_bytes`）同时计算，防止高压缩比 `oleanz` 帧掩盖超大 `raw_len` 解包内存尖峰，
//! 也正确处理 `Codec::OleanzGroupMember`（其 `stored_len == 0` 由同组领队承载）。

/// 模块的历史编译画像。零表示从未测得，Lean 的真实编译不会出现零值。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompileProfile {
    pub compile_ms: u64,
    pub peak_rss_mb: u64,
}

/// 模块应有的一个文件。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCost {
    /// 经网络传输的压缩字节数；对 `Codec::OleanzGroupMember` 可为 `0`（由同组领队承载）。
    pub zst_bytes: u64,
    /// 清单声明的解压后原始字节数（必须非零，用于防止高压缩比掩盖超大解包开销）。
    pub raw_bytes: u64,
    /// 节点本地 CAS 已有。
    pub cached: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// 整组文件都在本地，不需要下发。
    AlreadyCached,
    CompileFromSource,
    Precompiled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Complete,
    /// 编译快、内存小、缺失压缩或解包原始字节多，重编比下载/解包划算。
    CheapToCompile,
    /// 画像或文件原始大小为零，或整组缺失却无有效压缩字节，无法证明自编安全。
    Unmeasured,
    CompileTooSlow,
    TooMuchMemory,
    /// 缺失字节相对编译时间足够少，直接下载更划算。
    CompactArtifact,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub delivery: Delivery,
    pub reason: Reason,
    /// 预编译方式需要下载的压缩字节数，溢出时取 `u64::MAX`。
    pub missing_zst_bytes: u64,
    /// 预编译方式需要解包落盘的原始字节数，溢出时取 `u64::MAX`。
    pub missing_raw_bytes: u64,
    /// Full raw cost of every frame that must be decoded, including hot members.
    pub decode_raw_bytes: u64,
}

/// 计划书第 1 章模式 3 策略 B 的阈值（扩展支持 `raw_bytes` 感知，兼容 `oleanz` 组帧）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArtifactFetchPolicy {
    /// 含端点。
    pub max_compile_ms: u64,
    /// 含端点。
    pub max_peak_rss_mb: u64,
    /// 不含端点：缺失压缩字节数除以编译秒数必须严格大于它。
    pub min_bytes_per_compile_sec: u64,
    /// 可选的原始解包吞吐触发阈值（字节/秒；`0` 表示关闭，保持传统纯 wire 判据）。
    /// 当 `decode_raw_bytes / compile_sec > min_raw_bytes_per_compile_sec` 且编译安全时，
    /// 即便 `oleanz` 将传输体积压得很小，仍会转回 `CompileFromSource` 以避免超大解包尖峰。
    pub min_raw_bytes_per_compile_sec: u64,
    /// 预编译解包后的总原始字节软上限（`0` 表示不限；默认关闭）。
    /// 超过该上限且源码编译满足 `max_compile_ms` 与 `max_peak_rss_mb` 时优先源码自编。
    pub max_unpack_raw_bytes: u64,
}

impl Default for ArtifactFetchPolicy {
    fn default() -> Self {
        Self {
            max_compile_ms: 15_000,
            max_peak_rss_mb: 4096,
            min_bytes_per_compile_sec: 512 * 1024,
            min_raw_bytes_per_compile_sec: 0,
            max_unpack_raw_bytes: 0,
        }
    }
}

impl ArtifactFetchPolicy {
    /// 针对 `oleanz`（10x–20x 压缩比）标定的策略 B 阈值：
    /// 保留原有 512 KiB/s 压缩带宽门槛（让绝大多数 Mathlib 社区模块因压缩体积骤降 80% 而翻转为
    /// 秒级 `Precompiled`），同时增加 32 MiB/s 原始解包门槛与 256 MiB 边缘解包软上限，
    /// 防止极快编译、极高压缩比的超大膨胀模块冲击 4–6 GiB 节点 tmpfs/RAM。
    pub const fn for_oleanz_edge() -> Self {
        Self {
            max_compile_ms: 15_000,
            max_peak_rss_mb: 4096,
            min_bytes_per_compile_sec: 512 * 1024,
            min_raw_bytes_per_compile_sec: 32 * 1024 * 1024,
            max_unpack_raw_bytes: 256 * 1024 * 1024,
        }
    }

    pub fn decide(&self, profile: &CompileProfile, files: &[FileCost]) -> Decision {
        // Each nonzero stored length starts a physical frame. Followers
        // share it even if the leader is already in the hot cache.
        let mut missing_zst = 0u64;
        let mut decode_raw = 0u64;
        let mut rest = files;
        while let Some((leader, tail)) = rest.split_first() {
            let count = 1 + tail.iter().take_while(|f| f.zst_bytes == 0).count();
            let (group, next) = rest.split_at(count);
            if group.iter().any(|f| !f.cached) {
                missing_zst = missing_zst.saturating_add(leader.zst_bytes);
                for member in group {
                    decode_raw = decode_raw.saturating_add(member.raw_bytes);
                }
            }
            rest = next;
        }
        let missing_raw = files
            .iter()
            .filter(|file| !file.cached)
            .fold(0u64, |sum, file| sum.saturating_add(file.raw_bytes));
        let decision = |delivery, reason| Decision {
            delivery,
            reason,
            missing_zst_bytes: missing_zst,
            missing_raw_bytes: missing_raw,
            decode_raw_bytes: decode_raw,
        };
        if !files.is_empty() && files.iter().all(|file| file.cached) {
            return decision(Delivery::AlreadyCached, Reason::Complete);
        }
        // 未知内存占用的源码不能派给家用机，零值一律走预编译。
        // 注意：OleanzGroupMember 允许单个成员 `zst_bytes == 0`（其传输字节计入领队），
        // 但每个缺失文件的 `raw_bytes` 必须 > 0，且整组缺失的 `missing_zst` 之和必须 > 0。
        if profile.compile_ms == 0
            || profile.peak_rss_mb == 0
            || files.is_empty()
            || missing_zst == 0
            || files.iter().any(|file| !file.cached && file.raw_bytes == 0)
        {
            return decision(Delivery::Precompiled, Reason::Unmeasured);
        }
        if profile.compile_ms > self.max_compile_ms {
            return decision(Delivery::Precompiled, Reason::CompileTooSlow);
        }
        if profile.peak_rss_mb > self.max_peak_rss_mb {
            return decision(Delivery::Precompiled, Reason::TooMuchMemory);
        }
        // 1. 超过边缘节点单模块原始解包软上限且源码编译安全 -> 改走源码自编。
        if self.max_unpack_raw_bytes > 0 && decode_raw > self.max_unpack_raw_bytes {
            return decision(Delivery::CompileFromSource, Reason::CheapToCompile);
        }
        // 2. wire_bytes / (ms / 1000) > min_bytes_per_compile_sec（u128 交叉相乘避免截断）。
        let wire_lhs = u128::from(missing_zst) * 1000;
        let wire_floor =
            u128::from(self.min_bytes_per_compile_sec) * u128::from(profile.compile_ms);
        if wire_lhs > wire_floor {
            return decision(Delivery::CompileFromSource, Reason::CheapToCompile);
        }
        // 3. 可选 raw_bytes 感知门槛：防止高压缩比 oleanz 掩盖极端解包放大。
        if self.min_raw_bytes_per_compile_sec > 0 {
            let raw_lhs = u128::from(decode_raw) * 1000;
            let raw_floor =
                u128::from(self.min_raw_bytes_per_compile_sec) * u128::from(profile.compile_ms);
            if raw_lhs > raw_floor {
                return decision(Delivery::CompileFromSource, Reason::CheapToCompile);
            }
        }
        decision(Delivery::Precompiled, Reason::CompactArtifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn missing(zst_bytes: u64) -> FileCost {
        FileCost {
            zst_bytes,
            raw_bytes: zst_bytes
                .saturating_mul(3)
                .max(if zst_bytes == 0 { 0 } else { 1 }),
            cached: false,
        }
    }

    fn cached(zst_bytes: u64) -> FileCost {
        FileCost {
            zst_bytes,
            raw_bytes: zst_bytes.saturating_mul(3),
            cached: true,
        }
    }

    fn decide(compile_ms: u64, peak_rss_mb: u64, files: &[FileCost]) -> Decision {
        let profile = CompileProfile {
            compile_ms,
            peak_rss_mb,
        };
        let decision = ArtifactFetchPolicy::default().decide(&profile, files);
        let delivery = match decision.reason {
            Reason::Complete => Delivery::AlreadyCached,
            Reason::CheapToCompile => Delivery::CompileFromSource,
            _ => Delivery::Precompiled,
        };
        assert_eq!(decision.delivery, delivery);
        decision
    }

    fn reason(compile_ms: u64, bytes: u64, peak_rss_mb: u64) -> Reason {
        decide(compile_ms, peak_rss_mb, &[missing(bytes)]).reason
    }

    #[test]
    fn thresholds_are_exact() {
        assert_eq!(reason(15_000, 20 * MIB, 4096), Reason::CheapToCompile);
        assert_eq!(reason(15_001, 20 * MIB, 4096), Reason::CompileTooSlow);
        assert_eq!(reason(15_000, 20 * MIB, 4097), Reason::TooMuchMemory);
        // 恰好 512 KiB/s 不满足严格大于。
        assert_eq!(reason(2_000, MIB, 1024), Reason::CompactArtifact);
        assert_eq!(reason(2_000, MIB + 1, 1024), Reason::CheapToCompile);
    }

    #[test]
    fn sub_second_compile_is_not_truncated_to_zero_seconds() {
        assert_eq!(reason(1, 524, 1), Reason::CompactArtifact);
        assert_eq!(reason(1, 525, 1), Reason::CheapToCompile);
        assert_eq!(reason(999, 100, 1), Reason::CompactArtifact);
    }

    #[test]
    fn whole_file_set_counts_and_cached_files_do_not() {
        // 单看 .olean 不够阈值，加上缺失的 .olean.private 才值得重编。
        assert_eq!(
            decide(2_000, 1024, &[missing(MIB / 2)]).reason,
            Reason::CompactArtifact
        );
        let both = decide(2_000, 1024, &[missing(MIB / 2), missing(4 * MIB)]);
        assert_eq!(both.reason, Reason::CheapToCompile);
        assert_eq!(both.missing_zst_bytes, 4 * MIB + MIB / 2);
        let partial = decide(2_000, 1024, &[missing(MIB / 2), cached(4 * MIB)]);
        assert_eq!(partial.reason, Reason::CompactArtifact);
        assert_eq!(partial.missing_zst_bytes, MIB / 2);
        let complete = decide(0, 0, &[cached(MIB), cached(0)]);
        assert_eq!(complete.reason, Reason::Complete);
        assert_eq!(complete.missing_zst_bytes, 0);
        assert_eq!(complete.missing_raw_bytes, 0);
    }

    #[test]
    fn oleanz_group_members_and_raw_bytes_guard_work() {
        // 领队承载 400 KiB 压缩组帧，两个 OleanzGroupMember 的 zst_bytes = 0 但 raw_bytes > 0：
        // 不得误判为 Unmeasured，且因 oleanz 压缩体积紧凑而转为 Precompiled。
        let group = [
            FileCost {
                zst_bytes: 400 * 1024,
                raw_bytes: 2 * MIB,
                cached: false,
            },
            FileCost {
                zst_bytes: 0,
                raw_bytes: MIB,
                cached: false,
            },
            FileCost {
                zst_bytes: 0,
                raw_bytes: 4 * MIB,
                cached: false,
            },
        ];
        let d = decide(2_000, 512, &group);
        assert_eq!(d.delivery, Delivery::Precompiled);
        assert_eq!(d.reason, Reason::CompactArtifact);
        assert_eq!(d.missing_zst_bytes, 400 * 1024);
        assert_eq!(d.missing_raw_bytes, 7 * MIB);
        let mut partial = group;
        partial[0].cached = true;
        partial[2].cached = true;
        let d = decide(2_000, 512, &partial);
        assert_eq!(d.missing_zst_bytes, 400 * 1024);
        assert_eq!(d.missing_raw_bytes, MIB);
        assert_eq!(d.decode_raw_bytes, 7 * MIB);
        partial[1].cached = true;
        assert_eq!(decide(2_000, 512, &partial).decode_raw_bytes, 0);

        // 高压缩比大膨胀模块：压缩后仅 14 MiB，但原始解压 300 MiB > for_oleanz_edge 的 256 MiB 上限；
        // 当源码编译安全时（10s / 1 GiB），raw_bytes 感知门槛能及时拦截而不是只看 zst_bytes。
        let edge_policy = ArtifactFetchPolicy::for_oleanz_edge();
        let big_raw = [FileCost {
            zst_bytes: 2 * MIB,
            raw_bytes: 300 * MIB,
            cached: false,
        }];
        let safe_compile = CompileProfile {
            compile_ms: 10_000,
            peak_rss_mb: 1024,
        };
        let d2 = edge_policy.decide(&safe_compile, &big_raw);
        assert_eq!(d2.delivery, Delivery::CompileFromSource);
        assert_eq!(d2.missing_raw_bytes, 300 * MIB);

        // 但若该超大模块编译本身不安全（如 661 MiB Goldbach 需 10 GiB RSS），仍严格走 Precompiled（绝不派给家用机编译）。
        let unsafe_compile = CompileProfile {
            compile_ms: 90_000,
            peak_rss_mb: 10_240,
        };
        let d3 = edge_policy.decide(&unsafe_compile, &big_raw);
        assert_eq!(d3.delivery, Delivery::Precompiled);
        assert_eq!(d3.reason, Reason::CompileTooSlow);
        assert_eq!(d3.missing_raw_bytes, 300 * MIB);
    }

    #[test]
    fn zero_or_absent_measurements_mean_unmeasured() {
        assert_eq!(reason(0, MIB, 100), Reason::Unmeasured);
        assert_eq!(reason(100, 0, 100), Reason::Unmeasured);
        assert_eq!(reason(100, MIB, 0), Reason::Unmeasured);
        assert_eq!(decide(100, 100, &[]).reason, Reason::Unmeasured);
        // 一个文件原始大小未知时，其余文件再大也不能据此判断。
        assert_eq!(
            decide(100, 100, &[missing(20 * MIB), missing(0)]).reason,
            Reason::Unmeasured
        );
    }

    #[test]
    fn extreme_values_do_not_overflow() {
        assert_eq!(reason(1, u64::MAX, 1), Reason::CheapToCompile);
        assert_eq!(reason(u64::MAX, u64::MAX, u64::MAX), Reason::CompileTooSlow);
        let sum = decide(1, 1, &[missing(u64::MAX), missing(u64::MAX)]);
        assert_eq!(sum.missing_zst_bytes, u64::MAX);
        assert_eq!(sum.reason, Reason::CheapToCompile);
        let widest = ArtifactFetchPolicy {
            max_compile_ms: u64::MAX,
            max_peak_rss_mb: u64::MAX,
            min_bytes_per_compile_sec: u64::MAX,
            min_raw_bytes_per_compile_sec: 0,
            max_unpack_raw_bytes: 0,
        };
        let profile = CompileProfile {
            compile_ms: u64::MAX,
            peak_rss_mb: u64::MAX,
        };
        assert_eq!(
            widest.decide(&profile, &[missing(u64::MAX)]).reason,
            Reason::CompactArtifact
        );
    }
}
