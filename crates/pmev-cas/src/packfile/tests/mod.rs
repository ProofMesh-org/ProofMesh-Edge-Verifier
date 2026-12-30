use super::testing::*;
use super::*;
use crate::bao_verify::VerifiedRange;

fn whole(pack: &BuiltPack) -> VerifiedRange {
    pack.outboard.verify_range(0, pack.lcas.clone()).unwrap()
}

// 保留原有 tests:: 测试路径，便于按完整名称筛选和对比测试清单。
include!("round_trip.rs");
include!("manifest.rs");
include!("trust.rs");
include!("oleanz.rs");
