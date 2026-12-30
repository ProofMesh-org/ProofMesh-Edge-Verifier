use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use pmev_contract::pm_v1::is_valid_sha256_hex;

use super::{Replay, ReplayConfig, ReplayPool, Sample};
use crate::kernel_pool::{
    BaseInventory, KProof, KernelFailure, KernelFailureKind, Staging, WorkerPool,
};

struct SampleFile {
    name: &'static str,
    bytes: &'static [u8],
    root: &'static str,
    accepted: bool,
}

macro_rules! sample {
    ($name:literal, $root:literal, $accepted:expr) => {
        SampleFile {
            name: $name,
            bytes: include_bytes!(concat!("samples/", $name, ".kproof.bin")),
            root: $root,
            accepted: $accepted,
        }
    };
}

/// The `Gap` files come from `samples/NestedIndexGap.lean`, which names its upstream source
/// and licence, the `Forge` files from `tools/kproof-export/Forge.lean`. The last two are the
/// attack of D27: an inductive type that does not list its recursor, then a file that
/// declares that recursor as a theorem of 1 = 2. They only work in this order.
const SAMPLES: [SampleFile; 7] = [
    sample!("nested_index_control", "Gap.goal", true),
    sample!("nested_index_full", "Gap.goal", false),
    sample!("good_nested", "Forge.goal", true),
    sample!("swapped_recursor", "Forge.goal", false),
    sample!("one_eq_two", "Forge.goal", false),
    sample!("unlisted_recursor", "Forge.goal", false),
    sample!("fake_recursor", "Forge.goal", false),
];

impl ReplayPool {
    /// Checks the binary and the whole base now, then warms the processes in the background.
    pub fn start(
        config: ReplayConfig,
        base: Arc<BaseInventory>,
        staging: &Arc<Staging>,
    ) -> Result<Self, KernelFailure> {
        let invalid = |why: &str| Err(KernelFailure::new(KernelFailureKind::Unavailable, why));
        if !config.program.is_absolute() || !is_valid_sha256_hex(&config.program_sha256) {
            return invalid("the replay tool needs an absolute path and a SHA-256 digest");
        }
        // The tool searches this directory in any case, so it has to be a verified one.
        if !base.has_root(&config.toolchain.join("lib").join("lean")) {
            return invalid("the library of the toolchain is not part of the verified base");
        }
        if config.preload.is_empty() {
            return invalid("the replay tool needs a module to preload");
        }
        if let Some(module) = config.preload.iter().find(|name| !base.contains(name)) {
            return invalid(&format!("the base does not contain {module}"));
        }
        let mut samples = Vec::with_capacity(SAMPLES.len());
        for file in SAMPLES {
            let staged = KProof::from_bytes(file.bytes.to_vec())
                .map_err(|err| err.to_string())
                .and_then(|proof| staging.stage(&proof).map_err(|err| err.to_string()));
            match staged {
                Ok(proof) => samples.push(Sample {
                    name: file.name,
                    proof,
                    root: [file.root.to_owned()],
                    accepted: file.accepted,
                }),
                Err(why) => return invalid(&format!("cannot stage a sample: {why}")),
            }
        }
        let limits = config.limits.clone();
        let engine = Replay {
            config,
            base,
            samples,
            next_id: AtomicU64::new(0),
        };
        engine.verify_files(&AtomicBool::new(false))?;
        let pool = WorkerPool::start(engine, limits)
            .map_err(|why| KernelFailure::new(KernelFailureKind::Unavailable, why))?;
        Ok(Self {
            pool,
            oneshot: Mutex::new(()),
        })
    }
}
