use super::{mix64, Closure, ModuleWeight, RouterError, ANCHORS, MAX_CLOSURE_MODULES, SAMPLE};

impl Closure {
    /// `base` is the shared toolchain and library pack. It counts as missing data but does
    /// not choose anchors unless there is nothing else, because a pack that every job
    /// imports would give every job the same anchors.
    pub fn new(base: &[ModuleWeight], modules: &[ModuleWeight]) -> Result<Self, RouterError> {
        if base.len().saturating_add(modules.len()) > MAX_CLOSURE_MODULES {
            return Err(RouterError::TooManyModules);
        }
        let anchors = anchors(if modules.is_empty() { base } else { modules });
        let mut all: Vec<ModuleWeight> = base.iter().chain(modules).copied().collect();
        all.sort_unstable_by_key(|m| (m.key, m.bytes));
        if let Some(w) = all
            .windows(2)
            .find(|w| w[0].key == w[1].key && w[0].bytes != w[1].bytes)
        {
            return Err(RouterError::ConflictingSize(w[0].key));
        }
        all.dedup();
        all.sort_unstable_by_key(|m| (std::cmp::Reverse(m.bytes), m.key));
        let total_bytes = all.iter().fold(0u64, |sum, m| sum.saturating_add(m.bytes));
        Ok(Self {
            sample: sample(all, total_bytes),
            total_bytes,
            anchors,
        })
    }

    /// Of a job whose needs are unknown. Placement then goes by load.
    pub fn empty() -> Self {
        Self {
            sample: Vec::new(),
            total_bytes: 0,
            anchors: anchors(&[]),
        }
    }

    pub fn anchors(&self) -> [u64; ANCHORS] {
        self.anchors
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Systematic sampling proportional to size: `SAMPLE` evenly spaced points over the
/// concatenated bytes, each standing for an equal share. Scoring a node then costs the
/// same for any closure size, and every module larger than one share is always checked.
fn sample(modules: Vec<ModuleWeight>, total_bytes: u64) -> Vec<ModuleWeight> {
    if modules.len() <= SAMPLE {
        return modules;
    }
    let share = total_bytes / SAMPLE as u64;
    let mut out: Vec<ModuleWeight> = Vec::with_capacity(SAMPLE);
    let mut end = 0u128;
    let mut point = u128::from(share / 2);
    let mut left = SAMPLE;
    for m in modules {
        end += u128::from(m.bytes);
        let mut bytes = 0u64;
        while left > 0 && point < end {
            bytes = bytes.saturating_add(share);
            point += u128::from(share.max(1));
            left -= 1;
        }
        if bytes > 0 {
            out.push(ModuleWeight { key: m.key, bytes });
        }
    }
    out
}

/// Weighted MinHash by exponential races: two closures share an anchor with probability
/// close to their byte-weighted Jaccard similarity.
fn anchors(modules: &[ModuleWeight]) -> [u64; ANCHORS] {
    let mut out = [0; ANCHORS];
    for (seed, slot) in (1u64..).zip(out.iter_mut()) {
        let salt = mix64(seed);
        let mut best = (f64::INFINITY, 0u64);
        for m in modules {
            // Uniform in (0, 1].
            let u = ((mix64(m.key ^ salt) >> 11) + 1) as f64 / (1u64 << 53) as f64;
            let arrival = -u.ln() / m.bytes.max(1) as f64;
            if arrival < best.0 || (arrival == best.0 && m.key < best.1) {
                best = (arrival, m.key);
            }
        }
        *slot = mix64(best.1 ^ salt.rotate_left(17));
    }
    out
}
