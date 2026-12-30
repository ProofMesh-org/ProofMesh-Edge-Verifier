use super::*;

// ---------------------------------------------------------------------------
// Deterministic test doubles for `DagCompiler` and `DagClosureReviewer`
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(super) struct RecordingCompiler {
    pub(super) compiled_defs: Mutex<Vec<String>>,
    pub(super) compiled_seals: Mutex<Vec<(String, Vec<PathBuf>)>>,
}

impl DagCompiler for RecordingCompiler {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError> {
        self.compiled_defs
            .lock()
            .unwrap()
            .push(req.module_name.clone());
        let rel = format!("{}.olean", module_relative_base(&req.module_name)?);
        let olean_bytes = format!("olean:def:{}", req.module_name).into_bytes();
        let public_olean_blake3 = blake3::hash(&olean_bytes).to_hex().to_string();
        let raw_kproof_bytes = format!("KPRF\x01def:{}", req.module_name).into_bytes();
        Ok(CompiledModule {
            olean_files: BTreeMap::from([(rel, olean_bytes)]),
            public_olean_blake3,
            raw_kproof_bytes,
            source_for_edge: req.assembled_source,
        })
    }

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
        self.compiled_seals
            .lock()
            .unwrap()
            .push((req.module_name.clone(), req.upstream_olean_dirs.clone()));
        let rel = format!("{}.olean", module_relative_base(&req.module_name)?);
        let seal_source = generate_seal_source(&req.imports, &req.deps, &req.signatures)?;
        let olean_bytes = format!("olean:seal:{}", req.module_name).into_bytes();
        let public_olean_blake3 = blake3::hash(&olean_bytes).to_hex().to_string();
        let seal_kproof_bytes = format!("KPRF\x01seal:{}", req.module_name).into_bytes();
        Ok(CompiledSeal {
            olean_files: BTreeMap::from([(rel, olean_bytes)]),
            public_olean_blake3,
            seal_kproof_bytes,
            seal_source,
            theorem_type_digests: req.expected_theorem_type_digests,
        })
    }

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
        Ok(format!("KPRF\x01stmt:{}", sha(req.frozen_source.as_bytes())).into_bytes())
    }
}

type VerdictFn = Box<dyn Fn(&ClosureReviewRequest) -> ClosureVerdict + Send + Sync>;
type ObservedUpstreams = BTreeMap<String, (Vec<String>, Vec<String>)>;

pub(super) struct ScriptedReviewer {
    pub(super) calls: Mutex<Vec<String>>,
    pub(super) observed_upstreams: Mutex<ObservedUpstreams>,
    decide: VerdictFn,
}

impl ScriptedReviewer {
    pub(super) fn new(
        decide: impl Fn(&ClosureReviewRequest) -> ClosureVerdict + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            observed_upstreams: Mutex::new(BTreeMap::new()),
            decide: Box::new(decide),
        }
    }

    pub(super) fn pass_all() -> Self {
        Self::new(|req| {
            let theorems: BTreeMap<String, String> = req
                .module_payload
                .signatures
                .iter()
                .map(|sig| {
                    let name = signature_constant_name(sig).unwrap().to_owned();
                    let digest = sha(format!("type-digest:{name}").as_bytes());
                    (name, digest)
                })
                .collect();
            let closure_sha256 = sha(format!(
                "closure:{}:{}",
                req.module_name, req.submitted_kproof_sha256
            )
            .as_bytes());
            ClosureVerdict::Passed {
                closure_sha256,
                theorem_type_digests: theorems,
                raw_module_kproof_sha256: req.submitted_kproof_sha256.clone(),
            }
        })
    }
}

impl DagClosureReviewer for ScriptedReviewer {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict {
        self.calls.lock().unwrap().push(req.module_name.clone());
        self.observed_upstreams.lock().unwrap().insert(
            req.module_name.clone(),
            (
                req.upstream_definitions
                    .iter()
                    .map(|d| d.module_name.clone())
                    .collect(),
                req.upstream_proofs
                    .iter()
                    .map(|p| p.module_name.clone())
                    .collect(),
            ),
        );
        (self.decide)(&req)
    }
}
