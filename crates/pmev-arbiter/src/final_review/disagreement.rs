use std::io::Write;
use std::sync::PoisonError;

use serde_json::json;

use super::{
    fs, Basis, Disagreement, FinalReviewer, KProof, LockedInput, Path, PathBuf, Refusal, ReviewJob,
    MAX_SAVED_SAMPLES,
};

impl FinalReviewer {
    pub(super) fn disagree(
        &self,
        job: &ReviewJob,
        locked: &LockedInput,
        sieve: &str,
        official: &str,
    ) -> Refusal {
        let mut report = Disagreement {
            request_id: job.payload.request.request_id.clone(),
            worker_id: job.worker_id.clone(),
            kproof_sha256: locked.kernel.sha256().to_owned(),
            sieve: sieve.to_owned(),
            official: official.to_owned(),
            sample: Err(String::new()),
        };
        report.sample = self.save(&locked.kernel, &report);
        (self.alert)(&report);
        let detail = format!("the kernels disagree; sieve: {sieve}; official: {official}");
        Refusal::environment(Basis::Disagreement, &detail)
    }

    fn save(&self, proof: &KProof, report: &Disagreement) -> Result<PathBuf, String> {
        let _turn = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self
            .config
            .samples
            .join(format!("{}.kproof", proof.sha256()));
        if let Ok(meta) = fs::symlink_metadata(&path) {
            return meta
                .is_file()
                .then_some(path)
                .ok_or_else(|| "the sample is not a regular file".into());
        }
        let kept = fs::read_dir(&self.config.samples)
            .map_err(|err| err.to_string())?
            .filter_map(Result::ok)
            .filter(|entry| Path::new(&entry.file_name()).extension() == Some("kproof".as_ref()))
            .count();
        if kept >= MAX_SAVED_SAMPLES {
            return Err("the sample directory is full".into());
        }
        let note = json!({
            "request_id": report.request_id,
            "worker_id": report.worker_id,
            "sieve": report.sieve,
            "official": report.official,
        });
        // Never follow or truncate an existing sample or its metadata. The
        // final name only ever holds the complete file.
        let note_path = path.with_extension("json");
        let partial = path.with_extension("partial");
        create_sample(&partial, proof.bytes()).map_err(|err| err.to_string())?;
        create_sample(&note_path, note.to_string().as_bytes())
            .and_then(|()| {
                fs::rename(&partial, &path).inspect_err(|_| {
                    let _ = fs::remove_file(&note_path);
                })
            })
            .map_err(|err| {
                let _ = fs::remove_file(&partial);
                err.to_string()
            })?;
        Ok(path)
    }
}

fn create_sample(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let result = file.write_all(contents);
    drop(file);
    result.inspect_err(|_| {
        let _ = fs::remove_file(path);
    })
}
