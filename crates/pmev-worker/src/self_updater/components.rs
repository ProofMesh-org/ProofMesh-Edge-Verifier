use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::files::{create_private_dir, hash_file, remove_dir, rename_retrying, sync_parent};
use super::signed::{is_role, malformed};
use super::{io_err, read_limited, Component, Release, ReleaseFile, Result, Updater};

pub(super) const MAX_RECORD_BYTES: u64 = 64 * 1024;

// ---------------------------------------------------------------- 附件

/// 随附件一起安装的说明，内容来自已验签的清单。安装脚本也会写同样的文件。
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    files: Vec<RecordEntry>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RecordEntry {
    role: String,
    sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lean_version: Option<String>,
}

impl Release {
    fn record(&self) -> Record {
        let entry = |file: &ReleaseFile| RecordEntry {
            role: file.role.clone(),
            sha256: file.sha256.clone(),
            lean_version: file.lean_version.clone(),
        };
        Record {
            files: self.components.iter().map(entry).collect(),
        }
    }
}

/// 查找与 `executable` 配套的附件，没有时返回 `None`。只读说明，不核对文件内容。
pub fn installed_component(executable: &Path, role: &str) -> Result<Option<Component>> {
    let dir = components_dir(executable).join(hash_file(executable)?);
    let record = read_record(&dir)?;
    Ok(record.and_then(|record| {
        let entry = record.files.into_iter().find(|entry| entry.role == role)?;
        Some(Component {
            program: component_file(&dir, &entry.role),
            sha256: entry.sha256,
            lean_version: entry.lean_version,
        })
    }))
}

fn read_record(dir: &Path) -> Result<Option<Record>> {
    let file = match File::open(dir.join(RECORD_FILE)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file.map_err(io_err("open component record"))?,
    };
    let bytes = read_limited(file, MAX_RECORD_BYTES, "read component record")?;
    let record: Record =
        serde_json::from_slice(&bytes).map_err(|e| malformed("component record", e))?;
    if !record.files.iter().all(|entry| is_role(&entry.role)) {
        return Err(malformed("component record", "invalid file role").into());
    }
    Ok(Some(record))
}

pub(super) const RECORD_FILE: &str = "bundle.json";

/// 放在程序旁边，改名时不会跨文件系统，卸载时也会一起删除。
pub(super) fn components_dir(executable: &Path) -> PathBuf {
    let mut name = executable.file_stem().unwrap_or_default().to_owned();
    name.push(".components");
    executable.with_file_name(name)
}

fn component_file(dir: &Path, role: &str) -> PathBuf {
    dir.join(role)
        .join(format!("{role}{}", std::env::consts::EXE_SUFFIX))
}

impl Updater {
    pub(super) fn components_intact(&self, release: &Release) -> bool {
        if release.components.is_empty() {
            return true;
        }
        let dir = components_dir(&self.config.executable).join(&release.worker.sha256);
        let recorded = read_record(&dir).ok().flatten();
        recorded.is_some_and(|record| record == release.record())
            && release.components.iter().all(|file| {
                hash_file(&component_file(&dir, &file.role)).is_ok_and(|hash| hash == file.sha256)
            })
    }

    /// 附件目录以新 worker 的哈希命名，在它成为当前程序之前不会被用到。
    pub(super) fn install_components(&self, release: &Release) -> Result<()> {
        if release.components.is_empty() {
            return Ok(());
        }
        let root = components_dir(&self.config.executable);
        let (staged, installed) = (root.join("staged"), root.join(&release.worker.sha256));
        remove_dir(&staged)?;
        for file in &release.components {
            let target = component_file(&staged, &file.role);
            create_private_dir(&staged.join(&file.role))?;
            self.take_download(file, &target)?;
            sync_parent(&target)?;
        }
        let record =
            serde_json::to_vec(&release.record()).map_err(|e| malformed("component record", e))?;
        let path = staged.join(RECORD_FILE);
        File::create(&path)
            .and_then(|mut file| file.write_all(&record).and_then(|()| file.sync_all()))
            .map_err(io_err("write component record"))?;
        sync_parent(&path)?;
        remove_dir(&installed)?;
        rename_retrying(&staged, &installed)?;
        sync_parent(&installed)
    }
}
