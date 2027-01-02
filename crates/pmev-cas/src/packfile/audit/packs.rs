use super::{bind, ensure, files, Result};
use crate::bao_verify::{Outboard, VerifiedRange};
use crate::packfile::{
    signing::Document, Codec, FileEntry, TrustStore, Unpacker, VerifiedManifest, MAX_TOC_LEN,
};
use blake3::{Hash, Hasher};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_PACKS: usize = 1024;
const MAX_CATALOG_BYTES: usize = 128 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Format {
    Legacy,
    S11,
}

pub(super) struct Catalog {
    pub identity: Hash,
    pub epoch: u64,
    pub toolchain: String,
    pub files: u64,
    pub packs: Vec<Pack>,
    pub modules: HashMap<String, (usize, usize)>,
}

pub(super) struct Pack {
    pub toc: VerifiedManifest,
    data: PathBuf,
    tree: PathBuf,
}

impl Catalog {
    pub fn open(dir: &Path, trust: &TrustStore, format: Format) -> Result<Self> {
        let mut dir = files::Directory::open(dir, MAX_PACKS * 3 + 1)?;
        let index = files::read(&dir.take("packs.tsv")?, (512 * MAX_PACKS) as u64)?;
        let mut hash = Hasher::new_derive_key("pmev offline standalone inventory v1");
        bind(&mut hash, &index);
        let mut roots = HashSet::new();
        let mut modules = HashMap::new();
        let mut slots = Vec::new();
        let mut packs = Vec::new();
        let mut s11 = false;
        let mut files = 0;
        let mut remaining = MAX_CATALOG_BYTES;
        for row in std::str::from_utf8(&index)
            .map_err(|_| "index encoding")?
            .lines()
        {
            ensure(row.len() <= 512 && packs.len() < MAX_PACKS, "index limit")?;
            let cols: Vec<_> = row.split('\t').collect();
            let [id, root, size, toolchain, counts @ ..] = cols.as_slice() else {
                return Err("invalid index row");
            };
            ensure(
                id.len() <= 128
                    && id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "invalid pack name",
            )?;
            let toc = files::read(&dir.take(&format!("{id}.ltoc"))?, MAX_TOC_LEN as u64)?;
            remaining = remaining
                .checked_sub(toc.len())
                .ok_or("catalog too large")?;
            bind(&mut hash, &toc);
            let toc = Document::decode(&toc)
                .and_then(|d| d.approve_manifest(trust.root()))
                .map_err(|_| "manifest verification")?;
            ensure(
                *id == toc.pack_id
                    && *root == toc.lcas_root.to_hex().as_str()
                    && *size == toc.lcas_len.to_string()
                    && pmev_contract::pm_v1::is_valid_lean_toolchain(toolchain)
                    && *toolchain == toc.toolchain
                    && roots.insert(toc.lcas_root),
                "index binding",
            )?;
            let raw: u64 = toc
                .modules
                .iter()
                .flat_map(|m| &m.files)
                .map(|f| f.raw_len)
                .sum();
            ensure(
                counts.is_empty() || counts == [toc.modules.len().to_string(), raw.to_string()],
                "index counts",
            )?;
            for (i, module) in toc.modules.iter().enumerate() {
                ensure(
                    modules
                        .insert(module.name.clone(), (packs.len(), i))
                        .is_none(),
                    "duplicate module",
                )?;
                files += module.files.len() as u64;
                for f in &module.files {
                    // Manifest validation already bounds each end in BASE_WINDOW.
                    slots.push((f.target_base_addr, f.target_base_addr + f.raw_len));
                    match f.codec {
                        Codec::OleanzS4 => return Err("not an S11 release"),
                        Codec::OleanzS11 => s11 = true,
                        _ => {}
                    }
                }
            }
            let data = dir.take(&format!("{id}.lcas"))?;
            let tree = dir.take(&format!("{id}.obao"))?;
            packs.push(Pack { toc, data, tree });
        }
        dir.finish()?;
        // Individual manifests cannot detect addresses reused by another pack.
        slots.sort_unstable();
        ensure(
            slots.windows(2).all(|pair| pair[0].1 <= pair[1].0),
            "overlapping release addresses",
        )?;
        let first = &packs.first().ok_or("empty pack index")?.toc;
        ensure(s11 == (format == Format::S11), "unexpected release codec")?;
        ensure(
            packs
                .iter()
                .all(|p| p.toc.epoch == first.epoch && p.toc.toolchain == first.toolchain),
            "mixed pack generation",
        )?;
        Ok(Self {
            identity: hash.finalize(),
            epoch: first.epoch,
            toolchain: first.toolchain.clone(),
            files,
            packs,
            modules,
        })
    }

    pub fn verify_files(&self) -> Result<()> {
        self.verify_with(|_, _, _, _| Ok(()))
    }

    pub fn verify_with(
        &self,
        mut visit: impl FnMut(&str, &[FileEntry], &VerifiedManifest, &VerifiedRange) -> Result<()>,
    ) -> Result<()> {
        for pack in &self.packs {
            let mut data = pack.open()?;
            let mut unpacker =
                Unpacker::new(&pack.toc, None).map_err(|_| "unsupported dictionary")?;
            // Manifest validation fixes a gap-free, 4 KiB page-aligned layout.
            // Verifying each aligned group also covers all padding in the pack.
            for m in &pack.toc.modules {
                for group in m.storage_groups() {
                    let span = data.group(group)?;
                    unpacker
                        .extract_group(group, &span)
                        .map_err(|_| "invalid pack member")?;
                    visit(&m.name, group, &pack.toc, &span)?;
                }
            }
        }
        Ok(())
    }
}

impl Pack {
    pub fn open(&self) -> Result<Data> {
        let len = self.toc.lcas_len;
        let (file, actual) = files::file(&self.data, len)?;
        ensure(len == actual, "pack length")?;
        let max = Outboard::encoded_len(len).map_err(|_| "pack tree size")?;
        let tree = Outboard::parse(self.toc.lcas_root, len, &files::read(&self.tree, max)?)
            .map_err(|_| "invalid pack tree")?;
        Ok(Data { file, tree })
    }
}

pub(super) struct Data {
    file: File,
    tree: Outboard,
}

impl Data {
    pub fn group(&mut self, files: &[FileEntry]) -> Result<VerifiedRange> {
        let leader = files.first().ok_or("empty group")?;
        let span = self
            .tree
            .align(leader.stored_range())
            .map_err(|_| "pack span")?;
        let len = usize::try_from(span.end - span.start).map_err(|_| "pack span")?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| "pack allocation")?;
        bytes.resize(len, 0);
        self.file
            .seek(SeekFrom::Start(span.start))
            .and_then(|_| self.file.read_exact(&mut bytes))
            .map_err(|_| "incomplete pack")?;
        self.tree
            .verify_range(span.start, bytes)
            .map_err(|_| "pack Bao verification")
    }
}
