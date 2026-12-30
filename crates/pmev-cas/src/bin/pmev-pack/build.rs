use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use pmev_cas::packfile::signing::{Content, Document};
use pmev_cas::packfile::{
    build_pack_with_compression, plan_packs, FileInput, FileKind, ModuleInput, ModuleLayout,
    PackCompression, PackSpec, MAX_FILE_LEN,
};
use pmev_cas::relocator::{check_module_parts, module_imports, verify_group};

use super::{read_bounded, signing_key, write_new, Result, DRAFT, INDEX, USAGE};

struct Module {
    name: String,
    files: Vec<(FileKind, PathBuf)>,
    layout: ModuleLayout,
    imports: Vec<String>,
    raw_len: u64,
}

/// Runs `work` for every index on up to `jobs` threads and returns the results in order.
fn parallel<T: Send>(
    count: usize,
    jobs: usize,
    work: impl Fn(usize) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..jobs.clamp(1, 256))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Relaxed);
                        if index >= count {
                            return Ok(done);
                        }
                        match work(index) {
                            Ok(value) => done.push((index, value)),
                            Err(error) => {
                                next.store(count, Relaxed);
                                return Err(error);
                            }
                        }
                    }
                })
            })
            .collect();
        let results: Vec<Result<Vec<_>>> = threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|_| Err("worker panicked".into()))
            })
            .collect();
        let parts = results.into_iter().collect::<Result<Vec<_>>>()?;
        Ok::<_, Box<dyn Error + Send + Sync>>(parts.into_iter().flatten().collect())
    })?;
    done.sort_by_key(|(index, _)| *index);
    Ok(done.into_iter().map(|(_, value)| value).collect())
}

fn load(line: &str) -> Result<Module> {
    let mut fields = line.split('\t');
    let name = fields.next().unwrap_or_default().to_owned();
    let mut files = Vec::new();
    for path in fields {
        // Longest extension first: `.olean.private` is not `.private` of an unknown kind.
        let mut kinds = FileKind::ALL;
        kinds.sort_by_key(|kind| std::cmp::Reverse(kind.extension().len()));
        let kind = kinds
            .into_iter()
            .find(|kind| path.ends_with(kind.extension()))
            .ok_or_else(|| format!("{path}: unknown file kind"))?;
        files.push((kind, PathBuf::from(path)));
    }
    files.sort_by_key(|(kind, _)| *kind);
    let data = files
        .iter()
        .filter(|(kind, _)| *kind <= FileKind::OleanPrivate)
        .map(|(_, path)| read_bounded(path, MAX_FILE_LEN))
        .collect::<Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let is_module = verify_group(&parts)
        .and_then(|_| check_module_parts(&parts))
        .map_err(|e| format!("{name}: {e}"))?;
    let mut raw_len = 0;
    for (_, path) in &files {
        raw_len += fs::metadata(path)?.len();
    }
    Ok(Module {
        imports: module_imports(parts[0]).map_err(|e| format!("{name}: {e}"))?,
        name,
        files,
        layout: if is_module {
            ModuleLayout::WithSidecars
        } else {
            ModuleLayout::Plain
        },
        raw_len,
    })
}

/// Depth-first import order. Imports outside `modules` belong to other packs and are skipped.
fn import_order(mut modules: Vec<Module>) -> Result<Vec<Module>> {
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    let index: HashMap<&str, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, module)| (module.name.as_str(), i))
        .collect();
    if index.len() != modules.len() {
        return Err("duplicate module name".into());
    }
    let mut order = Vec::with_capacity(modules.len());
    let mut entered = vec![false; modules.len()];
    let mut finished = vec![false; modules.len()];
    for root in 0..modules.len() {
        let mut stack = vec![(root, 0)];
        while let Some((module, next)) = stack.pop() {
            if next == 0 {
                if finished[module] {
                    continue;
                }
                if std::mem::replace(&mut entered[module], true) {
                    return Err(format!("import cycle through {}", modules[module].name).into());
                }
            }
            match modules[module].imports.get(next) {
                Some(import) => {
                    stack.push((module, next + 1));
                    if let Some(import) = index.get(import.as_str()) {
                        stack.push((*import, 0));
                    }
                }
                None => {
                    finished[module] = true;
                    order.push(module);
                }
            }
        }
    }
    let mut slots: Vec<Option<Module>> = modules.into_iter().map(Some).collect();
    Ok(order.into_iter().filter_map(|i| slots[i].take()).collect())
}

pub(super) fn build(args: &[String]) -> Result<()> {
    let (compression, args) = match args {
        [flag, mode, rest @ ..] if flag == "--oleanz" || flag == "--codec" => {
            let c = match mode.as_str() {
                "s11" => PackCompression::OleanzS11,
                "s4" => PackCompression::OleanzS4,
                "off" => PackCompression::Zstd,
                _ => {
                    return Err(format!("unknown codec `{mode}` (use s11, s4, or off)").into());
                }
            };
            (c, rest)
        }
        _ => (PackCompression::Zstd, args),
    };
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--codec" | "--oleanz"))
    {
        return Err("specify --codec only once, before OUT".into());
    }
    let [out, prefix, toolchain, epoch, level, raw_limit, jobs, keys @ ..] = args else {
        return Err(USAGE.into());
    };
    let out = Path::new(out);
    let epoch: u64 = epoch.parse()?;
    let zstd_level: i32 = level.parse()?;
    let raw_limit: u64 = raw_limit.parse()?;
    let jobs: usize = jobs.parse()?;
    let keys = keys
        .iter()
        .map(|k| signing_key(k))
        .collect::<Result<Vec<_>>>()?;
    let input = io::read_to_string(io::stdin())?;
    let lines: Vec<&str> = input.lines().collect();
    let modules = import_order(parallel(lines.len(), jobs, |i| load(lines[i]))?)?;
    let lens: Vec<u64> = modules.iter().map(|module| module.raw_len).collect();
    let ranges = plan_packs(&lens, raw_limit);
    let rows = parallel(ranges.len(), jobs, |i| {
        let modules = &modules[ranges[i].clone()];
        let data = modules
            .iter()
            .map(|module| {
                let read =
                    |(kind, path): &(_, PathBuf)| Ok((*kind, read_bounded(path, MAX_FILE_LEN)?));
                module.files.iter().map(read).collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let inputs: Vec<_> = modules
            .iter()
            .zip(&data)
            .map(|(module, files)| ModuleInput {
                name: &module.name,
                layout: module.layout,
                files: files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let pack_id = format!("{prefix}-{i:04}");
        let spec = PackSpec {
            pack_id: &pack_id,
            toolchain,
            epoch,
            zstd_level,
        };
        let pack = build_pack_with_compression(&spec, &inputs, None, compression)
            .map_err(|e| format!("{pack_id}: {e}"))?;
        let mut toc = Document::draft(Content::Manifest(pack.manifest.clone()))?;
        for key in &keys {
            toc.sign(key)?;
        }
        write_new(&out.join(format!("{pack_id}.lcas")), &pack.lcas)?;
        write_new(
            &out.join(format!("{pack_id}.obao")),
            &pack.outboard.encode(),
        )?;
        let suffix = if keys.is_empty() { DRAFT } else { "" };
        write_new(&out.join(format!("{pack_id}.ltoc{suffix}")), &toc.encode()?)?;
        let raw: u64 = modules.iter().map(|module| module.raw_len).sum();
        Ok(format!(
            "{pack_id}\t{}\t{}\t{toolchain}\t{}\t{raw}\n",
            pack.manifest.lcas_root,
            pack.manifest.lcas_len,
            modules.len(),
        ))
    })?;
    write_new(&out.join(INDEX), rows.concat().as_bytes())?;
    println!("{} modules in {} packs", modules.len(), rows.len());
    if keys.is_empty() {
        println!("NOT SIGNED: the {DRAFT} files still need `sign` and `merge`");
    }
    Ok(())
}
