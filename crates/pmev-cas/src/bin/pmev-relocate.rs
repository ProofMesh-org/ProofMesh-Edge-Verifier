//! Relocates `.olean` groups into their address slots. Driven by `deploy/scripts/cook_base_pack.py`.
//!
//! `pmev-relocate [--reserve-slots PATH]... [--reserve-lib PATH]... JOBS SLOTS_OUT [SLOTS_IN] < groups`
//!
//! Each input line is tab separated: `olean|ir`, slot name, then an input and an output path for
//! every part. Output files must not exist. Every group is relocated back and compared with its
//! input before it is written.
//!
//! Any `--reserve-slots PATH` table keeps its address slots blocked in the allocator without
//! copying them into `SLOTS_OUT`, so extension packs never collide with base or sibling packs.
//! `--reserve-lib PATH` keeps an installed toolchain's lib/lean regions out of the allocator.
#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

use pmev_cas::relocator::{
    check_module_parts, parse_header, relocate_group, LibraryReservations, Slot, SlotTable,
    MAX_PARTS, MAX_PART_BYTES, REGION_ALIGN,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

struct Group {
    olean: bool,
    name: String,
    paths: Vec<(PathBuf, PathBuf)>,
}

fn parse_groups(input: &str) -> Result<Vec<Group>> {
    input
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<&str> = line.split('\t').collect();
            let valid = fields.len() >= 4
                && fields.len().is_multiple_of(2)
                && fields.len() <= 2 + 2 * MAX_PARTS;
            if !valid || !matches!(fields[0], "olean" | "ir") {
                return Err(format!("invalid input line {}", index + 1).into());
            }
            Ok(Group {
                olean: fields[0] == "olean",
                name: fields[1].to_owned(),
                paths: fields[2..]
                    .as_chunks()
                    .0
                    .iter()
                    .map(|[input, output]| (input.into(), output.into()))
                    .collect(),
            })
        })
        .collect()
}

fn span(group: &Group) -> Result<u64> {
    let mut total = 0;
    for (input, _) in &group.paths {
        let len = fs::metadata(input)
            .map_err(|e| format!("{}: {e}", input.display()))?
            .len();
        if len > MAX_PART_BYTES as u64 {
            return Err(format!("{}: too large", input.display()).into());
        }
        total += len.next_multiple_of(REGION_ALIGN);
    }
    Ok(total)
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PART_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn cook(group: &Group, slot: Slot, libraries: &LibraryReservations) -> Result<u64> {
    let inputs = group
        .paths
        .iter()
        .map(|(input, _)| read_bounded(input))
        .collect::<io::Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    for (index, bytes) in parts.iter().enumerate() {
        libraries.check_version(&parse_header(bytes, index)?)?;
    }
    let (moved, info) = relocate_group(&parts, slot.base)?;
    if group.olean {
        check_module_parts(&parts)?;
    }
    if info.span > slot.size {
        return Err("input changed while cooking".into());
    }
    let views: Vec<&[u8]> = moved.iter().map(Vec::as_slice).collect();
    let (back, _) = relocate_group(&views, parse_header(parts[0], 0)?.base_addr)?;
    if back != inputs {
        return Err("round trip differs from the input".into());
    }
    for (bytes, (_, output)) in moved.iter().zip(&group.paths) {
        if let Some(dir) = output.parent() {
            fs::create_dir_all(dir)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?
            .write_all(bytes)?;
    }
    Ok(info.pointers)
}

const USAGE: &str =
    "usage: pmev-relocate [--reserve-slots PATH]... [--reserve-lib PATH]... JOBS SLOTS_OUT [SLOTS_IN] < groups";

#[derive(Debug, PartialEq, Eq)]
struct Cli {
    jobs: usize,
    slots_out: PathBuf,
    slots_in: Option<PathBuf>,
    reserve_slots: Vec<PathBuf>,
    reserve_libs: Vec<PathBuf>,
}

fn parse_cli(args: &[String]) -> Result<Cli> {
    let mut reserve_slots = Vec::new();
    let mut reserve_libs = Vec::new();
    let mut positional = Vec::new();
    let mut index = 0;
    let mut options_done = false;
    while index < args.len() {
        let arg = &args[index];
        if !options_done {
            if arg == "--" {
                options_done = true;
                index += 1;
                continue;
            }
            let (flag, value) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(f, v)| (f, Some(v)));
            if matches!(flag, "--reserve-slots" | "--reserve-lib") {
                let path = match value {
                    Some(path) => path,
                    None => {
                        index += 1;
                        args.get(index).ok_or(USAGE)?.as_str()
                    }
                };
                if path.is_empty() {
                    return Err(USAGE.into());
                }
                if flag == "--reserve-slots" {
                    reserve_slots.push(PathBuf::from(path));
                } else {
                    reserve_libs.push(PathBuf::from(path));
                }
                index += 1;
                continue;
            }
            if arg.starts_with('-') {
                return Err(format!("unknown option {arg:?}\n{USAGE}").into());
            }
        }
        positional.push(arg.as_str());
        index += 1;
    }
    let (jobs, slots_out, slots_in) = match positional.as_slice() {
        [jobs, out] => (*jobs, PathBuf::from(out), None),
        [jobs, out, previous] => (*jobs, PathBuf::from(out), Some(PathBuf::from(previous))),
        _ => return Err(USAGE.into()),
    };
    let jobs = jobs.parse::<usize>()?.clamp(1, 256);
    Ok(Cli {
        jobs,
        slots_out,
        slots_in,
        reserve_slots,
        reserve_libs,
    })
}

fn read_slot_table(path: &Path) -> Result<SlotTable> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    SlotTable::from_text(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = parse_cli(&args)?;
    let groups = parse_groups(&io::read_to_string(io::stdin())?)?;
    let previous = match &cli.slots_in {
        Some(path) => read_slot_table(path)?,
        None => SlotTable::default(),
    };
    let reserved: Vec<SlotTable> = cli
        .reserve_slots
        .iter()
        .map(|path| read_slot_table(path))
        .collect::<Result<Vec<_>>>()?;
    let reserved_refs: Vec<&SlotTable> = reserved.iter().collect();
    let spans = groups
        .iter()
        .map(|group| Ok((group.name.clone(), span(group)?)))
        .collect::<Result<Vec<_>>>()?;
    let libraries = LibraryReservations::read(&cli.reserve_libs)?;
    let table = SlotTable::plan_with_libraries(&previous, &reserved_refs, &libraries, spans)?;

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let pointers = AtomicU64::new(0);
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..cli.jobs {
            scope.spawn(|| {
                while let Some(group) = groups.get(next.fetch_add(1, Relaxed)) {
                    if failed.load(Relaxed) {
                        return;
                    }
                    let slot = table.get(&group.name).ok_or("group has no slot".into());
                    match slot.and_then(|slot| cook(group, slot, &libraries)) {
                        Ok(count) => {
                            pointers.fetch_add(count, Relaxed);
                        }
                        Err(error) => {
                            failed.store(true, Relaxed);
                            if let Ok(mut errors) = errors.lock() {
                                errors.push(format!("{}: {error}", group.name));
                            }
                        }
                    }
                }
            });
        }
    });
    let errors = errors.into_inner().unwrap_or_default();
    if failed.load(Relaxed) {
        return Err(errors.join("\n").into());
    }
    fs::write(&cli.slots_out, table.to_text())?;
    println!(
        "{} groups, {} pointers",
        groups.len(),
        pointers.load(Relaxed)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn accepts_repeated_fixed_libraries_only_with_nonempty_paths() {
        let cli = parse_cli(&vec(&[
            "--reserve-lib",
            "linux/lib/lean",
            "--reserve-lib=windows/lib/lean",
            "1",
            "out.txt",
        ]))
        .unwrap();
        assert_eq!(
            cli.reserve_libs,
            [
                PathBuf::from("linux/lib/lean"),
                PathBuf::from("windows/lib/lean")
            ]
        );
        assert!(parse_cli(&vec(&["--reserve-lib"])).is_err());
        assert!(parse_cli(&vec(&["--reserve-lib", "", "1", "out.txt"])).is_err());
        assert!(parse_cli(&vec(&["--reserve-lib=", "1", "out.txt"])).is_err());
    }

    #[test]
    fn parses_legacy_and_reserve_slots_flags() {
        assert_eq!(
            parse_cli(&vec(&["4", "out.txt"])).unwrap(),
            Cli {
                jobs: 4,
                slots_out: PathBuf::from("out.txt"),
                slots_in: None,
                reserve_slots: Vec::new(),
                reserve_libs: Vec::new(),
            }
        );
        assert_eq!(
            parse_cli(&vec(&[
                "--reserve-slots",
                "base.txt",
                "--reserve-slots=sib.txt",
                "8",
                "ext.txt",
                "prev.txt",
            ]))
            .unwrap(),
            Cli {
                jobs: 8,
                slots_out: PathBuf::from("ext.txt"),
                slots_in: Some(PathBuf::from("prev.txt")),
                reserve_slots: vec![PathBuf::from("base.txt"), PathBuf::from("sib.txt")],
                reserve_libs: Vec::new(),
            }
        );
        assert!(parse_cli(&vec(&["--reserve-slots"])).is_err());
        assert!(parse_cli(&vec(&["--reserve-slots=", "4", "out.txt"])).is_err());
        assert!(parse_cli(&vec(&["--unknown", "4", "out.txt"])).is_err());
    }
}
