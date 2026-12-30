use super::{parse_header, u64_at, OleanError, HEADER_LEN, TAG_ARRAY};

/// Longest module name, in components, that [`module_imports`] reads.
const MAX_NAME_PARTS: usize = 64;

/// Reads objects of a verified first part, relative to its base.
struct Reader<'a> {
    bytes: &'a [u8],
    base: u64,
}

impl<'a> Reader<'a> {
    /// The object referenced by the word at `at`, up to the end of the file.
    fn follow(&self, at: usize) -> Option<&'a [u8]> {
        let offset = u64_at(self.bytes, at)?.checked_sub(self.base)?;
        self.bytes.get(usize::try_from(offset).ok()?..)
    }

    fn offset(&self, object: &[u8]) -> usize {
        self.bytes.len() - object.len()
    }

    /// Root object, checked to have the shape of `ModuleData`: five object fields and a `Bool`.
    fn module_data(&self) -> Option<&'a [u8]> {
        self.follow(HEADER_LEN)
            .filter(|root| root.len() >= 56 && root[..8] == [0, 0, 0, 0, 56, 0, 5, 0])
    }

    /// Dotted form of the `Name` referenced by the word at `at`.
    fn name(&self, mut at: usize) -> Option<String> {
        let mut parts = Vec::new();
        while u64_at(self.bytes, at)? != 1 {
            let name = self.follow(at)?;
            at = self.offset(name) + 8;
            match name.get(..8)? {
                [0, 0, 0, 0, 32, 0, 2, 1] => {
                    let text = self.follow(at + 8)?;
                    let len = usize::try_from(u64_at(text, 8)?.checked_sub(1)?).ok()?;
                    let text = text.get(32..len.checked_add(32)?)?;
                    parts.push(std::str::from_utf8(text).ok()?.to_owned());
                }
                [0, 0, 0, 0, 32, 0, 2, 2] => {
                    let number = u64_at(self.bytes, at + 8).filter(|n| n & 1 == 1)?;
                    parts.push((number >> 1).to_string());
                }
                _ => return None,
            }
            if parts.len() > MAX_NAME_PARTS {
                return None;
            }
        }
        parts.reverse();
        Some(parts.join("."))
    }
}

/// Checks that an `.olean` group has exactly the parts its `isModule` flag calls for.
///
/// Without `.olean.private`, theorems of a `module` are visible only as axioms: `importModules`
/// refuses the module, but `leanchecker` 4.36.0 accepts it without checking any proof. Packs must
/// therefore never ship or accept a partial group. The group must already be verified.
pub fn check_module_parts(parts: &[&[u8]]) -> Result<bool, OleanError> {
    let bytes = *parts.first().ok_or(OleanError::PartCount(0))?;
    let base = parse_header(bytes, 0)?.base_addr;
    let is_module = match (Reader { bytes, base }).module_data().map(|root| root[48]) {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(OleanError::NotModuleData),
    };
    if parts.len() != if is_module { 3 } else { 1 } {
        return Err(OleanError::IncompleteModule {
            is_module,
            parts: parts.len(),
        });
    }
    Ok(is_module)
}

/// Names of the modules an `.olean` imports directly. The file must already be verified.
pub fn module_imports(olean: &[u8]) -> Result<Vec<String>, OleanError> {
    let base = parse_header(olean, 0)?.base_addr;
    let reader = Reader { bytes: olean, base };
    let imports = || {
        let imports = reader.follow(reader.offset(reader.module_data()?) + 8)?;
        if imports.get(..8)? != [0, 0, 0, 0, 1, 0, 0, TAG_ARRAY] {
            return None;
        }
        let count = usize::try_from(u64_at(imports, 8)?).ok()?;
        let items = imports.get(24..count.checked_mul(8)?.checked_add(24)?)?;
        let first = reader.offset(imports) + 24;
        (0..items.len() / 8)
            .map(|i| {
                // `Import`: a `Name` and three `Bool`s.
                let import = reader.follow(first + 8 * i)?;
                if import.get(..8)? != [0, 0, 0, 0, 24, 0, 1, 0] {
                    return None;
                }
                reader.name(reader.offset(import) + 8)
            })
            .collect()
    };
    imports().ok_or(OleanError::NotModuleData)
}
