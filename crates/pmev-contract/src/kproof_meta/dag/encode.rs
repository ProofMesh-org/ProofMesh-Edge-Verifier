use super::{
    put_list, put_string, put_varint, AppendedTheorem, KproofDag, Name, KPROOF_MAGIC,
    MAX_KPROOF_BYTES,
};
use crate::pm_v1::ProtocolError;

impl KproofDag<'_> {
    /// The same file with theorems `<prefix>.<name>` added at the end. Existing entries keep
    /// their bytes and indices. The prefix must be new to the file.
    pub fn with_theorems(
        &self,
        prefix: &str,
        theorems: &[AppendedTheorem],
    ) -> Result<Vec<u8>, ProtocolError> {
        if self.find_name(&[Name::Str(0, prefix)]).is_some() {
            return Err(ProtocolError::new("kproof uses a reserved name"));
        }
        let (mut names, mut levels, mut exprs, mut constants) = (
            Table::new(self.names.len()),
            Table::new(self.levels.len()),
            Table::new(self.exprs.len()),
            Table::new(self.constants.len()),
        );
        let root = names.entry(|out| {
            out.extend([1, 0]);
            put_string(out, prefix);
        });
        for theorem in theorems {
            let name = names.entry(|out| {
                out.push(1);
                put_varint(out, root);
                put_string(out, &theorem.name);
            });
            let mut param = |name: &u32| {
                levels.entry(|out| {
                    out.push(4);
                    put_varint(out, u64::from(*name));
                })
            };
            let ty_levels: Vec<u64> = theorem.level_params.iter().map(&mut param).collect();
            let value_levels: Vec<u64> = theorem.value_levels.iter().map(&mut param).collect();
            let mut constant = |name: u32, levels: &[u64]| {
                exprs.entry(|out| {
                    out.push(2);
                    put_varint(out, u64::from(name));
                    put_list(out, levels);
                })
            };
            let ty = constant(theorem.ty, &ty_levels);
            let value = constant(theorem.value, &value_levels);
            let params: Vec<u64> = theorem.level_params.iter().map(|p| u64::from(*p)).collect();
            constants.entry(|out| {
                out.push(0);
                put_varint(out, name);
                put_list(out, &params);
                put_varint(out, ty);
                put_varint(out, value);
                put_list(out, &[name]);
            });
        }
        let mut out = Vec::with_capacity(self.bytes.len() + 256 * (theorems.len() + 1));
        out.extend_from_slice(KPROOF_MAGIC);
        let old = |(start, end): (usize, usize)| &self.bytes[start..end];
        for (table, span) in [
            (&names, self.sections.names),
            (&levels, self.sections.levels),
            (&exprs, self.sections.exprs),
        ] {
            table.write(&mut out, old(span));
        }
        out.extend_from_slice(old(self.sections.module));
        constants.write(&mut out, old(self.sections.constants));
        if out.len() as u64 > MAX_KPROOF_BYTES {
            return Err(ProtocolError::new("kproof exceeds the size limit"));
        }
        Ok(out)
    }
}

/// Entries to append to a table that already has some.
struct Table {
    len: u64,
    bytes: Vec<u8>,
}

impl Table {
    fn new(len: usize) -> Self {
        Self {
            len: len as u64,
            bytes: Vec::new(),
        }
    }

    /// Returns the index of the new entry.
    fn entry(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> u64 {
        write(&mut self.bytes);
        self.len += 1;
        self.len - 1
    }

    fn write(&self, out: &mut Vec<u8>, existing: &[u8]) {
        put_varint(out, self.len);
        out.extend_from_slice(existing);
        out.extend_from_slice(&self.bytes);
    }
}
