use super::{Expr, KproofDag, Name};
use std::collections::HashSet;

/// Longest rendering of a name in messages.
const MAX_DISPLAY_BYTES: usize = 200;

impl KproofDag<'_> {
    /// Index of the name with these components, outermost first.
    pub fn find_name(&self, components: &[Name<'_>]) -> Option<u32> {
        let mut parent = 0;
        // Parents precede their children, so one pass is enough.
        let mut rest = components.iter();
        let mut wanted = rest.next();
        for (index, name) in self.names.iter().enumerate() {
            let Some(component) = wanted else { break };
            let hit = match (component, name) {
                (Name::Str(_, a), Name::Str(p, b)) => *p == parent && a == b,
                (Name::Num(_, a), Name::Num(p, b)) => *p == parent && a == b,
                _ => false,
            };
            if hit {
                parent = index as u32;
                wanted = rest.next();
            }
        }
        wanted.is_none().then_some(parent)
    }

    /// Whether the name prints as `dotted`, without escapes. Several names may.
    pub fn prints_as(&self, name: u32, dotted: &str) -> bool {
        let mut rest = dotted;
        let mut index = name;
        loop {
            let (parent, stripped) = match self.names[index as usize] {
                Name::Anonymous => return false,
                Name::Str(parent, text) => (parent, rest.strip_suffix(text)),
                Name::Num(parent, digits) => {
                    let Some(text) = small_nat(digits).map(|value| value.to_string()) else {
                        return false;
                    };
                    (parent, rest.strip_suffix(text.as_str()))
                }
            };
            let Some(stripped) = stripped else {
                return false;
            };
            if parent == 0 {
                return stripped.is_empty();
            }
            let Some(stripped) = stripped.strip_suffix('.') else {
                return false;
            };
            (rest, index) = (stripped, parent);
        }
    }

    /// For messages. Long names lose their beginning.
    pub fn display(&self, name: u32) -> String {
        let mut parts = Vec::new();
        let (mut index, mut bytes) = (name, 0);
        loop {
            let (parent, part) = match self.names[index as usize] {
                Name::Anonymous => break,
                Name::Str(parent, text) => (parent, text.chars().take(64).collect::<String>()),
                Name::Num(parent, digits) => (
                    parent,
                    small_nat(digits).map_or_else(|| "?".into(), |value| value.to_string()),
                ),
            };
            bytes += part.len() + 1;
            if bytes > MAX_DISPLAY_BYTES {
                parts.push("…".into());
                break;
            }
            parts.push(part);
            index = parent;
        }
        parts.reverse();
        parts.join(".")
    }

    /// Names that some expression of the file refers to.
    pub fn referenced_names(&self) -> HashSet<u32> {
        (0..self.exprs.len() as u32)
            .filter_map(|index| match self.expr(index) {
                Expr::Const { name, .. } | Expr::Proj { name, .. } => Some(name),
                _ => None,
            })
            .collect()
    }
}

fn small_nat(digits: &[u8]) -> Option<u64> {
    super::read_varint(digits).map(|(value, _)| value)
}
