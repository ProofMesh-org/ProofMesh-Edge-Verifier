use super::{
    lexer::{lex, Tok, Token},
    EdgeTask, ForgeError,
};
use serde::{Deserialize, Serialize};
use std::ops::Range;

const MAX_MUTATIONS: usize = 20_000;
const MAX_LOCAL_NAMES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    /// `≤` 与 `<` 等关系互换。
    RelationFlip,
    /// `∧` 与 `∨` 互换。
    ConnectiveFlip,
    /// 自然数常数加一或减一。
    ConstantTweak,
    ArithmeticFlip,
    /// `.1` 与 `.2` 互换。
    ProjectionSwap,
    /// 引用另一个局部假设，通常类型不符。
    HypothesisSwap,
}

impl MutationKind {
    pub const ALL: [Self; 6] = [
        Self::RelationFlip,
        Self::ConnectiveFlip,
        Self::ConstantTweak,
        Self::ArithmeticFlip,
        Self::ProjectionSwap,
        Self::HypothesisSwap,
    ];

    /// 写入 `job_leases.canary_mutation_kind` 的值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RelationFlip => "relation_flip",
            Self::ConnectiveFlip => "connective_flip",
            Self::ConstantTweak => "constant_tweak",
            Self::ArithmeticFlip => "arithmetic_flip",
            Self::ProjectionSwap => "projection_swap",
            Self::HypothesisSwap => "hypothesis_swap",
        }
    }
}

/// 对源码的一处替换。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    pub(super) kind: MutationKind,
    pub(super) span: Range<usize>,
    pub(super) replacement: String,
}

impl Mutation {
    pub fn kind(&self) -> MutationKind {
        self.kind
    }

    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }

    pub fn replacement(&self) -> &str {
        &self.replacement
    }
}

/// 可改动的区间：冻结签名之后的证明体，以及提交者自己的 helpers 段。
/// 其余部分（import、共享前言、依赖、签名）由题面决定，改了就会与同版本的其他任务不符。
fn mutable_regions(
    src: &str,
    tokens: &[Token],
    signatures: &[String],
) -> Option<Vec<Range<usize>>> {
    let [signature] = signatures else {
        return None;
    };
    let is_token = |at: usize| tokens.binary_search_by_key(&at, |t| t.start).is_ok();
    let mut hits = src
        .match_indices(signature.as_str())
        .map(|(at, _)| at)
        .filter(|at| is_token(*at) && src[at + signature.len()..].trim_start().starts_with(":="));
    let sig = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    let after = sig + signature.len();
    let body = after + src[after..].find(":=")? + 2;
    // 组装器把证明体整体缩进，首个顶格的非空行即为页脚。
    let mut end = body;
    for (n, line) in src[body..].split_inclusive('\n').enumerate() {
        if n > 0 && line.starts_with(|c: char| !c.is_whitespace()) {
            break;
        }
        end += line.len();
    }
    const HELPERS: &str = "\nsection ProofMeshHelpers\n";
    let mut regions = Vec::with_capacity(2);
    if let Some(at) = src[..sig].rfind(HELPERS).filter(|at| is_token(at + 1)) {
        regions.push(at + HELPERS.len()..sig);
    }
    regions.push(body..end);
    Some(regions)
}

const NON_OPERANDS: [&str; 24] = [
    "at", "by", "in", "with", "using", "only", "from", "then", "else", "show", "exact", "have",
    "if", "fun", "return", "do", "calc", "let", "intro", "apply", "refine", "simp", "rw", "case",
];

/// 列出全部候选微扰。结果只是候选，未必会让证明失败。
pub fn enumerate_mutations(task: &EdgeTask) -> Result<Vec<Mutation>, ForgeError> {
    task.validate()?;
    let src = task.source.as_str();
    let tokens = lex(src).map_err(ForgeError::Lex)?;
    let regions = mutable_regions(src, &tokens, &task.signatures).ok_or(ForgeError::NoProofBody)?;
    let text = |i: usize| tokens.get(i).map_or("", |t| &src[t.start..t.end]);
    let ends_operand = |i: usize| match tokens[i].kind {
        Tok::Ident => !NON_OPERANDS.contains(&text(i)),
        Tok::Symbol => matches!(text(i), ")" | "]" | "⟩" | "}" | "|" | "‖" | "⌋" | "⌉"),
        _ => true,
    };
    let starts_operand = |i: usize| match tokens.get(i) {
        Some(t) if t.kind == Tok::Symbol => {
            matches!(
                text(i),
                "(" | "[" | "⟨" | "{" | "|" | "‖" | "⌊" | "⌈" | "-" | "↑" | "¬" | "∑" | "∏"
            )
        }
        Some(t) => t.kind != Tok::Ident || !NON_OPERANDS.contains(&text(i)),
        None => false,
    };

    let mut out = Vec::new();
    for region in regions {
        let mut locals: Vec<&str> = Vec::new();
        let first = tokens.partition_point(|t| t.start < region.start);
        for i in first..tokens.len() {
            let token = tokens[i];
            if token.end > region.end || out.len() >= MAX_MUTATIONS {
                break;
            }
            let word = text(i);
            let mut push = |kind, replacement: String| {
                out.push(Mutation {
                    kind,
                    span: token.start..token.end,
                    replacement,
                });
            };
            match token.kind {
                Tok::Symbol if i > first && ends_operand(i - 1) && starts_operand(i + 1) => {
                    use MutationKind::{ArithmeticFlip, ConnectiveFlip, RelationFlip};
                    let swap = match word {
                        "≤" => Some((RelationFlip, "<")),
                        "<" => Some((RelationFlip, "≤")),
                        "≥" => Some((RelationFlip, ">")),
                        ">" => Some((RelationFlip, "≥")),
                        "<=" => Some((RelationFlip, "<")),
                        ">=" => Some((RelationFlip, ">")),
                        "=" => Some((RelationFlip, "≠")),
                        "≠" => Some((RelationFlip, "=")),
                        "∧" => Some((ConnectiveFlip, "∨")),
                        "∨" => Some((ConnectiveFlip, "∧")),
                        "+" => Some((ArithmeticFlip, "*")),
                        "*" | "-" => Some((ArithmeticFlip, "+")),
                        _ => None,
                    };
                    if let Some((kind, to)) = swap {
                        push(kind, to.to_owned());
                    }
                }
                // `set_option maxHeartbeats n` 只影响资源，不改变证明内容。
                Tok::Nat if i < 2 || text(i - 2) != "set_option" => {
                    if let Some(n) = (word.len() <= 18)
                        .then(|| word.parse::<u64>().ok())
                        .flatten()
                    {
                        push(MutationKind::ConstantTweak, (n + 1).to_string());
                        if n > 0 {
                            push(MutationKind::ConstantTweak, (n - 1).to_string());
                        }
                    }
                }
                Tok::Projection => match word {
                    ".1" => push(MutationKind::ProjectionSwap, ".2".to_owned()),
                    ".2" => push(MutationKind::ProjectionSwap, ".1".to_owned()),
                    _ => {}
                },
                Tok::Ident if introduces_local(&tokens, src, i) => {
                    if !locals.contains(&word) && locals.len() < MAX_LOCAL_NAMES {
                        locals.push(word);
                    }
                }
                Tok::Ident if locals.contains(&word) => {
                    for other in locals.iter().rev().filter(|n| **n != word).take(3) {
                        push(MutationKind::HypothesisSwap, (*other).to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

/// `have h`、`intro x y`、`fun x y =>`、`obtain ⟨a, b⟩` 中的被引入名。
fn introduces_local(tokens: &[Token], src: &str, i: usize) -> bool {
    let text = |t: &Token| &src[t.start..t.end];
    let name = text(&tokens[i]);
    if name.contains(['.', '«']) || name == "_" || NON_OPERANDS.contains(&name) || name == "rfl" {
        return false;
    }
    let mut next = tokens[i].start;
    let mut after_with = false;
    for (back, token) in tokens[..i].iter().rev().take(16).enumerate() {
        if src[token.end..next].contains('\n') {
            return false;
        }
        next = token.start;
        match text(token) {
            "have" | "let" | "set" => return back == 0,
            "intro" | "fun" | "rintro" | "obtain" => return true,
            "with" => after_with = true,
            "rcases" => return after_with,
            "⟨" | "⟩" | "," | "|" => {}
            word if token.kind == Tok::Ident && !NON_OPERANDS.contains(&word) => {}
            _ => return false,
        }
    }
    false
}
