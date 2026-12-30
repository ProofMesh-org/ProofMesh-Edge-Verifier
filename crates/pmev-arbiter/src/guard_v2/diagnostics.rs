use super::{
    AxiomParseError, AxiomReport, GuardRejection, GuardedSource, ALLOWED_AXIOMS,
    MAX_DIAGNOSTIC_BYTES, MAX_SIGNATURES, TEMPLATE_MARKER, VERSION_MARKER,
};

impl GuardedSource {
    /// Map `<stdin>:line:` positions back to the submitted source.
    pub fn remap_diagnostic(&self, diagnostic: &str) -> String {
        let mut out = String::with_capacity(diagnostic.len());
        for chunk in diagnostic.split_inclusive('\n') {
            let shifted = chunk
                .strip_prefix("<stdin>:")
                .and_then(|rest| rest.split_once(':'))
                .and_then(|(line, tail)| Some((line.parse::<usize>().ok()?, tail)))
                .filter(|(line, _)| {
                    line.saturating_sub(self.injected_lines) > self.insert_after_line
                });
            match shifted {
                Some((line, tail)) => {
                    out.push_str(&format!("<stdin>:{}:{tail}", line - self.injected_lines));
                }
                None => out.push_str(chunk),
            }
        }
        out
    }

    /// Judge the output of a compile that exited with code 0. An `Ok` from an edge
    /// node is a claim, not evidence; see the module documentation.
    pub fn audit_success(
        &self,
        diagnostic: &str,
        lean_version: &str,
    ) -> Result<(), GuardRejection> {
        if diagnostic.len() > MAX_DIAGNOSTIC_BYTES {
            return Err(GuardRejection::environment(
                "compiler diagnostics exceed the audit limit",
            ));
        }
        let diagnostic = self.remap_diagnostic(diagnostic);
        let mut versions = diagnostic
            .lines()
            .filter_map(|line| line.strip_prefix(VERSION_MARKER));
        if versions.next() != Some(lean_version) || versions.next().is_some() {
            return Err(GuardRejection::environment(
                "resolved Lean version does not match the pinned verifier baseline",
            ));
        }
        if has_source_error(&diagnostic) {
            return Err(GuardRejection::environment(
                "compiler returned success with source errors",
            ));
        }
        if self.allow_sorry {
            let evidence = format!("\"{TEMPLATE_MARKER}\" : String");
            return if diagnostic.lines().filter(|line| *line == evidence).count() == 1 {
                Ok(())
            } else {
                Err(GuardRejection::environment(
                    "missing or ambiguous Lean template evidence",
                ))
            };
        }
        if diagnostic.lines().any(|line| {
            line.contains("declaration uses 'sorry'") || line.contains("declaration uses `sorry`")
        }) {
            return Err(GuardRejection::proof(&diagnostic));
        }
        let targets: Vec<&str> = self.target_constants.iter().map(String::as_str).collect();
        audit_axiom_reports(&diagnostic, &targets)
    }
}

/// Message part of a `<stdin>:line:column:` diagnostic.
fn positioned_message(line: &str) -> Option<&str> {
    let mut fields = line.strip_prefix("<stdin>:")?.splitn(3, ':');
    let numeric = |field: Option<&str>| {
        field.is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    };
    (numeric(fields.next()) && numeric(fields.next()))
        .then(|| fields.next())
        .flatten()
}

fn has_source_error(diagnostic: &str) -> bool {
    diagnostic.lines().any(|line| {
        positioned_message(line)
            .and_then(|message| message.strip_prefix(" error"))
            .is_some_and(|rest| rest.starts_with([':', '(', ' ']))
    })
}

fn no_axiom_report_name(line: &str) -> Option<&str> {
    line.trim_end()
        .strip_prefix('\'')?
        .strip_suffix("' does not depend on any axioms")
        .filter(|name| !name.is_empty() && !name.contains(char::is_whitespace))
}

fn axiom_report_header(line: &str) -> Option<(&str, &str)> {
    line.trim_end()
        .strip_prefix('\'')?
        .split_once("' depends on axioms:")
        .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
}

/// One whole report. Lean may wrap before the bracket and around any comma, never
/// inside a name.
fn parse_axiom_block<'a>(block: &[&'a str]) -> Option<AxiomReport<'a>> {
    let (&first, wrapped) = block.split_first()?;
    if let Some(name) = no_axiom_report_name(first) {
        return wrapped.is_empty().then_some(AxiomReport {
            name,
            axioms: Vec::new(),
        });
    }
    let (name, initial) = axiom_report_header(first)?;
    let mut pieces = vec![initial.trim()];
    pieces.extend(wrapped.iter().map(|line| line.trim()));
    if pieces[1..].contains(&"") {
        return None;
    }
    if pieces[0].is_empty() {
        pieces.remove(0);
    }
    *pieces.first_mut()? = pieces.first()?.strip_prefix('[')?;
    *pieces.last_mut()? = pieces.last()?.strip_suffix(']')?;
    if pieces.iter().any(|piece| piece.contains(['[', ']'])) {
        return None;
    }
    // Join the lines, then require exactly one name between commas.
    let mut axioms = Vec::new();
    let mut item = None;
    for (idx, piece) in pieces.iter().enumerate() {
        for (nth, part) in piece.split(',').enumerate() {
            if nth > 0 {
                axioms.push(item.take()?);
            }
            for word in part.split_whitespace() {
                if item.replace(word).is_some() {
                    return None;
                }
            }
        }
        if idx + 1 == pieces.len() {
            axioms.push(item.take()?);
        }
    }
    Some(AxiomReport { name, axioms })
}

fn is_tail_warning(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("lake: warning:")
        || line.starts_with("warning:")
        || positioned_message(line).is_some_and(|message| message.starts_with(" warning:"))
}

/// Parse the reports printed by the appended `#print axioms` commands. The version
/// marker must be the last output. Reports are consumed backwards from it in the
/// order of `targets`, and any report left over before them is ambiguous.
pub fn parse_axiom_reports<'a>(
    diagnostic: &'a str,
    targets: &[&str],
) -> Result<Vec<AxiomReport<'a>>, AxiomParseError> {
    use AxiomParseError::{Ambiguous, Malformed};
    if diagnostic.len() > MAX_DIAGNOSTIC_BYTES {
        return Err(Malformed);
    }
    let all: Vec<&str> = diagnostic.lines().collect();
    let mut markers = (0..all.len()).filter(|&idx| all[idx].starts_with(VERSION_MARKER));
    let marker = markers.next().ok_or(Malformed)?;
    if markers.next().is_some() {
        return Err(Ambiguous);
    }
    if all[marker + 1..].iter().any(|line| !line.trim().is_empty()) {
        return Err(Malformed);
    }
    fn trim_blank<'s, 'a>(mut lines: &'s [&'a str]) -> &'s [&'a str] {
        while let Some((last, rest)) = lines.split_last() {
            if !last.trim().is_empty() {
                break;
            }
            lines = rest;
        }
        lines
    }
    let mut lines = trim_blank(&all[..marker]);
    let mut reports = Vec::with_capacity(targets.len().min(MAX_SIGNATURES));
    for expected in targets.iter().rev() {
        while let Some((_, rest)) = lines.split_last().filter(|(last, _)| is_tail_warning(last)) {
            lines = trim_blank(rest);
        }
        let last = lines.last().ok_or(Malformed)?;
        let start = if no_axiom_report_name(last).is_some() {
            lines.len() - 1
        } else {
            lines
                .iter()
                .rposition(|line| axiom_report_header(line).is_some())
                .ok_or(Malformed)?
        };
        let report = parse_axiom_block(&lines[start..])
            .filter(|report| report.name == *expected)
            .ok_or(Malformed)?;
        reports.push(report);
        lines = trim_blank(&lines[..start]);
    }
    if lines
        .iter()
        .any(|line| no_axiom_report_name(line).is_some() || axiom_report_header(line).is_some())
    {
        return Err(Ambiguous);
    }
    reports.reverse();
    Ok(reports)
}

/// Last lines of the compiler output, short enough for an operator message.
fn axiom_fault(reason: &str, diagnostic: &str) -> GuardRejection {
    const TAIL_BYTES: usize = 300;
    const TAIL_LINES: usize = 4;
    let mut lines: Vec<&str> = diagnostic
        .lines()
        .filter(|line| !line.starts_with(VERSION_MARKER))
        .collect();
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    let summary = lines[lines.len().saturating_sub(TAIL_LINES)..].join("\n");
    let mut start = summary.len().saturating_sub(TAIL_BYTES);
    while !summary.is_char_boundary(start) {
        start += 1;
    }
    GuardRejection::environment(&if summary.trim().is_empty() {
        format!("{reason} (empty compiler output)")
    } else {
        format!("{reason}\n{}", &summary[start..])
    })
}

/// Require one report per target, each within [`ALLOWED_AXIOMS`].
pub fn audit_axiom_reports(diagnostic: &str, targets: &[&str]) -> Result<(), GuardRejection> {
    let reports = parse_axiom_reports(diagnostic, targets).map_err(|error| {
        let reason = match error {
            AxiomParseError::Ambiguous => "ambiguous Lean axiom report",
            AxiomParseError::Malformed => "missing Lean axiom report",
        };
        axiom_fault(reason, diagnostic)
    })?;
    if reports
        .iter()
        .flat_map(|report| &report.axioms)
        .all(|axiom| ALLOWED_AXIOMS.contains(axiom))
    {
        Ok(())
    } else {
        Err(GuardRejection::proof(diagnostic))
    }
}
