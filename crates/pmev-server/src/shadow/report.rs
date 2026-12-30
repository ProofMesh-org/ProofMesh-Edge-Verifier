use super::comparison::{effective_category, Class, EffectiveCategory};
use super::journal::{has_effective_category, Sql};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

const LISTED_DIVERGENCES: u32 = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tally {
    /// `submission` or `job`.
    pub scope: &'static str,
    /// `pending` while the comparison is open.
    pub class: String,
    pub kind: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveTally {
    pub category: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub lane: String,
    pub request_id: String,
    pub kind: String,
    pub primary: String,
    pub candidate: String,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub tallies: Vec<Tally>,
    pub effective: Vec<EffectiveTally>,
    /// The first ones, oldest first.
    pub divergences: Vec<Divergence>,
    pub lost: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StrictSummary {
    pub total_compared: u64,
    pub effective_same_verdicts: u64,
    pub effective_same_passed: u64,
    pub effective_same_rejected: u64,
    pub common_faults: u64,
    pub single_sided_no_verdict: u64,
    pub different_faults: u64,
    pub job_divergences: u64,
    pub submission_divergences: u64,
    pub divergences: u64,
    pub classified_compared: u64,
    pub missing: u64,
    pub incomplete: u64,
    pub unknown: u64,
    pub coverage_numerator: u64,
    pub coverage_denominator: u64,
    pub coverage_percent: f64,
}

/// A stored category only counts when it agrees with the job class and both
/// verdicts. Old rows without the category stay unknown.
pub(super) fn effective_report_category(
    class: &str,
    stored: Option<&str>,
    primary: Option<&str>,
    candidate: Option<&str>,
) -> &'static str {
    use EffectiveCategory as Category;

    if class == "divergence" {
        return Category::Divergence.as_str();
    }
    if matches!(class, "pending" | "inconclusive") {
        return Category::Incomplete.as_str();
    }
    let (Some(stored), Some(primary), Some(candidate)) = (stored, primary, candidate) else {
        return Category::Unknown.as_str();
    };
    let derived = effective_category(primary, candidate);
    if stored != derived.as_str() {
        return Category::Unknown.as_str();
    }
    match (class, derived) {
        ("match", Category::SamePassed | Category::SameRejected | Category::CommonFault) => {
            derived.as_str()
        }
        ("expected", Category::SingleSidedNoVerdict | Category::DifferentFaults) => {
            derived.as_str()
        }
        _ => Category::Unknown.as_str(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictGateReason {
    Passed,
    Diverged,
    InsufficientCompared,
    InsufficientEffective,
    InsufficientCoverage,
}

impl StrictGateReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Diverged => "diverged",
            Self::InsufficientCompared => "insufficient_compared",
            Self::InsufficientEffective => "insufficient_effective",
            Self::InsufficientCoverage => "insufficient_coverage",
        }
    }

    pub fn exit_code(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Diverged => 1,
            Self::InsufficientCompared => 3,
            Self::InsufficientEffective | Self::InsufficientCoverage => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    Passed,
    Diverged,
    /// Too few verdicts were compared to say anything.
    Insufficient,
}

impl Report {
    /// Read the journal in `state_dir`, also while the relay is running.
    pub fn read(state_dir: &Path) -> Result<Self, rusqlite::Error> {
        let mut conn = Connection::open_with_flags(
            state_dir.join("shadow.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let tx = conn.transaction()?;
        let mut tallies = Vec::new();
        for (scope, table) in [("submission", "submissions"), ("job", "jobs")] {
            let mut rows = tx.prepare(&format!(
                "SELECT coalesce(class, 'pending'), coalesce(kind, ''), count(*)
                 FROM {table} GROUP BY 1, 2 ORDER BY 1, 2"
            ))?;
            let rows = rows.query_map([], |row| {
                Ok(Tally {
                    scope,
                    class: row.get(0)?,
                    kind: row.get(1)?,
                    count: row.get::<_, i64>(2)?.unsigned_abs(),
                })
            })?;
            tallies.extend(rows.collect::<Sql<Vec<_>>>()?);
        }
        let has_effective_category = has_effective_category(&tx)?;
        let category_column = if has_effective_category {
            "effective_category"
        } else {
            "NULL"
        };
        let mut effective_counts = BTreeMap::<&'static str, u64>::new();
        {
            let mut rows = tx.prepare(&format!(
                "SELECT coalesce(class, 'pending'), {category_column}, primary_verdict,
                        candidate_verdict, count(*)
                 FROM jobs GROUP BY 1, 2, 3, 4 ORDER BY 1, 2, 3, 4"
            ))?;
            let grouped = rows.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?.unsigned_abs(),
                ))
            })?;
            for grouped_row in grouped {
                let (class, stored_category, primary, candidate, count) = grouped_row?;
                let category = effective_report_category(
                    &class,
                    stored_category.as_deref(),
                    primary.as_deref(),
                    candidate.as_deref(),
                );
                *effective_counts.entry(category).or_default() += count;
            }
        }
        let effective = effective_counts
            .into_iter()
            .map(|(category, count)| EffectiveTally {
                category: category.to_owned(),
                count,
            })
            .collect();
        let divergences = {
            let mut rows = tx.prepare(
                "SELECT lane, request_id, kind, a, b FROM (
                 SELECT at_ms, lane, request_id, kind,
                     primary_status || ' ' || primary_code AS a,
                     candidate_status || ' ' || candidate_code AS b
                 FROM submissions WHERE class = 'divergence'
                 UNION ALL
                 SELECT at_ms, lane, request_id, kind,
                     coalesce(primary_verdict, '-'), coalesce(candidate_verdict, '-')
                 FROM jobs WHERE class = 'divergence'
             ) ORDER BY at_ms LIMIT ?1",
            )?;
            let divergences = rows
                .query_map([LISTED_DIVERGENCES], |row| {
                    Ok(Divergence {
                        lane: row.get(0)?,
                        request_id: row.get(1)?,
                        kind: row.get(2)?,
                        primary: row.get(3)?,
                        candidate: row.get(4)?,
                    })
                })?
                .collect::<Sql<Vec<_>>>()?;
            divergences
        };
        let lost: i64 = tx.query_row("SELECT count FROM lost", [], |row| row.get(0))?;
        tx.commit()?;
        Ok(Self {
            tallies,
            effective,
            divergences,
            lost: lost.unsigned_abs(),
        })
    }

    pub fn count(&self, scope: &str, class: Class) -> u64 {
        let tallies = self.tallies.iter();
        tallies
            .filter(|tally| tally.scope == scope && tally.class == class.as_str())
            .map(|tally| tally.count)
            .sum()
    }

    /// Jobs for which both verdicts are known.
    pub fn compared(&self) -> u64 {
        self.count("job", Class::Match)
            + self.count("job", Class::Expected)
            + self.count("job", Class::Divergence)
    }

    /// Submissions and jobs without a comparison. They do not fail the gate, but the
    /// operator has to look at them: a run that compared half the traffic proves half.
    pub fn not_compared(&self) -> u64 {
        self.count("submission", Class::Inconclusive)
            + self.count("job", Class::Inconclusive)
            + self.lost
    }

    pub fn gate(&self, minimum: u64) -> Gate {
        if !self.divergences.is_empty() {
            Gate::Diverged
        } else if self.compared() < minimum {
            Gate::Insufficient
        } else {
            Gate::Passed
        }
    }

    fn effective_count(&self, category: &str) -> u64 {
        self.effective
            .iter()
            .filter(|tally| tally.category == category)
            .map(|tally| tally.count)
            .sum()
    }

    pub fn strict_summary(&self) -> StrictSummary {
        let effective_same_passed = self.effective_count(EffectiveCategory::SamePassed.as_str());
        let effective_same_rejected =
            self.effective_count(EffectiveCategory::SameRejected.as_str());
        let common_faults = self.effective_count(EffectiveCategory::CommonFault.as_str());
        let single_sided_no_verdict =
            self.effective_count(EffectiveCategory::SingleSidedNoVerdict.as_str());
        let different_faults = self.effective_count(EffectiveCategory::DifferentFaults.as_str());
        let job_divergences = self.effective_count(EffectiveCategory::Divergence.as_str());
        let submission_divergences = self.count("submission", Class::Divergence);
        let divergences = job_divergences + submission_divergences;
        let incomplete = self.effective_count(EffectiveCategory::Incomplete.as_str());
        let unknown = self.effective_count(EffectiveCategory::Unknown.as_str());
        let effective_same_verdicts = effective_same_passed + effective_same_rejected;
        let classified_compared = effective_same_verdicts
            + common_faults
            + single_sided_no_verdict
            + different_faults
            + job_divergences;
        let coverage_numerator = effective_same_verdicts;
        let coverage_denominator = classified_compared + self.lost + incomplete + unknown;
        let coverage_percent = if coverage_denominator == 0 {
            0.0
        } else {
            coverage_numerator as f64 * 100.0 / coverage_denominator as f64
        };
        StrictSummary {
            total_compared: self.compared(),
            effective_same_verdicts,
            effective_same_passed,
            effective_same_rejected,
            common_faults,
            single_sided_no_verdict,
            different_faults,
            job_divergences,
            submission_divergences,
            divergences,
            classified_compared,
            missing: self.lost,
            incomplete,
            unknown,
            coverage_numerator,
            coverage_denominator,
            coverage_percent,
        }
    }

    pub fn strict_gate(
        &self,
        minimum_compared: u64,
        minimum_effective: u64,
        minimum_coverage_percent: u8,
    ) -> StrictGateReason {
        let summary = self.strict_summary();
        if summary.divergences > 0 {
            StrictGateReason::Diverged
        } else if summary.total_compared < minimum_compared {
            StrictGateReason::InsufficientCompared
        } else if summary.effective_same_verdicts < minimum_effective {
            StrictGateReason::InsufficientEffective
        } else if summary.coverage_percent < f64::from(minimum_coverage_percent) {
            StrictGateReason::InsufficientCoverage
        } else {
            StrictGateReason::Passed
        }
    }
}
