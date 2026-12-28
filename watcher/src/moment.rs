use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use serde_json::Value;

use crate::bundle::Bundle;
use crate::drift::Change;
use crate::launcher::{self, Workload};
use crate::report::Report;
use crate::{gateway, history};

/// A moment in UTC as `YYYY-MM-DDTHH:MM:SS.nnnnnnnnn`, so that moments compare as text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Moment(String);

/// Whether `text` has `pattern`'s shape, `d` standing for any digit.
fn shaped(text: &str, pattern: &str) -> bool {
    text.len() == pattern.len()
        && text.bytes().zip(pattern.bytes()).all(|(c, p)| match p {
            b'd' => c.is_ascii_digit(),
            _ => c == p,
        })
}

/// `text` without its zone, and the zone: `Z`, `±HH:MM` or nothing.
fn zone(text: &str) -> (&str, &str) {
    if let Some(body) = text.strip_suffix(['Z', 'z']) {
        return (body, "Z");
    }
    let split = text.len().checked_sub(6);
    match split.map(|at| text.split_at(at)) {
        Some((body, zone)) if body.contains('T') && shaped(&zone[1..], "dd:dd") => {
            if zone.starts_with(['+', '-']) {
                (body, zone)
            } else {
                (text, "")
            }
        }
        _ => (text, ""),
    }
}

impl std::str::FromStr for Moment {
    type Err = anyhow::Error;

    /// `2026-11-06` (its first second), `2026-11-06T12:00` or `2026-11-06T12:00:00`, with an optional
    /// fraction and `Z` or `+00:00`; other offsets are refused.
    fn from_str(text: &str) -> Result<Self> {
        let (body, zone) = zone(text.trim());
        ensure!(
            matches!(zone, "" | "Z" | "+00:00" | "-00:00"),
            "{text:?}: give the time in UTC"
        );
        let (date, time) = body.split_once(['T', ' ']).unwrap_or((body, "00:00:00"));
        let (clock, fraction) = time.split_once('.').unwrap_or((time, ""));
        let clock = match clock.len() {
            5 => format!("{clock}:00"),
            _ => clock.to_owned(),
        };
        let valid = shaped(date, "dddd-dd-dd")
            && shaped(&clock, "dd:dd:dd")
            && fraction.len() <= 9
            && fraction.bytes().all(|b| b.is_ascii_digit());
        if !valid {
            bail!("{text:?} is not a UTC time like 2026-11-06T12:00:00Z");
        }
        Ok(Self(format!("{date}T{clock}.{fraction:0<9}")))
    }
}

impl Moment {
    /// Seconds since the Unix epoch as a moment.
    pub fn of_unix(secs: u64) -> Self {
        let (year, month, day) = civil(secs);
        let clock = secs % 86_400;
        Self(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000000",
            clock / 3_600,
            clock % 3_600 / 60,
            clock % 60
        ))
    }
}

/// The UTC date of `secs` since the Unix epoch (Hinnant's civil-from-days).
pub fn civil(secs: u64) -> (i64, i64, i64) {
    let days = (secs / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, day)
}

/// The first and last times a launcher log holds, as written, and how many actions.
#[derive(Debug, Serialize)]
pub struct Span {
    pub first: String,
    pub last: String,
    pub actions: usize,
}

/// What one machine's launcher log says about a moment, or about the time between two.
#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Found {
    NoLog,
    /// The moment is before the log's first action, so the log cannot say what ran then.
    BeforeLog,
    /// What the actions up to the moment leave running.
    Running {
        actions: usize,
        workload: Workload,
    },
    /// The actions between the two moments, and how what they leave running differs.
    Changed {
        actions: Vec<String>,
        changes: Vec<Change>,
    },
}

#[derive(Debug, Serialize)]
pub struct Machine {
    pub role: &'static str,
    pub instance_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<Span>,
    #[serde(flatten)]
    pub found: Found,
}

/// A machine's role, instance id and launcher log.
type Logged = (&'static str, String, Option<Vec<Value>>);

/// The machines a saved file holds, with their launcher logs: a direct bundle, or a gateway
/// answer's gateway machine and candidates.
fn read(path: &Path) -> Result<Vec<Logged>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let value: Value =
        serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?;
    let bundles: Vec<(&'static str, Bundle)> = if value.get("candidates").is_some() {
        let (gateway, candidates) = serde_json::from_value::<gateway::Bundle>(value)?.machines()?;
        std::iter::once(("gateway", gateway))
            .chain(candidates.into_iter().map(|c| ("candidate", c)))
            .collect()
    } else {
        vec![("machine", serde_json::from_value(value)?)]
    };
    bundles
        .into_iter()
        .map(|(role, bundle)| {
            let report = Report::parse(&bundle.report)?;
            let actions = report.compose_manager_attestation.map(|m| m.actions);
            Ok((role, report.info.instance_id, actions))
        })
        .collect()
}

fn timestamp(action: &Value) -> &str {
    action
        .get("timestamp")
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// The actions logged up to `moment`, in log order.
fn until<'a>(actions: &'a [Value], moment: &Moment) -> Result<&'a [Value]> {
    let mut end = 0;
    for (i, action) in actions.iter().enumerate() {
        let at: Moment = timestamp(action)
            .parse()
            .with_context(|| format!("action {} of the launcher log", i + 1))?;
        if at > *moment {
            break;
        }
        end = i + 1;
    }
    Ok(&actions[..end])
}

fn span(actions: &[Value]) -> Option<Span> {
    Some(Span {
        first: timestamp(actions.first()?).to_owned(),
        last: timestamp(actions.last()?).to_owned(),
        actions: actions.len(),
    })
}

fn each(path: &Path, found: impl Fn(&[Value]) -> Result<Found>) -> Result<Vec<Machine>> {
    read(path)?
        .into_iter()
        .map(|(role, instance_id, actions)| {
            let Some(actions) = actions else {
                return Ok(Machine {
                    role,
                    instance_id,
                    log: None,
                    found: Found::NoLog,
                });
            };
            Ok(Machine {
                role,
                instance_id,
                log: span(&actions),
                found: found(&actions)?,
            })
        })
        .collect()
}

/// What the actions up to `moment` leave running.
fn found_at(actions: &[Value], moment: &Moment) -> Result<Found> {
    let done = until(actions, moment)?;
    if done.is_empty() {
        return Ok(Found::BeforeLog);
    }
    Ok(Found::Running {
        actions: done.len(),
        workload: launcher::workload(done),
    })
}

/// The actions logged between `from` and `to`, and how what they leave running differs.
fn found_between(actions: &[Value], from: &Moment, to: &Moment) -> Result<Found> {
    let (before, after) = (until(actions, from)?, until(actions, to)?);
    if before.is_empty() {
        return Ok(Found::BeforeLog);
    }
    Ok(Found::Changed {
        actions: after[before.len()..].iter().map(history::named).collect(),
        changes: launcher::changes(&launcher::workload(before), &launcher::workload(after)),
    })
}

/// What each machine's launcher log in a saved file left running at `moment`.
pub fn at(path: &Path, moment: &Moment) -> Result<Vec<Machine>> {
    each(path, |actions| found_at(actions, moment))
}

/// The actions each machine's launcher log in a saved file holds between `from` and `to`, and how
/// what they leave running differs.
pub fn between(path: &Path, from: &Moment, to: &Moment) -> Result<Vec<Machine>> {
    ensure!(from <= to, "--from must not be after --to");
    each(path, |actions| found_between(actions, from, to))
}

/// Tests on a recorded NEAR bundle, built only where the bundle is present (see `build.rs`).
#[cfg(all(test, saved_bundle))]
mod saved;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn moment(text: &str) -> Moment {
        text.parse().unwrap()
    }

    fn up(at: &str, file: &str) -> Value {
        json!({
            "timestamp": at, "action": "compose_up", "file": file, "file_sha256": "a",
            "services": "['web']"
        })
    }

    #[test]
    fn moments_are_utc_times_padded_to_compare_as_text() {
        assert_eq!(moment("2026-11-06").0, "2026-11-06T00:00:00.000000000");
        assert_eq!(
            Moment::of_unix(1_795_696_496),
            moment("2026-11-26T12:34:56Z")
        );
        assert_eq!(
            moment("2026-11-06T12:00Z").0,
            "2026-11-06T12:00:00.000000000"
        );
        assert_eq!(
            moment("2026-09-02T18:25:33.145082059+00:00").0,
            "2026-09-02T18:25:33.145082059"
        );
        assert!(moment("2026-11-06T12:00:00.5") > moment("2026-11-06T12:00:00Z"));
        for refused in ["2026-11-06T12:00:00+01:00", "6 Nov", "2026-11-06T12", ""] {
            assert!(refused.parse::<Moment>().is_err(), "{refused}");
        }
    }

    #[test]
    fn a_log_replays_up_to_a_moment_and_between_two() {
        let log = [
            up("2026-11-06T10:00:00.1+00:00", "a.yaml"),
            up("2026-11-07T10:00:00.2+00:00", "b.yaml"),
            json!({
                "timestamp": "2026-11-08T10:00:00+00:00", "action": "compose_down",
                "file": "b.yaml", "services": "['web']"
            }),
        ];
        let Found::Running { actions, workload } = found_at(&log, &moment("2026-11-07")).unwrap()
        else {
            panic!("not running");
        };
        assert_eq!(actions, 1);
        assert_eq!(workload.deployments[0].file, "a.yaml");
        let before = found_at(&log, &moment("2026-11-05")).unwrap();
        assert!(matches!(before, Found::BeforeLog), "{before:?}");
        let between = found_between(&log, &moment("2026-11-07"), &moment("2026-11-09")).unwrap();
        let Found::Changed { actions, changes } = between else {
            panic!("not changed");
        };
        assert_eq!(
            actions,
            [
                "2026-11-07T10:00:00 compose_up b.yaml [web]",
                "2026-11-08T10:00:00 compose_down b.yaml [web]"
            ]
        );
        assert_eq!(changes, [Change::new("web", "a.yaml a", "not running")]);
        let unreadable = [json!({"timestamp": "yesterday", "action": "compose_up"})];
        assert!(found_at(&unreadable, &moment("2026-11-07")).is_err());
    }
}
