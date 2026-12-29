//! A correction: an entry's own evidence reviewed again, and what differs from the entry.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use anyhow::{Result, bail, ensure};
use serde_json::Value;

/// The claims a correction compares; the others say who drafted an entry, when, and its place in the feed.
const COMPARED: [&str; 4] = ["ear_status", "exp", "submods", "sr_scope"];

/// Claims that explain a result. A change in any other is a changed result.
const WORDING: [&str; 2] = ["detail", "not_reviewed"];

/// What the person correcting an entry states; the rest of the reason is worked out from the two entries.
pub struct Mistake {
    /// The mistaken words, exactly as the entry has them.
    pub said: String,
    pub truth: String,
    pub cause: String,
    /// The correction is meant to change a check's result or a status.
    pub changes_result: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    path: Vec<String>,
    was: Option<Value>,
    now: Option<Value>,
}

impl Difference {
    /// Whether a result or a recorded fact changes, not only the words that explain it.
    pub fn result(&self) -> bool {
        !self
            .path
            .last()
            .is_some_and(|p| WORDING.contains(&p.as_str()))
    }

    /// `machine 19aea169 launcher_log_continuous`, without the claim names around it.
    fn place(&self) -> String {
        let named = self.path.iter().enumerate().filter_map(|(i, part)| {
            let within = i.checked_sub(1).map(|i| self.path[i].as_str());
            match (within, part.as_str()) {
                (Some("submods"), label) => Some(machine(label)),
                (_, "submods" | "sr_scope" | "ear_verifier_claims" | "checks" | "detail") => None,
                (Some(_), "status" | "ear_status") => None,
                (None, "ear_status") => Some("the entry's status".into()),
                (_, other) => Some(other.into()),
            }
        });
        named.collect::<Vec<_>>().join(" ")
    }
}

impl fmt::Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.result() { "RESULT" } else { "wording" };
        writeln!(f, "{kind}  {}", self.place())?;
        writeln!(f, "  was  {}", shown(self.was.as_ref()))?;
        write!(f, "  now  {}", shown(self.now.as_ref()))
    }
}

fn shown(value: Option<&Value>) -> String {
    match value {
        None => "absent".into(),
        Some(Value::String(text)) => text.clone(),
        Some(check) if check["status"].is_string() => shown(Some(&check["status"])),
        Some(other) => other.to_string(),
    }
}

/// `machine 19aea169` for the submod label `candidate/19aea169…/48604ae2…`.
fn machine(label: &str) -> String {
    let instance = label.rsplit('/').nth(1).unwrap_or(label);
    format!("machine {}", instance.get(..8).unwrap_or(instance))
}

/// The nonce of each machine's report in an entry.
pub fn nonces(claims: &Value) -> HashSet<&str> {
    submods(claims)
        .filter_map(|(_, m)| m["eat_nonce"].as_str())
        .collect()
}

fn submods(claims: &Value) -> impl Iterator<Item = (&String, &Value)> {
    claims["submods"].as_object().into_iter().flatten()
}

/// Each machine with the nonce and time of the report it was reviewed from.
fn evidence(claims: &Value) -> BTreeMap<&str, (&Value, &Value)> {
    submods(claims)
        .map(|(label, m)| {
            let fetched_at = &m["ear_verifier_claims"]["fetched_at"];
            (label.as_str(), (&m["eat_nonce"], fetched_at))
        })
        .collect()
}

/// The correction's reason in the feed's standard form (what the entry says, what is true, whether a
/// result changes, the cause), with every difference between the entry and `redraft`.
pub fn reason(
    seq: u64,
    original: &Value,
    redraft: &Value,
    mistake: &Mistake,
) -> Result<(String, Vec<Difference>)> {
    let Mistake {
        said,
        truth,
        cause,
        changes_result,
    } = mistake;
    for (name, text) in [("said", said), ("truth", truth), ("cause", cause)] {
        ensure!(!text.trim().is_empty(), "a correction needs --{name}");
    }
    ensure!(
        evidence(original) == evidence(redraft),
        "this is not the evidence of entry {seq}: its machines, nonces or fetch times differ"
    );
    let differences = differences(original, redraft);
    let corrected: Vec<&Difference> = differences
        .iter()
        .filter(|d| shown(d.was.as_ref()).contains(said.as_str()))
        .collect();
    if corrected.is_empty() {
        bail!("entry {seq} does not say \"{said}\" anywhere this review reads differently");
    }
    if let Some(kept) = corrected
        .iter()
        .find(|d| shown(d.now.as_ref()).contains(said.as_str()))
    {
        bail!("the correction still says \"{said}\" of {}", kept.place());
    }
    let changed: Vec<String> = differences
        .iter()
        .filter(|d| d.result())
        .map(|d| {
            let (was, now) = (shown(d.was.as_ref()), shown(d.now.as_ref()));
            format!("{} from {was} to {now}", d.place())
        })
        .collect();
    let results = match (changed.is_empty(), changes_result) {
        (true, false) => "No result or status changes.".to_owned(),
        (false, true) => format!("What changes: {}.", changed.join("; ")),
        (false, false) => bail!(
            "the correction changes a result, which --changes-result must declare: {}",
            changed.join("; ")
        ),
        (true, true) => bail!("--changes-result is given, but no result changes"),
    };
    let machines: BTreeSet<String> = corrected
        .iter()
        .filter(|d| d.path[0] == "submods")
        .map(|d| machine(&d.path[1]))
        .collect();
    let of = match machines.is_empty() {
        true => String::new(),
        false => format!(
            " of {}",
            machines.into_iter().collect::<Vec<_>>().join(" and ")
        ),
    };
    let reason = format!(
        "Entry {seq} says{of} \"{said}\". {} {results} Cause: {}",
        truth.trim(),
        cause.trim()
    );
    Ok((reason, differences))
}

fn differences(original: &Value, redraft: &Value) -> Vec<Difference> {
    let mut found = Vec::new();
    for name in COMPARED {
        compare(
            &mut vec![name.to_owned()],
            original.get(name),
            redraft.get(name),
            &mut found,
        );
    }
    found.retain(|d| d.path != ["sr_scope", "method_next"]);
    found
}

fn compare(
    path: &mut Vec<String>,
    was: Option<&Value>,
    now: Option<&Value>,
    found: &mut Vec<Difference>,
) {
    if was == now {
        return;
    }
    let (Some(before), Some(after)) = (was.and_then(parts), now.and_then(parts)) else {
        found.push(Difference {
            path: path.clone(),
            was: was.cloned(),
            now: now.cloned(),
        });
        return;
    };
    for key in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        path.push(key.clone());
        compare(
            path,
            before.get(key).copied(),
            after.get(key).copied(),
            found,
        );
        path.pop();
    }
}

/// An object's members, or a list of checks by id, a repeated id numbered; none for any other value.
fn parts(value: &Value) -> Option<BTreeMap<String, &Value>> {
    match value {
        Value::Object(members) => Some(members.iter().map(|(k, v)| (k.clone(), v)).collect()),
        Value::Array(items) => {
            let mut named = BTreeMap::new();
            for item in items {
                let id = item.get("id")?.as_str()?;
                let nth = (1..)
                    .map(|n| match n {
                        1 => id.to_owned(),
                        n => format!("{id} ({n})"),
                    })
                    .find(|name| !named.contains_key(name))?;
                named.insert(nth, item);
            }
            (!named.is_empty()).then_some(named)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const SAID: &str = "booted again since entry 66";

    fn entry() -> Value {
        json!({
            "iat": 100, "exp": 900, "ear_status": "warning",
            "ear_verifier_id": { "build": "a" },
            "submods": { "candidate/19aea1693533/48604ae2": {
                "ear_status": "warning", "eat_nonce": "n1",
                "ear_verifier_claims": { "fetched_at": 50, "checks": [
                    { "id": "launcher_log_continuous", "status": "pass", "detail": format!("{SAID}: a new log") },
                    { "id": "gpu", "status": "warn", "detail": "x" },
                    { "id": "gpu", "status": "pass", "detail": "y" }
                ]}
            }},
            "sr_scope": { "host": "h", "not_reviewed": "w" }
        })
    }

    fn checks(claims: &mut Value) -> &mut Value {
        &mut claims["submods"]["candidate/19aea1693533/48604ae2"]["ear_verifier_claims"]["checks"]
    }

    fn redraft() -> Value {
        let mut claims = entry();
        claims["iat"] = 200.into();
        claims["ear_verifier_id"]["build"] = "b".into();
        checks(&mut claims)[0]["detail"] = "extends entry 66's log".into();
        claims
    }

    fn mistake(changes_result: bool) -> Mistake {
        Mistake {
            said: SAID.into(),
            truth: "It did not.".into(),
            cause: "the comparison in 0.4.0, fixed in 0.4.1.".into(),
            changes_result,
        }
    }

    fn refused(claims: &Value, mistake: &Mistake) -> String {
        reason(68, &entry(), claims, mistake)
            .err()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_wording_correction_says_that_no_result_changes() {
        let (text, found) = reason(68, &entry(), &redraft(), &mistake(false)).unwrap();
        assert_eq!(
            text,
            "Entry 68 says of machine 19aea169 \"booted again since entry 66\". It did not. \
             No result or status changes. Cause: the comparison in 0.4.0, fixed in 0.4.1."
        );
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].to_string(),
            "wording  machine 19aea169 launcher_log_continuous\n  was  booted again since entry 66: a new log\n  now  extends entry 66's log"
        );
    }

    #[test]
    fn a_changed_result_is_refused_until_declared_and_then_named() {
        let mut claims = redraft();
        checks(&mut claims)[2]["status"] = "fail".into();
        claims["ear_status"] = "contraindicated".into();
        assert!(refused(&claims, &mistake(false)).contains("--changes-result must declare"));
        let (text, _) = reason(68, &entry(), &claims, &mistake(true)).unwrap();
        assert!(
            text.contains(
                "What changes: the entry's status from warning to contraindicated; machine 19aea169 gpu (2) from pass to fail."
            ),
            "{text}"
        );
        assert!(refused(&redraft(), &mistake(true)).contains("no result changes"));
    }

    #[test]
    fn a_dropped_or_added_check_is_a_changed_result() {
        let mut claims = redraft();
        checks(&mut claims).as_array_mut().unwrap().pop();
        assert!(refused(&claims, &mistake(false)).contains("gpu (2)"));
        assert!(
            refused(&claims, &mistake(false)).contains("to absent"),
            "{}",
            refused(&claims, &mistake(false))
        );
    }

    #[test]
    fn other_evidence_or_words_the_entry_does_not_have_are_refused() {
        let mut other = redraft();
        other["submods"]["candidate/19aea1693533/48604ae2"]["eat_nonce"] = "n2".into();
        assert!(refused(&other, &mistake(false)).contains("not the evidence of entry 68"));
        let mut wrong = mistake(false);
        wrong.said = "was replaced".into();
        assert!(refused(&redraft(), &wrong).contains("does not say"));
        let mut kept = redraft();
        checks(&mut kept)[0]["detail"] = format!("{SAID}, still").into();
        assert!(refused(&kept, &mistake(false)).contains("still says"));
        let mut silent = mistake(false);
        silent.cause = " ".into();
        assert!(refused(&redraft(), &silent).contains("--cause"));
    }
}
