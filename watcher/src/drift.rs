use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use dcap_qvl::quote::Quote;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::deploy::{self, Moved};
use crate::events;
use crate::feed::{Boot, Current, Reviewed};
use crate::fetch::{self, Coverage};
use crate::gate::connect;
use crate::gateway;
use crate::history::{self, Outcome, Previous};
use crate::launcher::{self, MANAGER, Workload};
use crate::report::Report;
use crate::verdict::Status;

const COMPOSE: &str = "compose hash";
const OS_IMAGE: &str = "OS image hash";
const MRTD: &str = "MRTD (firmware)";
const RTMR0: &str = "RTMR0 (virtual hardware)";
const RTMR1: &str = "RTMR1 (kernel)";
const RTMR2: &str = "RTMR2 (kernel command line, initrd)";
const RTMR3: &str = "RTMR3 (application and runtime events)";
/// Measurements the OS image determines, so a new image explains them.
const FROM_IMAGE: [&str; 4] = [MRTD, RTMR0, RTMR1, RTMR2];
const LAUNCHER_LOG: &str = "launcher log";
const LAUNCHER_HISTORY: &str = "launcher log history";
const TLS_KEY: &str = "TLS key";
const EVIDENCE: &str = "evidence";
const QUOTED: [&str; 5] = [MRTD, RTMR0, RTMR1, RTMR2, RTMR3];
const DEFINITIONS: &str = "service definitions";
const NEW_WORKLOAD: &str = "new workload";
const RESTARTED: &str = "restarted, definition unchanged";

/// One thing that differs from the verdict: what it is, as reviewed, and as reached now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    pub what: String,
    pub reviewed: String,
    pub now: String,
}

impl Change {
    pub fn new(
        what: impl Into<String>,
        reviewed: impl Into<String>,
        now: impl Into<String>,
    ) -> Self {
        Self {
            what: what.into(),
            reviewed: reviewed.into(),
            now: now.into(),
        }
    }
}

/// One machine as a fresh fetch found it, against its host's current verdict.
#[derive(Debug, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Seen {
    /// Runs the workload and boot measurements the verdict recorded.
    Unchanged { scope: String },
    /// Runs another workload, or booted another compose, image or measurement, so the verdict no
    /// longer describes what serves requests. `means` says what that amounts to, in words.
    Changed {
        scope: String,
        means: Vec<String>,
        changes: Vec<Change>,
    },
    /// The verdict predates workload and boot records: nothing to compare.
    Unrecorded { scope: String },
    /// Reached, not in the verdict, but booted as the reviewed machine `of` did: the same compose,
    /// OS image, firmware and kernel, and the same workload; only RTMR3, which holds the instance id,
    /// differs.
    Replica {
        role: String,
        instance_id: String,
        of: String,
    },
    /// Reached, but not in the verdict; `role` is `gateway`, `candidate` or `machine`. `admitted`
    /// when a client holding the verdict's keys may still reach it: any machine of a gateway route,
    /// whose instances share the gateway's TLS key, or one attesting a TLS key the verdict accepts.
    NotReviewed {
        role: String,
        instance_id: String,
        admitted: bool,
    },
    /// Reviewed, but not reached by this fetch.
    NotReached { scope: String },
}

/// What a fresh fetch found for one host's current verdict.
#[derive(Debug, Serialize)]
pub struct Drift {
    pub host: String,
    pub seq: u64,
    /// Unix seconds when the fetch ran.
    pub at: u64,
    pub machines: Vec<Seen>,
    /// The instance ids of every machine reached.
    pub reached: Vec<String>,
    /// The instance ids of the reviewed machines reached that changed.
    pub changed_instances: Vec<String>,
    /// Why launcher logs were not compared with the entry's, when they could not be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logs: Option<String>,
}

/// A saved `drift` output, as `fetch` and `draft` read it back.
#[derive(Debug, Deserialize)]
pub struct Saved {
    pub host: String,
    pub at: u64,
    pub reached: Vec<String>,
    pub changed_instances: Vec<String>,
}

pub fn read(path: &Path) -> Result<Vec<Saved>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not drift output", path.display()))
}

impl Drift {
    /// Each changed machine's scope and what its change means.
    pub fn changed(&self) -> impl Iterator<Item = (&str, &[String])> {
        self.machines.iter().filter_map(|m| match m {
            Seen::Changed { scope, means, .. } => Some((scope.as_str(), means.as_slice())),
            _ => None,
        })
    }

    /// How many machines a client may reach that no verdict covers.
    fn uncovered(&self) -> usize {
        self.machines
            .iter()
            .filter(|m| matches!(m, Seen::NotReviewed { admitted: true, .. }))
            .count()
    }
}

/// Why a new review is due, if one is: reviewed machines that changed, and machines the gate admits
/// that no verdict covers, as after a gateway is redeployed on new instances.
pub fn due(drifts: &[Drift]) -> Option<String> {
    let (changed, uncovered) = drifts.iter().fold((0, 0), |(changed, uncovered), d| {
        (changed + d.changed().count(), uncovered + d.uncovered())
    });
    let changed = match changed {
        0 => None,
        1 => Some("1 reviewed machine changed since its verdict".to_owned()),
        n => Some(format!("{n} reviewed machines changed since their verdict")),
    };
    let uncovered = match uncovered {
        0 => None,
        1 => Some("1 machine the gate admits is in no verdict".to_owned()),
        n => Some(format!("{n} machines the gate admits are in no verdict")),
    };
    let reasons: Vec<String> = changed.into_iter().chain(uncovered).collect();
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

/// Whether a client holding `current`'s keys may reach `now`, which the verdict does not cover.
fn admitted(current: &Current, now: &Observed) -> bool {
    now.role != "machine"
        || now
            .tls_key
            .as_ref()
            .is_some_and(|key| current.tls_keys.iter().any(|k| k.eq_ignore_ascii_case(key)))
}

/// A machine reached now: its instance id, the workload its launcher log leaves running, and what
/// it booted, read from its quote without verifying it.
#[derive(Debug)]
pub struct Observed {
    pub role: &'static str,
    pub instance_id: String,
    pub workload: Option<Workload>,
    pub boot: Boot,
    /// Every value RTMR3 held since the boot, the quoted one last.
    pub rtmr3: Vec<String>,
    /// The launcher log as served, for comparing with the current entry's.
    pub actions: Option<Vec<serde_json::Value>>,
    /// SHA-256 of the TLS key the report attests.
    pub tls_key: Option<String>,
    /// The deployment files its launcher log leaves running, as fetched now.
    pub files: Vec<deploy::File>,
    /// Unix seconds when the report was read.
    pub fetched_at: u64,
    /// The report carries `dstack_attestation`, so its boot measurements were not read: the
    /// envelope's platform and launch measurement when it reads, else the field's name.
    pub sdk_only: Option<String>,
}

impl Observed {
    pub fn read(role: &'static str, report: Report, files: Vec<deploy::File>) -> Result<Self> {
        let boot = boot(&report)?;
        let rtmr3 = quoted_rtmr3(&boot)
            .map(|quoted| events::held(report.events(), &quoted))
            .unwrap_or_default();
        let evidence = report.sdk_only().then(|| sdk_only(&report));
        let actions = report.compose_manager_attestation.map(|m| m.actions);
        Ok(Self {
            role,
            sdk_only: evidence,
            files,
            workload: actions.as_deref().map(launcher::workload),
            instance_id: report.info.instance_id,
            boot,
            rtmr3,
            actions,
            tls_key: report
                .tls_cert_fingerprint
                .as_deref()
                .map(str::to_ascii_lowercase),
            fetched_at: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        })
    }

    /// How this machine's launcher log stands against the current entry's.
    fn log(&self, previous: &Previous) -> Outcome {
        history::compare(
            previous,
            &self.instance_id,
            &self.rtmr3,
            self.actions.as_deref(),
            self.fetched_at,
        )
    }
}

/// The field's name, with the envelope's platform and launch measurement when it reads.
fn sdk_only(report: &Report) -> String {
    match crate::report::evidence(report.dstack_attestation.as_ref()) {
        Some(Ok(e)) => format!("dstack_attestation: {}", e.label()),
        _ => "dstack_attestation".to_owned(),
    }
}

/// Another TLS key on a reviewed instance; a key the verdict or the report does not record is not compared.
fn tls_change(reviewed: Option<&str>, now: Option<&str>) -> Option<Change> {
    let (reviewed, now) = (reviewed?, now?);
    (!reviewed.eq_ignore_ascii_case(now)).then(|| Change::new(TLS_KEY, reviewed, now))
}

/// A launcher log that lost or rewrote earlier actions on the same boot other than by ageing out,
/// as a change.
fn log_change(outcome: &Outcome) -> Option<Change> {
    let Outcome::Differs { seq, total, losses } = outcome else {
        return None;
    };
    (losses.status() != Status::Pass).then(|| {
        Change::new(
            LAUNCHER_HISTORY,
            format!("{total} actions in entry {seq}'s evidence"),
            losses.counted(),
        )
    })
}

fn quoted_rtmr3(boot: &Boot) -> Option<[u8; 48]> {
    hex::decode(&boot.rtmr.as_ref()?[3]).ok()?.try_into().ok()
}

pub fn boot(report: &Report) -> Result<Boot> {
    let quote = if report.sdk_only() {
        None
    } else {
        let bytes = hex::decode(&report.intel_quote).context("intel_quote is not hex")?;
        Some(Quote::parse(&bytes).context("intel_quote does not parse")?)
    };
    let td = quote.as_ref().and_then(|q| q.report.as_td10());
    Ok(Boot {
        compose_hash: Some(hex::encode(Sha256::digest(
            report.info.tcb_info.app_compose.as_bytes(),
        ))),
        os_image_hash: Some(hex::encode(report.vm_config()?.os_image_hash)),
        mrtd: td.map(|t| hex::encode(t.mr_td)),
        rtmr: td.map(|t| [t.rt_mr0, t.rt_mr1, t.rt_mr2, t.rt_mr3].map(hex::encode)),
    })
}

/// The machines serving `current`'s host now: the gateway machine and the candidates of one
/// gateway answer for a route, a sweep of reports for a host reached directly.
/// Each machine's running deployment files are fetched at their logged commits, to compare
/// definitions with the reviewed ones.
pub async fn observe(current: &Current, coverage: Coverage) -> Result<Vec<Observed>> {
    let reports: Vec<(&'static str, Report)> = match connect(&current.host) {
        (_, Some(model)) => gateway::machines(model)
            .await?
            .into_iter()
            .enumerate()
            .map(|(i, r)| (if i == 0 { "gateway" } else { "candidate" }, r))
            .collect(),
        (host, None) => fetch::reports(host, coverage)
            .await?
            .into_iter()
            .map(|r| ("machine", r))
            .collect(),
    };
    let client = fetch::client()?;
    let mut observed = Vec::with_capacity(reports.len());
    for (role, report) in reports {
        let files = deploy::fetch(&client, &report).await;
        observed.push(Observed::read(role, report, files)?);
    }
    Ok(observed)
}

/// Each recorded boot value `now` does not match; a value the verdict did not record is not compared.
fn boot_changes(before: &Boot, now: &Boot) -> Vec<Change> {
    let rtmr = |b: &Boot, i: usize| b.rtmr.as_ref().map(|r| r[i].clone());
    let values = [
        (
            COMPOSE,
            before.compose_hash.clone(),
            now.compose_hash.clone(),
        ),
        (
            OS_IMAGE,
            before.os_image_hash.clone(),
            now.os_image_hash.clone(),
        ),
        (MRTD, before.mrtd.clone(), now.mrtd.clone()),
        (RTMR0, rtmr(before, 0), rtmr(now, 0)),
        (RTMR1, rtmr(before, 1), rtmr(now, 1)),
        (RTMR2, rtmr(before, 2), rtmr(now, 2)),
        (RTMR3, rtmr(before, 3), rtmr(now, 3)),
    ];
    values
        .into_iter()
        .filter_map(|(what, before, now)| {
            let before = before?;
            let now = now.unwrap_or_else(|| "nothing".into());
            (before != now).then(|| Change::new(what, before, now))
        })
        .collect()
}

fn workload_changes(before: Option<&Workload>, now: Option<&Workload>) -> Vec<Change> {
    match (before, now) {
        (None, _) => Vec::new(),
        (Some(_), None) => vec![Change::new(LAUNCHER_LOG, "present", "absent")],
        (Some(before), Some(now)) => launcher::changes(before, now),
    }
}

/// What the changes amount to, in words: a new OS image explains the firmware, kernel and boot
/// measurements it determines, and RTMR3 alone means a restart or new runtime events.
fn meaning(changes: &[Change]) -> Vec<String> {
    let new_image = changes.iter().any(|c| c.what == OS_IMAGE);
    let sdk_only = changes.iter().any(|c| c.what == EVIDENCE);
    let means = changes.iter().filter_map(|c| match c.what.as_str() {
        COMPOSE => Some("new compose"),
        OS_IMAGE => Some("new OS image"),
        EVIDENCE => Some(
            "the report carries dstack_attestation, which only NEAR's SDK verifies: its boot measurements are not compared",
        ),
        what if QUOTED.contains(&what) && sdk_only => None,
        what if FROM_IMAGE.contains(&what) && new_image => None,
        MRTD => Some("new firmware"),
        RTMR0 => Some("new virtual hardware or firmware configuration"),
        RTMR1 => Some("new kernel"),
        RTMR2 => Some("new kernel command line or initrd"),
        RTMR3 if changes.len() == 1 => {
            Some("restarted, or new runtime events: compose, image and boot chain unchanged")
        }
        RTMR3 => None,
        LAUNCHER_LOG => Some("the report carries no launcher log"),
        LAUNCHER_HISTORY => Some("the launcher log lost earlier actions of this boot"),
        TLS_KEY => Some("new TLS key: a gate holding this verdict refuses the machine"),
        MANAGER => Some("new compose-manager"),
        DEFINITIONS => None,
        _ => Some(NEW_WORKLOAD),
    });
    let mut out: Vec<String> = Vec::new();
    for m in means {
        if !out.iter().any(|o| o == m) {
            out.push(m.to_owned());
        }
    }
    out
}

fn role(scope: &str) -> &str {
    match scope.split('/').next() {
        Some(role @ ("gateway" | "candidate")) => role,
        _ => "machine",
    }
}

/// The scope of a reviewed machine of the same role that `now` boots exactly like, but for RTMR3.
fn replica_of<'a>(machines: &'a [Reviewed], now: &Observed) -> Option<&'a str> {
    machines
        .iter()
        .filter(|m| role(&m.scope) == now.role && m.boot.compose_hash.is_some())
        .find(|m| {
            boot_changes(&m.boot, &now.boot)
                .iter()
                .all(|c| c.what == RTMR3)
                && workload_changes(m.workload.as_ref(), now.workload.as_ref()).is_empty()
        })
        .map(|m| m.scope.as_str())
}

/// How the services the launcher log moved compare with their reviewed definitions, when both logs
/// and their deployment files are at hand.
fn definitions(
    reviewed: Option<(&[serde_json::Value], &[deploy::File])>,
    now: &Observed,
) -> Option<Result<BTreeMap<String, Moved>>> {
    Some(deploy::moved(
        reviewed?,
        (now.actions.as_deref()?, now.files.as_slice()),
    ))
}

fn restarted_only(compared: &Result<BTreeMap<String, Moved>>) -> bool {
    compared
        .as_ref()
        .is_ok_and(|m| !m.is_empty() && m.values().all(|s| *s == Moved::Unchanged))
}

fn definitions_change(compared: &Result<BTreeMap<String, Moved>>) -> Option<Change> {
    let moved = match compared {
        Err(e) => {
            let now = format!("not compared: {e:#}");
            return Some(Change::new(DEFINITIONS, "the reviewed files", now));
        }
        Ok(m) if m.is_empty() => return None,
        Ok(m) => m,
    };
    let mut groups: [(&str, Vec<String>); 4] = [
        ("unchanged", Vec::new()),
        ("changed", Vec::new()),
        ("started", Vec::new()),
        ("stopped", Vec::new()),
    ];
    for (name, state) in moved {
        let (i, entry) = match state {
            Moved::Unchanged => (0, name.clone()),
            Moved::Changed(keys) => (1, format!("{name} ({})", keys.join(", "))),
            Moved::Started => (2, name.clone()),
            Moved::Stopped => (3, name.clone()),
        };
        groups[i].1.push(entry);
    }
    let now = groups
        .iter()
        .filter(|(_, names)| !names.is_empty())
        .map(|(label, names)| format!("{label}: {}", names.join(", ")))
        .collect::<Vec<_>>()
        .join("; ");
    Some(Change::new(DEFINITIONS, "the reviewed files", now))
}

fn seen(reviewed: &Reviewed, now: &Observed, previous: &Previous) -> Seen {
    let scope = reviewed.scope.clone();
    if reviewed.workload.is_none() && reviewed.boot.is_empty() {
        return Seen::Unrecorded { scope };
    }
    let mut changes = boot_changes(&reviewed.boot, &now.boot);
    let workload = workload_changes(reviewed.workload.as_ref(), now.workload.as_ref());
    let compared = (!workload.is_empty())
        .then(|| definitions(previous.reviewed(&now.instance_id), now))
        .flatten();
    changes.extend(workload);
    changes.extend(compared.as_ref().and_then(definitions_change));
    changes.extend(log_change(&now.log(previous)));
    changes.extend(tls_change(
        reviewed.tls_key.as_deref(),
        now.tls_key.as_deref(),
    ));
    if let Some(evidence) = &now.sdk_only {
        changes.push(Change::new(EVIDENCE, "intel_quote", evidence));
    }
    if changes.is_empty() {
        return Seen::Unchanged { scope };
    }
    let mut means = meaning(&changes);
    if compared.as_ref().is_some_and(restarted_only) {
        means
            .iter_mut()
            .filter(|m| *m == NEW_WORKLOAD)
            .for_each(|m| *m = RESTARTED.to_owned());
    }
    Seen::Changed {
        scope,
        means,
        changes,
    }
}

/// Matches the machines reached at `at` with the ones the verdict reviewed, by instance id, and
/// compares each one's launcher log with its log in `previous`, the verdict's evidence.
pub fn compare(current: &Current, observed: &[Observed], at: u64, previous: &Previous) -> Drift {
    let reviewed: HashMap<&str, &Reviewed> = current
        .machines
        .iter()
        .filter_map(|m| m.instance_id.as_deref().map(|id| (id, m)))
        .collect();
    let mut machines = Vec::with_capacity(observed.len() + current.machines.len());
    let mut reached = Vec::with_capacity(observed.len());
    let mut changed_instances = Vec::new();
    for o in observed {
        let state = match reviewed.get(o.instance_id.as_str()) {
            Some(m) => seen(m, o, previous),
            None => replica_of(&current.machines, o).map_or_else(
                || Seen::NotReviewed {
                    role: o.role.to_owned(),
                    instance_id: o.instance_id.clone(),
                    admitted: admitted(current, o),
                },
                |of| Seen::Replica {
                    role: o.role.to_owned(),
                    instance_id: o.instance_id.clone(),
                    of: of.to_owned(),
                },
            ),
        };
        if matches!(state, Seen::Changed { .. }) {
            changed_instances.push(o.instance_id.clone());
        }
        reached.push(o.instance_id.clone());
        machines.push(state);
    }
    let found: HashSet<&str> = reached.iter().map(String::as_str).collect();
    let missed = current
        .machines
        .iter()
        .filter(|m| {
            m.instance_id
                .as_deref()
                .is_none_or(|id| !found.contains(id))
        })
        .map(|m| Seen::NotReached {
            scope: m.scope.clone(),
        });
    machines.extend(missed);
    let logs = match previous {
        Previous::Unavailable { seq, why } => Some(format!(
            "launcher logs not compared: entry {seq}'s evidence could not be read ({why})"
        )),
        _ => None,
    };
    Drift {
        host: current.host.clone(),
        seq: current.seq,
        at,
        machines,
        reached,
        changed_instances,
        logs,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::verdict::Tier;

    fn workload(sha: &str) -> Workload {
        launcher::workload(&[json!({
            "action": "compose_up", "file": "glm.yaml", "file_sha256": sha, "services": "['r1']"
        })])
    }

    fn booted(compose: &str, rtmr3: &str) -> Boot {
        Boot {
            compose_hash: Some(compose.into()),
            os_image_hash: Some("os".into()),
            mrtd: Some("td".into()),
            rtmr: Some(["r0", "r1", "r2", rtmr3].map(str::to_owned)),
        }
    }

    fn reviewed(scope: &str, id: &str, workload: Option<Workload>) -> Reviewed {
        Reviewed {
            scope: scope.into(),
            instance_id: Some(id.into()),
            workload,
            boot: Boot::default(),
            tls_key: None,
        }
    }

    fn observed(id: &str, workload: Option<Workload>) -> Observed {
        Observed {
            role: "machine",
            instance_id: id.into(),
            workload,
            boot: booted("c1", "a"),
            rtmr3: vec!["a".into()],
            actions: None,
            tls_key: None,
            files: Vec::new(),
            fetched_at: 0,
            sdk_only: None,
        }
    }

    fn deployed(content: &str) -> (serde_json::Value, deploy::File) {
        let sha = hex::encode(Sha256::digest(content.as_bytes()));
        let commit = "c".repeat(40);
        let action = json!({
            "action": "compose_up", "file": "glm.yaml", "file_sha256": sha, "commit": commit,
            "services": "['r1']"
        });
        let file = deploy::File {
            file: "glm.yaml".into(),
            commit,
            sha256: sha,
            content: Some(content.into()),
            error: None,
            merged: None,
        };
        (action, file)
    }

    #[test]
    fn a_restart_with_the_same_definition_is_told_apart_from_a_change() {
        let (first, file) = deployed("services:\n  r1:\n    image: e@sha256:aa\n");
        let before = vec![first];
        let earlier =
            history::Earlier::sample(3, "gpu", "a", &before).with_files("gpu", vec![file]);
        let previous = Previous::Read(earlier);
        let machine = reviewed("near/gpu", "gpu", Some(launcher::workload(&before)));
        let seen_with = |content: &str, fetched: bool| {
            let (action, file) = deployed(content);
            let actions = [before.clone(), vec![action]].concat();
            let mut now = observed("gpu", Some(launcher::workload(&actions)));
            now.actions = Some(actions);
            now.files = if fetched { vec![file] } else { Vec::new() };
            match seen(&machine, &now, &previous) {
                Seen::Changed { means, changes, .. } => {
                    (means, changes.last().unwrap().now.clone())
                }
                other => panic!("{other:?}"),
            }
        };
        let restarted = seen_with("# moved\nservices:\n  r1:\n    image: e@sha256:aa\n", true);
        assert_eq!(
            restarted,
            (vec![RESTARTED.to_owned()], "unchanged: r1".to_owned())
        );
        let changed = seen_with("services:\n  r1:\n    image: e@sha256:bb\n", true);
        assert_eq!(
            changed,
            (
                vec![NEW_WORKLOAD.to_owned()],
                "changed: r1 (image)".to_owned()
            )
        );
        let (means, now) = seen_with("services:\n  r1:\n    image: e@sha256:cc\n", false);
        assert_eq!(means, [NEW_WORKLOAD]);
        assert!(
            now.starts_with("not compared: now: no copy of glm.yaml"),
            "{now}"
        );
    }

    fn current(machines: Vec<Reviewed>) -> Current {
        Current {
            host: "model.example".into(),
            seq: 3,
            method: 1,
            status: Tier::Warning,
            exp: 0,
            expired: false,
            corrected_by: None,
            correction: None,
            tls_keys: Vec::new(),
            model_keys: Vec::new(),
            open: Vec::new(),
            machines,
            ended: None,
            neighbours: Vec::new(),
        }
    }

    #[test]
    fn each_machine_is_matched_by_instance() {
        let verdict = current(vec![
            reviewed("a", "i1", Some(workload("s1"))),
            reviewed("b", "i2", Some(workload("s1"))),
            reviewed("c", "i3", Some(workload("s1"))),
            reviewed("old", "i4", None),
            reviewed("gateway/g1/aa", "g1", None),
            reviewed("older", "i5", None),
        ]);
        let observed = [
            observed("i1", Some(workload("s1"))),
            observed("i2", Some(workload("s2"))),
            observed("i4", Some(workload("s2"))),
            observed("i9", Some(workload("s1"))),
        ];
        let drift = compare(&verdict, &observed, 9, &Previous::None);
        assert_eq!(
            drift.machines,
            vec![
                Seen::Unchanged { scope: "a".into() },
                Seen::Changed {
                    scope: "b".into(),
                    means: vec!["new workload".into()],
                    changes: vec![Change::new("r1", "glm.yaml s1", "glm.yaml s2")],
                },
                Seen::Unrecorded {
                    scope: "old".into()
                },
                Seen::NotReviewed {
                    role: "machine".into(),
                    instance_id: "i9".into(),
                    admitted: false,
                },
                Seen::NotReached { scope: "c".into() },
                Seen::NotReached {
                    scope: "gateway/g1/aa".into()
                },
                Seen::NotReached {
                    scope: "older".into()
                },
            ]
        );
        assert_eq!(
            drift.changed().map(|(scope, _)| scope).collect::<Vec<_>>(),
            ["b"]
        );
        assert_eq!(drift.reached, ["i1", "i2", "i4", "i9"]);
        assert_eq!(drift.changed_instances, ["i2"]);
    }

    #[test]
    fn dstack_attestation_is_a_change_its_measurements_unread() {
        let mut report: serde_json::Value =
            serde_json::from_str(&crate::bundle::sample("i1", "aa", 0).report).unwrap();
        report["dstack_attestation"] = "0a1b".into();
        let report = Report::parse(&report.to_string()).unwrap();
        let now = Observed::read("machine", report, Vec::new()).unwrap();
        assert_eq!(
            (now.boot.mrtd.as_ref(), now.sdk_only.as_deref()),
            (None, Some("dstack_attestation"))
        );
        let mut machine = reviewed("a", "i1", None);
        machine.boot = Boot {
            mrtd: Some("td".into()),
            rtmr: booted("c1", "a").rtmr,
            ..now.boot.clone()
        };
        let drift = compare(&current(vec![machine]), &[now], 9, &Previous::None);
        let Seen::Changed { means, changes, .. } = &drift.machines[0] else {
            panic!("{:?}", drift.machines);
        };
        assert!(changes.contains(&Change::new(EVIDENCE, "intel_quote", "dstack_attestation")));
        assert_eq!(means.len(), 1, "{means:?}");
        assert!(means[0].starts_with("the report carries dstack_attestation"));
        assert_eq!(drift.changed_instances, ["i1"]);
    }

    #[test]
    fn an_envelope_that_reads_names_its_platform_in_the_change() {
        let mut report: serde_json::Value =
            serde_json::from_str(&crate::bundle::sample("i1", "aa", 0).report).unwrap();
        report["dstack_attestation"] = include_str!("../tests/fixtures/snp/envelope.hex")
            .trim()
            .into();
        let now = Observed::read(
            "machine",
            Report::parse(&report.to_string()).unwrap(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            now.sdk_only.as_deref(),
            Some("dstack_attestation: AMD SEV-SNP, launch measurement 88eb78db63abd0a1…")
        );
    }

    #[test]
    fn a_lost_launcher_log_is_a_change() {
        let verdict = current(vec![reviewed("a", "i1", Some(workload("s1")))]);
        let drift = compare(&verdict, &[observed("i1", None)], 9, &Previous::None);
        assert_eq!(
            drift.changed().collect::<Vec<_>>(),
            [("a", &["the report carries no launcher log".to_owned()][..])]
        );
    }

    #[test]
    fn a_new_compose_with_the_same_workload_is_a_change() {
        let mut machine = reviewed("a", "i1", Some(workload("s1")));
        machine.boot = booted("c0", "a");
        let drift = compare(
            &current(vec![machine]),
            &[observed("i1", Some(workload("s1")))],
            9,
            &Previous::None,
        );
        assert_eq!(
            drift.machines,
            [Seen::Changed {
                scope: "a".into(),
                means: vec!["new compose".into()],
                changes: vec![Change::new(COMPOSE, "c0", "c1")],
            }]
        );
    }

    #[test]
    fn a_reboot_is_a_change_even_without_a_launcher() {
        let mut machine = reviewed("a", "i1", None);
        machine.boot = booted("c1", "b");
        let drift = compare(
            &current(vec![machine]),
            &[observed("i1", None)],
            9,
            &Previous::None,
        );
        assert_eq!(
            drift.changed().collect::<Vec<_>>(),
            [(
                "a",
                &[
                    "restarted, or new runtime events: compose, image and boot chain unchanged"
                        .to_owned()
                ][..]
            )]
        );
    }

    #[test]
    fn a_new_os_image_explains_its_measurements() {
        let mut machine = reviewed("a", "i1", None);
        machine.boot = Boot {
            os_image_hash: Some("os0".into()),
            mrtd: Some("td0".into()),
            ..booted("c1", "b")
        };
        let drift = compare(
            &current(vec![machine]),
            &[observed("i1", None)],
            9,
            &Previous::None,
        );
        let Seen::Changed { means, changes, .. } = &drift.machines[0] else {
            panic!("{:?}", drift.machines);
        };
        assert_eq!(means, &["new OS image"]);
        let what: Vec<&str> = changes.iter().map(|c| c.what.as_str()).collect();
        assert_eq!(what, [OS_IMAGE, MRTD, RTMR3]);
    }

    #[test]
    fn another_instance_booted_alike_is_a_replica() {
        let mut gateway = reviewed("gateway/g1/aa", "g1", None);
        gateway.boot = booted("c1", "x");
        let mut other = observed("g2", None);
        other.role = "gateway";
        let mut moved = observed("g3", None);
        moved.role = "gateway";
        moved.boot.compose_hash = Some("c2".into());
        let drift = compare(&current(vec![gateway]), &[other, moved], 9, &Previous::None);
        assert_eq!(
            drift.machines[..2],
            [
                Seen::Replica {
                    role: "gateway".into(),
                    instance_id: "g2".into(),
                    of: "gateway/g1/aa".into(),
                },
                Seen::NotReviewed {
                    role: "gateway".into(),
                    instance_id: "g3".into(),
                    admitted: true,
                },
            ]
        );
    }

    #[test]
    fn a_redeployed_gateway_needs_a_review_and_a_replica_does_not() {
        let mut gateway = reviewed("gateway/g1/aa", "g1", None);
        gateway.boot = booted("c1", "x");
        let verdict = current(vec![gateway]);
        let reached = |compose: &str| {
            let mut now = observed("g2", None);
            now.role = "gateway";
            now.boot = booted(compose, "y");
            due(&[compare(&verdict, &[now], 9, &Previous::None)])
        };
        assert_eq!(reached("c1"), None);
        assert_eq!(
            reached("c2").as_deref(),
            Some("1 machine the gate admits is in no verdict")
        );
    }

    #[test]
    fn a_new_direct_machine_needs_a_review_only_on_a_key_the_verdict_accepts() {
        let mut verdict = current(vec![reviewed("a", "i1", None)]);
        verdict.tls_keys = vec!["aa".into()];
        let on_key = |key: Option<&str>| {
            let mut now = observed("i2", None);
            now.tls_key = key.map(str::to_owned);
            due(&[compare(&verdict, &[now], 9, &Previous::None)]).is_some()
        };
        assert!(on_key(Some("AA")));
        assert!(!on_key(Some("bb")));
        assert!(!on_key(None));
    }

    #[test]
    fn the_gateway_machine_is_compared_too() {
        let mut gateway = reviewed("gateway/g1/aa", "g1", None);
        gateway.boot = booted("c0", "a");
        let drift = compare(
            &current(vec![gateway]),
            &[observed("g1", None)],
            9,
            &Previous::None,
        );
        assert_eq!(
            drift.changed().collect::<Vec<_>>(),
            [("gateway/g1/aa", &["new compose".to_owned()][..])]
        );
        assert_eq!(drift.changed_instances, ["g1"]);
    }

    #[test]
    fn the_same_boot_and_workload_is_unchanged() {
        let mut machine = reviewed("a", "i1", Some(workload("s1")));
        machine.boot = booted("c1", "a");
        let drift = compare(
            &current(vec![machine]),
            &[observed("i1", Some(workload("s1")))],
            9,
            &Previous::None,
        );
        assert_eq!(drift.machines, [Seen::Unchanged { scope: "a".into() }]);
    }

    #[test]
    fn another_tls_key_on_the_same_instance_is_a_change() {
        let mut machine = reviewed("a", "i1", Some(workload("s1")));
        machine.boot = booted("c1", "a");
        machine.tls_key = Some("aa".repeat(32));
        let mut now = observed("i1", Some(workload("s1")));
        now.tls_key = Some("BB".repeat(32));
        let drift = compare(&current(vec![machine.clone()]), &[now], 9, &Previous::None);
        assert_eq!(
            drift.machines,
            [Seen::Changed {
                scope: "a".into(),
                means: vec!["new TLS key: a gate holding this verdict refuses the machine".into()],
                changes: vec![Change::new(TLS_KEY, "aa".repeat(32), "BB".repeat(32))],
            }]
        );
        let mut same = observed("i1", Some(workload("s1")));
        same.tls_key = Some("AA".repeat(32));
        let unrecorded = observed("i1", Some(workload("s1")));
        for now in [same, unrecorded] {
            let drift = compare(&current(vec![machine.clone()]), &[now], 9, &Previous::None);
            assert_eq!(drift.machines, [Seen::Unchanged { scope: "a".into() }]);
        }
    }

    #[test]
    fn a_log_that_only_aged_out_is_no_change_but_a_lost_running_start_is() {
        let differs = |losses: history::Losses| Outcome::Differs {
            seq: 31,
            total: 3,
            losses,
        };
        let aged = history::Losses {
            aged: vec!["2026-11-20T08:00:00 compose_manager_started".into()],
            ..Default::default()
        };
        assert_eq!(log_change(&differs(aged)), None);
        let running = history::Losses {
            running: vec!["2026-11-24T10:02:03 compose_up glm.yaml [proxy]".into()],
            aged: vec!["2026-11-20T08:00:00 compose_manager_started".into()],
            ..Default::default()
        };
        let change = log_change(&differs(running)).unwrap();
        assert_eq!(change.what, LAUNCHER_HISTORY);
        assert_eq!(
            change.now,
            "1 gone while a service they started still ran, so the workload read from the log omits it; \
             1 aged out of the launcher's seven days of retention"
        );
    }
}
