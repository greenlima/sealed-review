use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use dcap_qvl::quote::Quote;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::feed::{Boot, Current, Reviewed};
use crate::fetch::{self, Coverage};
use crate::gate::connect;
use crate::gateway;
use crate::launcher::{self, MANAGER, Workload};
use crate::report::Report;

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
const TLS_KEY: &str = "TLS key";
const EVIDENCE: &str = "evidence";
const QUOTED: [&str; 5] = [MRTD, RTMR0, RTMR1, RTMR2, RTMR3];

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
    /// Reached, but not in the verdict; `role` is `gateway`, `candidate` or `machine`.
    NotReviewed { role: String, instance_id: String },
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
}

/// A machine reached now: its instance id, the workload its launcher log leaves running, and what
/// it booted, read from its quote without verifying it.
#[derive(Debug)]
pub struct Observed {
    pub role: &'static str,
    pub instance_id: String,
    pub workload: Option<Workload>,
    pub boot: Boot,
    /// SHA-256 of the TLS key the report attests.
    pub tls_key: Option<String>,
    /// The report carries `dstack_attestation`, so its boot measurements were not read.
    pub sdk_only: bool,
}

impl Observed {
    pub fn read(role: &'static str, report: Report) -> Result<Self> {
        let boot = boot(&report)?;
        Ok(Self {
            role,
            workload: report
                .compose_manager_attestation
                .map(|m| launcher::workload(&m.actions)),
            instance_id: report.info.instance_id,
            boot,
            tls_key: report
                .tls_cert_fingerprint
                .as_deref()
                .map(str::to_ascii_lowercase),
            sdk_only: report.dstack_attestation,
        })
    }
}

/// Another TLS key on a reviewed instance; a key the verdict or the report does not record is not compared.
fn tls_change(reviewed: Option<&str>, now: Option<&str>) -> Option<Change> {
    let (reviewed, now) = (reviewed?, now?);
    (!reviewed.eq_ignore_ascii_case(now)).then(|| Change::new(TLS_KEY, reviewed, now))
}

pub fn boot(report: &Report) -> Result<Boot> {
    let quote = if report.dstack_attestation {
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
pub async fn observe(current: &Current, coverage: Coverage) -> Result<Vec<Observed>> {
    match connect(&current.host) {
        (_, Some(model)) => gateway::machines(model)
            .await?
            .into_iter()
            .enumerate()
            .map(|(i, r)| Observed::read(if i == 0 { "gateway" } else { "candidate" }, r))
            .collect(),
        (host, None) => fetch::reports(host, coverage)
            .await?
            .into_iter()
            .map(|r| Observed::read("machine", r))
            .collect(),
    }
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
        TLS_KEY => Some("new TLS key: a gate holding this verdict refuses the machine"),
        MANAGER => Some("new compose-manager"),
        _ => Some("new workload"),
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

fn seen(reviewed: &Reviewed, now: &Observed) -> Seen {
    let scope = reviewed.scope.clone();
    if reviewed.workload.is_none() && reviewed.boot.is_empty() {
        return Seen::Unrecorded { scope };
    }
    let mut changes = boot_changes(&reviewed.boot, &now.boot);
    changes.extend(workload_changes(
        reviewed.workload.as_ref(),
        now.workload.as_ref(),
    ));
    changes.extend(tls_change(
        reviewed.tls_key.as_deref(),
        now.tls_key.as_deref(),
    ));
    if now.sdk_only {
        changes.push(Change::new(EVIDENCE, "intel_quote", "dstack_attestation"));
    }
    if changes.is_empty() {
        return Seen::Unchanged { scope };
    }
    Seen::Changed {
        scope,
        means: meaning(&changes),
        changes,
    }
}

/// Matches the machines reached at `at` with the ones the verdict reviewed, by instance id.
pub fn compare(current: &Current, observed: &[Observed], at: u64) -> Drift {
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
            Some(m) => seen(m, o),
            None => replica_of(&current.machines, o).map_or_else(
                || Seen::NotReviewed {
                    role: o.role.to_owned(),
                    instance_id: o.instance_id.clone(),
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
    Drift {
        host: current.host.clone(),
        seq: current.seq,
        at,
        machines,
        reached,
        changed_instances,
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
            tls_key: None,
            sdk_only: false,
        }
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
            tls_keys: Vec::new(),
            model_keys: Vec::new(),
            open: Vec::new(),
            machines,
            ended: None,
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
        let drift = compare(&verdict, &observed, 9);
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
                    instance_id: "i9".into()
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
        let now = Observed::read("machine", report).unwrap();
        assert_eq!((now.boot.mrtd.as_ref(), now.sdk_only), (None, true));
        let mut machine = reviewed("a", "i1", None);
        machine.boot = Boot {
            mrtd: Some("td".into()),
            rtmr: booted("c1", "a").rtmr,
            ..now.boot.clone()
        };
        let drift = compare(&current(vec![machine]), &[now], 9);
        let Seen::Changed { means, changes, .. } = &drift.machines[0] else {
            panic!("{:?}", drift.machines);
        };
        assert!(changes.contains(&Change::new(EVIDENCE, "intel_quote", "dstack_attestation")));
        assert_eq!(means.len(), 1, "{means:?}");
        assert!(means[0].starts_with("the report carries dstack_attestation"));
        assert_eq!(drift.changed_instances, ["i1"]);
    }

    #[test]
    fn a_lost_launcher_log_is_a_change() {
        let verdict = current(vec![reviewed("a", "i1", Some(workload("s1")))]);
        let drift = compare(&verdict, &[observed("i1", None)], 9);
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
        let drift = compare(&current(vec![machine]), &[observed("i1", None)], 9);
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
        let drift = compare(&current(vec![machine]), &[observed("i1", None)], 9);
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
        let drift = compare(&current(vec![gateway]), &[other, moved], 9);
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
                },
            ]
        );
    }

    #[test]
    fn the_gateway_machine_is_compared_too() {
        let mut gateway = reviewed("gateway/g1/aa", "g1", None);
        gateway.boot = booted("c0", "a");
        let drift = compare(&current(vec![gateway]), &[observed("g1", None)], 9);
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
        let drift = compare(&current(vec![machine.clone()]), &[now], 9);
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
            let drift = compare(&current(vec![machine.clone()]), &[now], 9);
            assert_eq!(drift.machines, [Seen::Unchanged { scope: "a".into() }]);
        }
    }
}
