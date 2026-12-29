use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use dcap_qvl::quote::Quote;
use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::bundle::{Bundle, Source, Stream};
use crate::feed::Current;
use crate::moment::Moment;
use crate::report::Report;
use crate::verdict::{Check, Status};
use crate::{deploy, events, gateway, image, launcher, quote};

/// Where each entry's evidence is released: `<base>/feed-<seq>/evidence-<seq>.tar.gz` and `SHA256SUMS`.
pub const RELEASES: &str = "https://github.com/greenlima/sealed-review/releases/download";
const GITHUB: &str = "https://github.com/";
const MAX_SUMS_BYTES: u64 = 64 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;
const ID: &str = "launcher_log_continuous";
/// How long the launcher keeps earlier actions; its setting is measured by name only, so not read.
const RETENTION_SECS: u64 = 7 * 86_400;

/// One machine's launcher log as an entry's evidence holds it, verified against its quote.
#[derive(Debug, Clone)]
struct Log {
    rtmr3: String,
    fetched_at: u64,
    actions: Vec<Value>,
    /// The deployment files saved with it.
    files: Vec<deploy::File>,
}

/// The launcher logs one entry rests on, by instance id.
#[derive(Debug, Default)]
pub struct Earlier {
    pub seq: u64,
    logs: HashMap<String, Log>,
    /// Machines whose log in the evidence does not verify.
    unverified: HashSet<String>,
}

/// What a fresh launcher log is compared with: the logs behind the host's current entry.
#[derive(Debug)]
pub enum Previous {
    /// The host has no current entry, or its last entry ended it.
    None,
    /// The current entry's evidence could not be read.
    Unavailable {
        seq: u64,
        why: String,
    },
    Read(Earlier),
}

impl Previous {
    /// The verified log of `instance_id` behind the current entry, and its saved deployment files.
    pub fn reviewed(&self, instance_id: &str) -> Option<(&[Value], &[deploy::File])> {
        match self {
            Self::Read(earlier) => earlier.reviewed(instance_id),
            _ => None,
        }
    }
}

/// How a machine's log stands against the log of the same machine behind the current entry.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    NoEntry,
    Unavailable {
        seq: u64,
        why: String,
    },
    NoLog,
    NotReviewed {
        seq: u64,
    },
    Unverified {
        seq: u64,
    },
    Rebooted {
        seq: u64,
        actions: usize,
    },
    Extends {
        seq: u64,
        kept: usize,
        new: usize,
    },
    /// The log is as it should be, but read so long after the earlier one that an action could have
    /// been written and dropped in between.
    Gap {
        seq: u64,
        secs: u64,
    },
    /// On the same boot, the log differs from the earlier one other than by growing.
    Differs {
        seq: u64,
        total: usize,
        losses: Losses,
    },
}

/// How a log differs from the earlier one of the same boot, each action named by what explains it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Losses {
    /// Gone, older than the launcher's retention at the fetch, starting nothing the earlier log ran.
    pub aged: Vec<String>,
    /// Gone, the start of a service the earlier log still ran.
    pub running: Vec<String>,
    /// Gone within the launcher's retention, starting nothing the earlier log ran.
    pub dropped: Vec<String>,
    /// Earlier actions changed in place: the same time and kind, other content.
    pub changed: Vec<String>,
    /// New actions written among the earlier ones.
    pub inserted: Vec<String>,
}

impl Losses {
    /// Retention explains an aged-out action; it explains neither an edit nor an insertion.
    pub fn status(&self) -> Status {
        if !self.changed.is_empty() || !self.inserted.is_empty() {
            return Status::Fail;
        }
        if !self.running.is_empty() || !self.dropped.is_empty() {
            return Status::Warn;
        }
        Status::Pass
    }

    fn classes(&self) -> [(&'static str, &[String]); 5] {
        [
            (
                "changed in place (the same time and kind, other content)",
                &self.changed,
            ),
            ("written among them", &self.inserted),
            (
                "gone while a service they started still ran, so the workload read from the log omits it",
                &self.running,
            ),
            (
                "gone within the launcher's seven days of retention",
                &self.dropped,
            ),
            (
                "aged out of the launcher's seven days of retention",
                &self.aged,
            ),
        ]
    }

    fn gone(&self) -> usize {
        self.aged.len() + self.running.len() + self.dropped.len() + self.changed.len()
    }

    /// How many actions of each class, for a drift change.
    pub fn counted(&self) -> String {
        self.classes()
            .iter()
            .filter(|(_, actions)| !actions.is_empty())
            .map(|(class, actions)| {
                format!(
                    "{} {}",
                    actions.len(),
                    class.split(" (").next().unwrap_or(class)
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn told(&self, seq: u64, total: usize) -> String {
        let named: Vec<String> = self
            .classes()
            .iter()
            .filter(|(_, actions)| !actions.is_empty())
            .map(|(class, actions)| format!("{class}: {}", actions.join("; ")))
            .collect();
        format!(
            "with no new boot in RTMR3, the log no longer holds {} of the {total} actions in entry {seq}'s evidence \
             as they were. {}",
            self.gone(),
            named.join(". ")
        )
    }
}

impl Earlier {
    fn add(&mut self, bundle: &Bundle) {
        let Ok(report) = Report::parse(&bundle.report) else {
            return;
        };
        let Some(manager) = report.compose_manager_attestation.as_ref() else {
            return;
        };
        let id = report.info.instance_id.clone();
        let Some(rtmr3) = verified(bundle, &report) else {
            self.unverified.insert(id);
            return;
        };
        let newer = self
            .logs
            .get(&id)
            .is_none_or(|kept| kept.fetched_at < bundle.fetched_at);
        if newer {
            self.unverified.remove(&id);
            let log = Log {
                rtmr3,
                fetched_at: bundle.fetched_at,
                actions: manager.actions.clone(),
                files: bundle.deployments.clone(),
            };
            self.logs.insert(id, log);
        }
    }

    fn reviewed(&self, instance_id: &str) -> Option<(&[Value], &[deploy::File])> {
        self.logs
            .get(instance_id)
            .map(|l| (l.actions.as_slice(), l.files.as_slice()))
    }

    /// The kept log of `instance_id`: its RTMR3, when it was fetched and its actions.
    #[cfg(test)]
    pub fn log(&self, instance_id: &str) -> Option<(&str, u64, &[Value])> {
        self.logs
            .get(instance_id)
            .map(|l| (l.rtmr3.as_str(), l.fetched_at, l.actions.as_slice()))
    }

    /// 1 December 2026, when a sample's log was read.
    #[cfg(test)]
    pub const SAMPLED_AT: u64 = 1_796_083_200;

    #[cfg(test)]
    pub fn sample(seq: u64, instance_id: &str, rtmr3: &str, actions: &[Value]) -> Self {
        let log = Log {
            rtmr3: rtmr3.into(),
            fetched_at: Self::SAMPLED_AT,
            actions: actions.to_vec(),
            files: Vec::new(),
        };
        Self {
            seq,
            logs: HashMap::from([(instance_id.to_owned(), log)]),
            unverified: HashSet::new(),
        }
    }

    #[cfg(test)]
    pub fn with_files(mut self, instance_id: &str, files: Vec<deploy::File>) -> Self {
        if let Some(log) = self.logs.get_mut(instance_id) {
            log.files = files;
        }
        self
    }
}

/// The RTMR3 of a log whose quote, nonce and CVM check out as of when it was fetched.
fn verified(bundle: &Bundle, report: &Report) -> Option<String> {
    let collateral = bundle
        .collateral(Source::Intel, Stream::Standard)
        .and_then(|c| c.data.as_ref())?;
    if report.sdk_only() {
        return None;
    }
    let quote = hex::decode(&report.intel_quote).ok()?;
    let td = quote::appraise(&quote, collateral, bundle.fetched_at)
        .ok()?
        .td;
    let check = launcher::check(
        report.compose_manager_attestation.as_ref(),
        &td,
        Some(collateral),
        &bundle.nonce,
        bundle.fetched_at,
    );
    (check.status == Status::Pass).then(|| hex::encode(td.rt_mr3))
}

/// The logs behind `current`, read from its evidence release under `base`.
pub async fn previous(base: &str, current: Option<&Current>) -> Previous {
    let Some(current) = current.filter(|c| c.ended.is_none()) else {
        return Previous::None;
    };
    match fetch(base, current.seq).await {
        Ok(earlier) => Previous::Read(earlier),
        Err(e) => Previous::Unavailable {
            seq: current.seq,
            why: format!("{e:#}"),
        },
    }
}

async fn fetch(base: &str, seq: u64) -> Result<Earlier> {
    let (sums, archive) = download(base, seq).await?;
    read(seq, &sums, &archive_name(seq), &archive)
}

fn archive_name(seq: u64) -> String {
    format!("evidence-{seq:06}.tar.gz")
}

/// Entry `seq`'s evidence release under `base`: its `SHA256SUMS` and its archive.
async fn download(base: &str, seq: u64) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(
        base.starts_with(GITHUB),
        "evidence is read from GitHub releases only, not {base}"
    );
    let client = image::client()?;
    let tag = format!("{}/feed-{seq:06}", base.trim_end_matches('/'));
    let sums = get(&client, &format!("{tag}/SHA256SUMS"), MAX_SUMS_BYTES).await?;
    let archive = get(
        &client,
        &format!("{tag}/{}", archive_name(seq)),
        MAX_ARCHIVE_BYTES,
    )
    .await?;
    Ok((sums, archive))
}

/// The machine bundles of entry `seq`'s evidence release under `base`, kept in `cache` once read;
/// a kept copy is checked against its `SHA256SUMS` again on every read.
pub async fn bundles(base: &str, seq: u64, cache: &Path) -> Result<Vec<Bundle>> {
    let name = archive_name(seq);
    let (sums_path, archive_path) = (
        cache.join(format!("evidence-{seq:06}.SHA256SUMS")),
        cache.join(&name),
    );
    if let (Ok(sums), Ok(archive)) = (std::fs::read(&sums_path), std::fs::read(&archive_path))
        && let Ok(bundles) = archived(&sums, &name, &archive)
    {
        return Ok(bundles);
    }
    let (sums, archive) = download(base, seq).await?;
    let bundles = archived(&sums, &name, &archive)?;
    std::fs::create_dir_all(cache).with_context(|| format!("creating {}", cache.display()))?;
    std::fs::write(&sums_path, &sums)
        .with_context(|| format!("writing {}", sums_path.display()))?;
    std::fs::write(&archive_path, &archive)
        .with_context(|| format!("writing {}", archive_path.display()))?;
    Ok(bundles)
}

async fn get(client: &reqwest::Client, url: &str, max: u64) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .with_context(|| format!("fetching {url}"))?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            (body.len() + chunk.len()) as u64 <= max,
            "{url} is larger than {max} bytes"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// The machines an evidence file holds: a direct sweep's bundle, or a gateway answer's candidates.
fn machines(path: &str, text: &str) -> Result<Vec<Bundle>> {
    let name = path.trim_start_matches("./");
    if name.starts_with("near/machine-") {
        return Ok(vec![serde_json::from_str(text).context(name.to_owned())?]);
    }
    let answer = name == "gateway.json"
        || name.strip_prefix("gateway/").is_some_and(|rest| {
            rest.rsplit('/')
                .next()
                .is_some_and(|f| f.starts_with("answer-"))
        });
    if !answer {
        return Ok(Vec::new());
    }
    let bundle: gateway::Bundle = serde_json::from_str(text).context(name.to_owned())?;
    Ok(bundle.machines()?.1)
}

/// An entry's released evidence, `archive` checked against its line in `sums`.
pub fn read(seq: u64, sums: &[u8], name: &str, archive: &[u8]) -> Result<Earlier> {
    let mut earlier = Earlier {
        seq,
        ..Earlier::default()
    };
    for bundle in archived(sums, name, archive)? {
        earlier.add(&bundle);
    }
    Ok(earlier)
}

/// The machine bundles in `archive`, once it matches its line in `sums`.
pub(crate) fn archived(sums: &[u8], name: &str, archive: &[u8]) -> Result<Vec<Bundle>> {
    let digest = hex::encode(Sha256::digest(archive));
    let listed = std::str::from_utf8(sums)?
        .lines()
        .filter_map(|line| line.split_once("  "))
        .any(|(hash, file)| file.trim() == name && hash.eq_ignore_ascii_case(&digest));
    ensure!(listed, "{name} does not match its SHA256SUMS line");
    let mut bundles = Vec::new();
    let mut archive = tar::Archive::new(GzDecoder::new(archive));
    for file in archive.entries()? {
        let file = file?;
        let path = file.path()?.to_string_lossy().into_owned();
        ensure!(
            file.header().size()? <= MAX_FILE_BYTES,
            "{path} is larger than {MAX_FILE_BYTES} bytes"
        );
        if !path.ends_with(".json") {
            continue;
        }
        let mut text = String::new();
        file.take(MAX_FILE_BYTES).read_to_string(&mut text)?;
        bundles.extend(machines(&path, &text)?);
    }
    Ok(bundles)
}

/// An action in one line: when, what, which file and services.
pub(crate) fn named(action: &Value) -> String {
    let text = |key: &str| action.get(key).and_then(Value::as_str).unwrap_or("");
    let services = launcher::services(action);
    let mut out = format!(
        "{} {} {}",
        text("timestamp").chars().take(19).collect::<String>(),
        text("action"),
        text("file")
    );
    if !services.is_empty() {
        out.push_str(&format!(" [{}]", services.join(", ")));
    }
    out.trim().to_owned()
}

fn key(action: &Value) -> (&str, &str) {
    let text = |key: &str| action.get(key).and_then(Value::as_str).unwrap_or("");
    (text("timestamp"), text("action"))
}

/// How `now` differs from `earlier`, matching the earlier actions one by one in order; an action
/// is aged out if written before `fetched_at` less the launcher's retention.
fn differences(
    earlier: &[Value],
    files: &[deploy::File],
    now: &[Value],
    fetched_at: u64,
) -> Losses {
    let mut matched = vec![false; now.len()];
    let mut from = 0;
    let mut gone = Vec::new();
    for (at, action) in earlier.iter().enumerate() {
        match now[from..].iter().position(|a| a == action) {
            Some(found) => {
                from += found + 1;
                matched[from - 1] = true;
            }
            None => gone.push(at),
        }
    }
    let unmatched: Vec<(usize, &Value)> = now
        .iter()
        .enumerate()
        .filter(|(at, _)| !matched[*at])
        .collect();
    let replacing: HashSet<(&str, &str)> = unmatched.iter().map(|(_, a)| key(a)).collect();
    let replaced: HashSet<(&str, &str)> = gone.iter().map(|at| key(&earlier[*at])).collect();
    let cutoff = Moment::of_unix(fetched_at.saturating_sub(RETENTION_SECS));
    let starts = deploy::starts(earlier, files);
    let mut losses = Losses {
        inserted: unmatched
            .iter()
            .filter(|(at, a)| *at < from && !replaced.contains(&key(a)))
            .map(|(_, a)| named(a))
            .collect(),
        ..Losses::default()
    };
    for at in gone {
        let action = &earlier[at];
        let class = if replacing.contains(&key(action)) {
            &mut losses.changed
        } else if starts.contains(&at) {
            &mut losses.running
        } else if key(action).0.parse::<Moment>().is_ok_and(|m| m < cutoff) {
            &mut losses.aged
        } else {
            &mut losses.dropped
        };
        class.push(named(action));
    }
    losses
}

/// How the log of `instance_id`, fetched at `fetched_at`, stands against the previous entry's.
/// `rtmr3` is every value the register held since the boot (`events::held`), the quoted one last: a
/// program that measures an event of its own moves RTMR3 on without a new boot.
pub fn compare(
    previous: &Previous,
    instance_id: &str,
    rtmr3: &[String],
    actions: Option<&[Value]>,
    fetched_at: u64,
) -> Outcome {
    let earlier = match previous {
        Previous::None => return Outcome::NoEntry,
        Previous::Unavailable { seq, why } => {
            return Outcome::Unavailable {
                seq: *seq,
                why: why.clone(),
            };
        }
        Previous::Read(earlier) => earlier,
    };
    let seq = earlier.seq;
    let Some(actions) = actions.filter(|_| !rtmr3.is_empty()) else {
        return Outcome::NoLog;
    };
    let Some(log) = earlier.logs.get(instance_id) else {
        if earlier.unverified.contains(instance_id) {
            return Outcome::Unverified { seq };
        }
        return Outcome::NotReviewed { seq };
    };
    if !rtmr3.iter().any(|r| r.eq_ignore_ascii_case(&log.rtmr3)) {
        return Outcome::Rebooted {
            seq,
            actions: actions.len(),
        };
    }
    let total = log.actions.len();
    let outcome = if actions.starts_with(&log.actions) {
        Outcome::Extends {
            seq,
            kept: total,
            new: actions.len() - total,
        }
    } else {
        Outcome::Differs {
            seq,
            total,
            losses: differences(&log.actions, &log.files, actions, fetched_at),
        }
    };
    let secs = fetched_at.saturating_sub(log.fetched_at);
    let passes = match &outcome {
        Outcome::Differs { losses, .. } => losses.status() == Status::Pass,
        _ => true,
    };
    if passes && secs > RETENTION_SECS {
        return Outcome::Gap { seq, secs };
    }
    outcome
}

/// Link 7: the machine's launcher log still holds, in order and unchanged, every action of its log
/// behind the host's current entry, unless it booted again since or the action aged out. A lost
/// start of a running service warns, as the workload is read from the log; an edit or an
/// insertion fails, as retention explains neither; more than the retention between the two logs
/// warns, as an action could have come and gone unseen.
pub fn check(outcome: &Outcome) -> Check {
    let (status, detail) = match outcome {
        Outcome::NoEntry => (
            Status::Pass,
            "no current entry for this host: nothing to compare".to_owned(),
        ),
        Outcome::Unavailable { seq, why } => (
            Status::Unknown,
            format!("entry {seq}'s evidence could not be read: {why}"),
        ),
        Outcome::NoLog => (
            Status::Unknown,
            "no launcher log, or its quote does not parse".to_owned(),
        ),
        Outcome::NotReviewed { seq } => (
            Status::Pass,
            format!("entry {seq} did not review this machine: nothing to compare"),
        ),
        Outcome::Unverified { seq } => (
            Status::Unknown,
            format!("this machine's log in entry {seq}'s evidence does not verify"),
        ),
        Outcome::Rebooted { seq, actions } => (
            Status::Pass,
            format!(
                "booted again since entry {seq} (RTMR3 started over): a new log of {actions} actions"
            ),
        ),
        Outcome::Extends { seq, kept, new } => (
            Status::Pass,
            format!("extends entry {seq}'s log: its {kept} actions kept in order, {new} new"),
        ),
        Outcome::Gap { seq, secs } => (
            Status::Warn,
            format!(
                "read {:.1} days after entry {seq}'s log, longer than the launcher's seven days of retention: \
                 an action written and dropped in between would leave no trace",
                *secs as f64 / 86_400.0
            ),
        ),
        Outcome::Differs { seq, total, losses } => (losses.status(), losses.told(*seq, *total)),
    };
    Check::new(7, ID, status, detail)
}

/// The outcome for one machine bundle, its RTMR3 read from its quote without verifying it, and
/// followed through the events taken with that quote.
pub fn of_bundle(previous: &Previous, bundle: &Bundle) -> Outcome {
    let Ok(report) = Report::parse(&bundle.report) else {
        return Outcome::NoLog;
    };
    let rtmr3 = (!report.sdk_only())
        .then(|| hex::decode(&report.intel_quote).ok())
        .flatten()
        .and_then(|q| Quote::parse(&q).ok())
        .and_then(|q| {
            q.report
                .as_td10()
                .map(|t| events::held(report.events(), &t.rt_mr3))
        })
        .unwrap_or_default();
    compare(
        previous,
        &report.info.instance_id,
        &rtmr3,
        report
            .compose_manager_attestation
            .as_ref()
            .map(|m| m.actions.as_slice()),
        bundle.fetched_at,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn up(at: &str, service: &str) -> Value {
        json!({"action": "compose_up", "timestamp": at, "file": "glm.yaml", "services": [service]})
    }

    fn log() -> Vec<Value> {
        vec![
            json!({"action": "compose_manager_started", "timestamp": "2026-11-20T08:00:00.123", "image": "m"}),
            up("2026-11-24T10:02:03.456", "proxy"),
            up("2026-11-24T10:05:00", "engine"),
        ]
    }

    const NOVEMBER_26: u64 = 1_795_651_200;
    const DECEMBER_5: u64 = 1_796_428_800;
    const MANAGER_STARTED: &str = "2026-11-20T08:00:00 compose_manager_started";

    fn compared(earlier: &[Value], now: &[Value], fetched_at: u64) -> Outcome {
        let previous = Previous::Read(Earlier::sample(31, "gpu", "aa", earlier));
        compare(&previous, "gpu", &["aa".into()], Some(now), fetched_at)
    }

    fn read(actions: &[Value], rtmr3: &str) -> Outcome {
        let previous = Previous::Read(Earlier::sample(31, "gpu", "aa", &log()));
        compare(
            &previous,
            "gpu",
            &[rtmr3.into()],
            Some(actions),
            NOVEMBER_26,
        )
    }

    fn losses(outcome: Outcome) -> Losses {
        let Outcome::Differs { losses, .. } = outcome else {
            panic!("{outcome:?}");
        };
        losses
    }

    #[test]
    fn a_log_that_only_grew_passes() {
        let mut grown = log();
        grown.push(up("2026-12-01T09:00:00", "router"));
        let outcome = read(&grown, "AA");
        assert_eq!(
            outcome,
            Outcome::Extends {
                seq: 31,
                kept: 3,
                new: 1
            }
        );
        assert_eq!(check(&outcome).status, Status::Pass);
    }

    #[test]
    fn a_lost_start_of_a_running_service_warns_and_is_named_however_old() {
        let mut shed = log();
        shed.remove(1);
        shed.push(up("2026-12-01T09:00:00", "router"));
        for fetched_at in [NOVEMBER_26, DECEMBER_5] {
            let outcome = compared(&log(), &shed, fetched_at);
            let check = check(&outcome);
            assert_eq!((check.id, check.status), (ID, Status::Warn));
            assert!(
                check
                    .detail
                    .contains("no longer holds 1 of the 3 actions in entry 31's evidence"),
                "{}",
                check.detail
            );
            assert!(check.detail.ends_with("[proxy]"), "{}", check.detail);
            assert_eq!(
                losses(outcome).running,
                ["2026-11-24T10:02:03 compose_up glm.yaml [proxy]"]
            );
        }
    }

    #[test]
    fn retention_explains_only_actions_older_than_seven_days() {
        let mut later = log();
        later.remove(0);
        let recent = compared(&log(), &later, NOVEMBER_26);
        assert_eq!(check(&recent).status, Status::Warn);
        assert_eq!(losses(recent).dropped, [MANAGER_STARTED]);
        let aged = compared(&log(), &later, DECEMBER_5);
        let check = check(&aged);
        assert_eq!(check.status, Status::Pass);
        assert!(
            check.detail.ends_with(&format!(
                "aged out of the launcher's seven days of retention: {MANAGER_STARTED}"
            )),
            "{}",
            check.detail
        );
    }

    #[test]
    fn a_start_superseded_by_a_later_one_ages_out() {
        let mut earlier = log();
        earlier.push(up("2026-11-25T00:00:00", "proxy"));
        let later: Vec<Value> = [&earlier[..1], &earlier[2..]].concat();
        let losses = losses(compared(&earlier, &later, DECEMBER_5));
        assert_eq!(
            losses.aged,
            ["2026-11-24T10:02:03 compose_up glm.yaml [proxy]"]
        );
        assert_eq!(losses.status(), Status::Pass);
    }

    #[test]
    fn a_whole_file_start_whose_services_all_started_again_ages_out_once_its_copy_is_read() {
        let content = "services:\n  proxy: {image: p}\n  engine: {image: e}\n";
        let sha = hex::encode(Sha256::digest(content));
        let whole = json!({"action": "compose_up", "timestamp": "2026-11-24T09:00:00", "file": "glm.yaml", "file_sha256": sha});
        let earlier = [&log()[..1], &[whole], &log()[1..]].concat();
        let later: Vec<Value> = [&earlier[..1], &earlier[2..]].concat();
        let start = "2026-11-24T09:00:00 compose_up glm.yaml";
        assert_eq!(
            losses(compared(&earlier, &later, DECEMBER_5)).running,
            [start]
        );
        let copy = deploy::File {
            file: "glm.yaml".into(),
            commit: "c".repeat(40),
            sha256: sha.clone(),
            content: Some(content.into()),
            error: None,
            merged: None,
        };
        let sample = Earlier::sample(31, "gpu", "aa", &earlier).with_files("gpu", vec![copy]);
        let previous = Previous::Read(sample);
        let read = losses(compare(
            &previous,
            "gpu",
            &["aa".into()],
            Some(&later),
            DECEMBER_5,
        ));
        assert_eq!(read.aged, [start]);
        assert_eq!(read.status(), Status::Pass);
    }

    #[test]
    fn a_changed_action_fails_and_is_named() {
        let mut edited = log();
        edited[1] = up("2026-11-24T10:02:03.456", "other");
        let outcome = read(&edited, "aa");
        assert_eq!(check(&outcome).status, Status::Fail);
        let losses = losses(outcome);
        assert_eq!(
            losses.changed,
            ["2026-11-24T10:02:03 compose_up glm.yaml [proxy]"]
        );
        assert!(losses.inserted.is_empty() && losses.running.is_empty());
    }

    #[test]
    fn an_action_written_among_the_earlier_ones_fails_even_beside_an_aged_one() {
        let mut inserted = log();
        inserted.insert(1, up("2026-11-21T00:00:00", "hidden"));
        let outcome = read(&inserted, "aa");
        assert_eq!(check(&outcome).status, Status::Fail);
        assert_eq!(
            losses(outcome).inserted,
            ["2026-11-21T00:00:00 compose_up glm.yaml [hidden]"]
        );
        inserted.remove(0);
        let losses = losses(compared(&log(), &inserted, DECEMBER_5));
        assert_eq!((losses.aged.len(), losses.inserted.len()), (1, 1));
        assert_eq!(losses.status(), Status::Fail);
    }

    #[test]
    fn a_reboot_starts_a_new_log_and_is_reported() {
        let outcome = read(&log()[..1], "bb");
        assert_eq!(
            outcome,
            Outcome::Rebooted {
                seq: 31,
                actions: 1
            }
        );
        assert!(
            check(&outcome)
                .detail
                .starts_with("booted again since entry 31")
        );
    }

    #[test]
    fn an_event_measured_after_the_boot_is_no_new_boot() {
        let previous = Previous::Read(Earlier::sample(66, "gpu", "aa", &log()));
        let with = |rtmr3: &[&str], actions: &[Value]| {
            let values: Vec<String> = rtmr3.iter().map(|r| (*r).to_owned()).collect();
            compare(&previous, "gpu", &values, Some(actions), DECEMBER_5)
        };
        let mut grown = log();
        grown.push(up("2026-12-01T09:00:00", "router"));
        assert_eq!(
            with(&["99", "aa", "bb"], &grown),
            Outcome::Extends {
                seq: 66,
                kept: 3,
                new: 1
            }
        );
        let lost = with(&["aa", "bb"], &log()[..2]);
        assert_eq!(check(&lost).status, Status::Warn);
        assert!(matches!(
            with(&["99", "bb"], &grown),
            Outcome::Rebooted { seq: 66, .. }
        ));
    }

    #[test]
    fn more_than_the_retention_between_two_logs_warns_and_hides_no_failure() {
        let limit = Earlier::SAMPLED_AT + RETENTION_SECS;
        let mut aged = log();
        aged.remove(0);
        for now in [log(), aged] {
            assert_eq!(check(&compared(&log(), &now, limit)).status, Status::Pass);
            let late = check(&compared(&log(), &now, limit + 86_400));
            assert_eq!(late.status, Status::Warn);
            assert!(
                late.detail
                    .starts_with("read 8.0 days after entry 31's log"),
                "{}",
                late.detail
            );
        }
        let mut edited = log();
        edited[1] = up("2026-11-24T10:02:03.456", "other");
        let failed = check(&compared(&log(), &edited, limit + 86_400));
        assert_eq!(failed.status, Status::Fail);
    }

    #[test]
    fn without_the_earlier_evidence_the_check_is_unknown() {
        let unavailable = Previous::Unavailable {
            seq: 44,
            why: "fetching …: 404".into(),
        };
        let outcome = compare(&unavailable, "gpu", &["aa".into()], Some(&log()), 0);
        assert_eq!(check(&outcome).status, Status::Unknown);
        assert_eq!(
            check(&compare(
                &Previous::None,
                "gpu",
                &["aa".into()],
                Some(&log()),
                0
            ))
            .status,
            Status::Pass
        );
        let other = Previous::Read(Earlier::sample(31, "gpu", "aa", &log()));
        assert_eq!(
            compare(&other, "new", &["aa".into()], Some(&log()), 0),
            Outcome::NotReviewed { seq: 31 }
        );
        assert_eq!(compare(&other, "gpu", &[], Some(&log()), 0), Outcome::NoLog);
    }

    #[test]
    fn a_kept_log_is_found_by_its_machine_only() {
        let earlier = Earlier::sample(31, "gpu", "aa", &log());
        assert_eq!(
            earlier.log("gpu"),
            Some(("aa", Earlier::SAMPLED_AT, log().as_slice()))
        );
        assert_eq!(earlier.log("new"), None);
    }

    #[test]
    fn evidence_holds_answers_alone_or_in_a_directory_per_route() {
        for answer in [
            "./gateway.json",
            "./gateway/answer-1.json",
            "./gateway/z-ai_glm-5.3-flash/answer-1.json",
        ] {
            assert!(
                machines(answer, "{}").is_err(),
                "{answer} is read as an answer"
            );
        }
        for other in [
            "./gateway/notes.json",
            "./models.json",
            "./other/answer-1.json",
        ] {
            assert!(machines(other, "{}").unwrap().is_empty(), "{other}");
        }
    }

    #[test]
    fn an_archive_must_match_its_checksum_line() {
        let sums = format!("{}  evidence-000031.tar.gz\n", "00".repeat(32));
        let error = super::read(31, sums.as_bytes(), "evidence-000031.tar.gz", b"x").unwrap_err();
        assert!(error.to_string().contains("does not match"));
    }
}
