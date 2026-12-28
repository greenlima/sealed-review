use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use reqwest::header::ACCEPT;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::bundle::{self, Collateral, Gpu, MAX_AGE_SECS};
use crate::compose;
use crate::drift::Change;
use crate::image::Images;
use crate::report::Report;
use crate::review::{self, Role};
use crate::verdict::{self, Check, Status, Tier};
use crate::{deploy, fetch, history, provenance};

/// NEAR's gateway, which NEAR recommends to its users over the direct model hosts.
pub const HOST: &str = "cloud-api.near.ai";

/// A candidate passes `listed_repeatedly` only when answers at least this far apart, all within
/// 24 hours, list it with the same review.
pub const MIN_SPAN_SECS: u64 = 2 * 60 * 60;

const ANSWER_PREFIX: &str = "answer-";

/// Everything one gateway answer rests on, saved as fetched so the checks can be re-run offline.
#[derive(Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub host: String,
    pub model: String,
    /// Unix seconds when the answer and its collateral were fetched; quotes are appraised at this time.
    pub fetched_at: u64,
    pub nonce: String,
    /// SHA-256 of the SubjectPublicKeyInfo of the certificate on the connection that returned the answer.
    pub peer_spki_sha256: String,
    /// The gateway's answer exactly as received.
    pub report: String,
    /// For the gateway machine's quote.
    pub collateral: Vec<Collateral>,
    /// For each entry of the answer's `model_attestations`, in order.
    pub candidates: Vec<Evidence>,
    /// GitHub's answers on the build attestations of the gateway machine's images.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<provenance::Lookup>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub collateral: Vec<Collateral>,
    #[serde(default)]
    pub gpu: Option<Gpu>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deployments: Vec<deploy::File>,
    /// GitHub's answers on the build attestations of its provider images.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<provenance::Lookup>,
}

#[derive(Deserialize)]
struct Answer<'a> {
    #[serde(borrow)]
    gateway_attestation: &'a RawValue,
    #[serde(borrow, default)]
    model_attestations: Vec<&'a RawValue>,
}

impl<'a> Answer<'a> {
    fn parse(raw: &'a str) -> Result<Self> {
        serde_json::from_str(raw).context("not a gateway attestation answer")
    }
}

/// The candidates' reports of a gateway answer, in order, as received.
pub fn candidates(answer: &str) -> Result<Vec<&str>> {
    Ok(Answer::parse(answer)?
        .model_attestations
        .into_iter()
        .map(RawValue::get)
        .collect())
}

pub fn url(model: &str, nonce: &str) -> Result<String> {
    ensure!(
        !model.is_empty()
            && model
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._/".contains(c)),
        "model {model:?} may hold only letters, digits, '-', '.', '_' and '/'"
    );
    Ok(format!(
        "https://{HOST}/v1/attestation/report?model={model}&provider=near&signing_algo=ed25519&nonce={nonce}&include_tls_fingerprint=true"
    ))
}

pub fn answer_request(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header(ACCEPT, "application/json")
        .header("x-no-aliasing", "true")
}

/// Fetches the gateway's answer for `model` with our nonce, without an API key, then the collateral
/// for every quote in it, NRAS's verdict on each candidate's GPU evidence and GitHub's answers on
/// each machine's images not in `asked`.
pub async fn fetch(model: &str, attested: &mut provenance::Asked) -> Result<Bundle> {
    let client = fetch::client()?;
    let nonce = fetch::new_nonce()?;
    let url = url(model, &nonce)?;
    let response = fetch::send_rate_limited(|| answer_request(&client, &url), HOST).await?;
    let (report, peer_spki_sha256) = fetch::body_and_peer(response).await?;
    let fetched_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let answer = Answer::parse(&report)?;
    let gateway = Report::parse(answer.gateway_attestation.get())?;
    let (collateral, _) = fetch::evidence(&client, &gateway).await?;
    let provenance = provenance::ask(&client, &gateway, &[], attested).await;
    let mut candidates = Vec::with_capacity(answer.model_attestations.len());
    let mut asked = deploy::Asked::default();
    for raw in &answer.model_attestations {
        let report = Report::parse(raw.get())?;
        let (collateral, gpu) = fetch::evidence(&client, &report).await?;
        let files = deploy::fetch(&client, &report).await;
        let deployments = deploy::confirm(&client, &report, files, &mut asked).await;
        let provenance = provenance::ask(&client, &report, &deployments, attested).await;
        candidates.push(Evidence {
            collateral,
            gpu,
            deployments,
            provenance,
        });
    }
    Ok(Bundle {
        host: HOST.to_owned(),
        model: model.to_owned(),
        fetched_at,
        nonce,
        peer_spki_sha256,
        report,
        collateral,
        candidates,
        provenance,
    })
}

/// The gateway machine's report, then the candidates', in one gateway answer for `model`, without
/// collateral or GPU evidence.
pub async fn machines(model: &str) -> Result<Vec<Report>> {
    let client = fetch::client()?;
    let url = url(model, &fetch::new_nonce()?)?;
    let response = fetch::send_rate_limited(|| answer_request(&client, &url), HOST).await?;
    let (report, _) = fetch::body_and_peer(response).await?;
    let answer = Answer::parse(&report)?;
    std::iter::once(answer.gateway_attestation)
        .chain(answer.model_attestations)
        .map(|raw| Report::parse(raw.get()))
        .collect()
}

impl Bundle {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(serde_json::from_str(&text)?)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        std::fs::write(path, serde_json::to_string_pretty(self)?)
            .with_context(|| format!("writing {}", path.display()))
    }

    /// The dstack OS images the gateway and its candidates declare, as (name, os_image_hash).
    pub fn images(&self) -> Result<Vec<(String, Vec<u8>)>> {
        let answer = Answer::parse(&self.report)?;
        std::iter::once(answer.gateway_attestation)
            .chain(answer.model_attestations)
            .map(|raw| {
                let vm = Report::parse(raw.get())?.vm_config()?;
                let name = vm.image.context("vm_config names no image")?;
                Ok((name, vm.os_image_hash))
            })
            .collect()
    }

    /// Every answer GitHub gave on the images of this answer's machines.
    pub fn lookups(&self) -> impl Iterator<Item = &provenance::Lookup> {
        self.provenance
            .iter()
            .chain(self.candidates.iter().flat_map(|c| &c.provenance))
    }

    /// The compose the gateway machine measured.
    pub fn compose(&self) -> Result<String> {
        let answer = Answer::parse(&self.report)?;
        Ok(Report::parse(answer.gateway_attestation.get())?
            .info
            .tcb_info
            .app_compose)
    }

    /// The gateway machine and each candidate as a machine bundle, with this answer's nonce and time.
    pub fn machines(self) -> Result<(bundle::Bundle, Vec<bundle::Bundle>)> {
        let answer = Answer::parse(&self.report)?;
        ensure!(
            answer.model_attestations.len() == self.candidates.len(),
            "{} candidates in the answer, evidence for {}",
            answer.model_attestations.len(),
            self.candidates.len()
        );
        let part = |raw: &RawValue, collateral, gpu, deployments, provenance| bundle::Bundle {
            host: self.host.clone(),
            fetched_at: self.fetched_at,
            nonce: self.nonce.clone(),
            peer_spki_sha256: self.peer_spki_sha256.clone(),
            report: raw.get().to_owned(),
            collateral,
            gpu,
            registry: None,
            deployments,
            provenance,
        };
        let candidates = answer
            .model_attestations
            .iter()
            .zip(self.candidates)
            .map(|(raw, e)| part(raw, e.collateral, e.gpu, e.deployments, e.provenance))
            .collect();
        Ok((
            part(
                answer.gateway_attestation,
                self.collateral,
                None,
                Vec::new(),
                self.provenance,
            ),
            candidates,
        ))
    }
}

/// The answers kept in `dir`, as file paths.
fn answer_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name.starts_with(ANSWER_PREFIX) && name.ends_with(".json") {
            files.push(path);
        }
    }
    Ok(files)
}

/// The answers at `path`, oldest first: every answer of a directory `gateway fetch` fills, or one
/// saved answer.
pub fn answers(path: &Path) -> Result<Vec<Bundle>> {
    if path.is_file() {
        return Ok(vec![Bundle::read(path)?]);
    }
    let mut answers = answer_files(path)?
        .iter()
        .map(|p| Bundle::read(p))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        !answers.is_empty(),
        "{} holds no gateway answer",
        path.display()
    );
    answers.sort_by_key(|a| a.fetched_at);
    Ok(answers)
}

/// What changed in the gateway's compose from the newest answer at `previous` (the previous gateway
/// entry's evidence) to the newest at `now`.
pub fn since(previous: &Path, now: &Path) -> Result<Vec<Change>> {
    let newest = |path: &Path| -> Result<String> {
        let answer = answers(path)?
            .pop()
            .with_context(|| format!("{} holds no gateway answer", path.display()))?;
        answer.compose()
    };
    compose::changes(&newest(previous)?, &newest(now)?)
}

/// What `save` left in the directory.
pub struct Saved {
    pub path: PathBuf,
    /// Fetch times of the earlier answers kept, oldest first.
    pub kept: Vec<u64>,
    /// Answers removed for being 24 hours old.
    pub dropped: usize,
}

/// Writes `answer` into `dir`, next to the answers of the last 24 hours, and removes older ones.
pub fn save(dir: &Path, answer: &Bundle, now: u64) -> Result<Saved> {
    ensure!(
        !dir.is_file(),
        "{} is a file; gateway answers are kept in a directory",
        dir.display()
    );
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let (mut kept, mut dropped) = (Vec::new(), 0);
    for path in answer_files(dir)? {
        let earlier = Bundle::read(&path)?;
        ensure!(
            earlier.model == answer.model && earlier.host == answer.host,
            "{} holds answers for {} on {}, not {}",
            dir.display(),
            earlier.model,
            earlier.host,
            answer.model
        );
        if earlier.fetched_at.saturating_add(MAX_AGE_SECS) > now {
            kept.push(earlier.fetched_at);
        } else {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            dropped += 1;
        }
    }
    let path = dir.join(format!("{ANSWER_PREFIX}{}.json", answer.fetched_at));
    ensure!(!path.exists(), "{} exists already", path.display());
    answer.write(&path)?;
    kept.sort_unstable();
    Ok(Saved {
        path,
        kept,
        dropped,
    })
}

/// Who a candidate is across answers: its instance, its compose and the TLS key its report binds.
type Identity = (String, String, Option<String>);

/// Each check's status, in the review's order.
type Outcome = Vec<(&'static str, Status)>;

/// The candidates of an earlier answer, reviewed the same way as the newest one.
struct Earlier {
    fetched_at: u64,
    listings: Vec<(Identity, Outcome)>,
}

fn identity(review: &review::Review) -> Identity {
    (
        review.facts.instance_id.clone(),
        review.facts.compose_hash.clone(),
        review.facts.tls_key.clone(),
    )
}

fn outcome(review: &review::Review) -> Outcome {
    review.checks.iter().map(|c| (c.id, c.status)).collect()
}

fn hours(secs: u64) -> String {
    format!("{:.1} h", secs as f64 / 3600.0)
}

/// Passes when the answers that list this machine with the same review span at least
/// `MIN_SPAN_SECS`; a machine seen once, or only within a shorter span, warns.
fn listed_repeatedly(candidate: &review::Review, at: u64, earlier: &[Earlier]) -> Check {
    let (identity, outcome) = (identity(candidate), outcome(candidate));
    let (mut first, mut answers, mut differing) = (at, 1, 0);
    for answer in earlier {
        let mut same_machine = answer
            .listings
            .iter()
            .filter(|(i, _)| *i == identity)
            .peekable();
        if same_machine.peek().is_none() {
            continue;
        }
        if same_machine.any(|(_, o)| *o == outcome) {
            first = first.min(answer.fetched_at);
            answers += 1;
        } else {
            differing += 1;
        }
    }
    let span = at - first;
    let status = if span >= MIN_SPAN_SECS {
        Status::Pass
    } else {
        Status::Warn
    };
    let total = earlier.len() + 1;
    let mut detail = match (answers, total) {
        (1, 1) => "listed only by this answer within 24 hours".to_owned(),
        (1, m) => format!("listed only by this answer, of {m} within 24 hours"),
        (n, m) => format!(
            "listed with the same review by {n} of {m} answers over {} within 24 hours",
            hours(span)
        ),
    };
    if status == Status::Warn && answers > 1 {
        detail.push_str(&format!(
            "; the listings must span {}",
            hours(MIN_SPAN_SECS)
        ));
    }
    if differing > 0 {
        detail.push_str(&format!(
            "; {differing} earlier answer(s) listed it with a different review"
        ));
    }
    Check::new(5, "listed_repeatedly", status, detail)
}

/// The report's `model_name` is the serving machine's own claim; the quote does not cover it.
fn model_requested(report: &Report, model: &str) -> Check {
    let (status, detail) = match report.model_name.as_deref() {
        Some(name) if name == model => (Status::Pass, format!("the candidate names {name}")),
        Some(name) => (
            Status::Fail,
            format!("the candidate names {name}, not the requested {model}"),
        ),
        None => (Status::Fail, "the candidate names no model".to_owned()),
    };
    Check::new(5, "model_requested", status, detail)
}

#[derive(Debug, Serialize)]
pub struct Review {
    pub watcher: &'static str,
    pub host: String,
    pub model: String,
    pub fetched_at: u64,
    pub nonce: String,
    /// The key of the client's connection to the gateway.
    pub peer_spki_sha256: String,
    pub tier: Tier,
    /// Checks on the route as a whole, beyond any one machine.
    pub route: Vec<Check>,
    /// Fetch times of the earlier answers within 24 hours that `listed_repeatedly` counted from.
    pub earlier: Vec<u64>,
    pub gateway: review::Review,
    pub candidates: Vec<review::Review>,
}

fn route_checks(listings: usize, machines: usize, disagreeing: &[String]) -> Vec<Check> {
    let present = match listings {
        0 => Check::new(
            12,
            "candidates",
            Status::Unknown,
            "the answer has no model evidence",
        ),
        n if n == machines => Check::new(
            12,
            "candidates",
            Status::Pass,
            format!("{n} candidate machine(s)"),
        ),
        n => {
            let (status, repeats) = if disagreeing.is_empty() {
                (Status::Pass, "each repeat gave the same results".to_owned())
            } else {
                let ids: Vec<&str> = disagreeing.iter().map(|id| short(id)).collect();
                let note = format!(
                    "the listings of {} gave different results, of which each check keeps the worst",
                    ids.join(", ")
                );
                (Status::Warn, note)
            };
            Check::new(
                12,
                "candidates",
                status,
                format!(
                    "{n} candidate listings of {machines} machine(s): the gateway lists a machine \
                     once for each context group it serves, and {repeats}"
                ),
            )
        }
    };
    vec![
        present,
        Check::new(
            12,
            "forwarding_observable",
            Status::Warn,
            "a client cannot see which machine the gateway forwards a request to; the candidates \
             are not an inventory of those machines",
        ),
    ]
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn failing(review: &review::Review) -> Vec<&'static str> {
    review
        .checks
        .iter()
        .filter(|c| c.status == Status::Fail)
        .map(|c| c.id)
        .collect()
}

/// What sets `replica` apart from the reviewed gateway: its compose, OS image, TLS key or a check.
fn differences(reviewed: &review::Review, replica: &review::Review) -> Vec<String> {
    let (a, b) = (&reviewed.facts, &replica.facts);
    let mut out = Vec::new();
    if a.compose_hash != b.compose_hash {
        out.push(format!("compose {}", short(&b.compose_hash)));
    }
    if a.os_image_hash != b.os_image_hash {
        out.push(format!("OS image {}", short(&b.os_image_hash)));
    }
    if a.tls_key != b.tls_key {
        out.push("TLS key".to_owned());
    }
    let (ours, theirs) = (outcome(reviewed), outcome(replica));
    let mut checks: Vec<&str> = ours
        .iter()
        .filter(|o| !theirs.contains(o))
        .chain(theirs.iter().filter(|t| !ours.contains(t)))
        .map(|(id, _)| *id)
        .collect();
    checks.dedup();
    if !checks.is_empty() {
        out.push(format!("checks {}", checks.join(", ")));
    }
    out
}

/// Every gateway machine among the answers of the last 24 hours, each reviewed as the newest is:
/// passes when all give its review, warns when one differs, fails when one fails on its own.
fn replicas_check(reviewed: &review::Review, earlier: &[review::Review]) -> Check {
    let mut seen = vec![(reviewed.facts.instance_id.as_str(), 1)];
    let (mut status, mut notes) = (Status::Pass, Vec::<String>::new());
    for replica in earlier.iter().rev() {
        let id = replica.facts.instance_id.as_str();
        match seen.iter_mut().find(|(i, _)| *i == id) {
            Some((_, answers)) => *answers += 1,
            None => seen.push((id, 1)),
        }
        let (fails, differs) = (failing(replica), differences(reviewed, replica));
        let note = if !fails.is_empty() {
            status = Status::Fail;
            format!("{} fails {}", short(id), fails.join(", "))
        } else if !differs.is_empty() {
            if status == Status::Pass {
                status = Status::Warn;
            }
            format!("{} differs: {}", short(id), differs.join(", "))
        } else {
            continue;
        };
        if !notes.contains(&note) {
            notes.push(note);
        }
    }
    let total = earlier.len() + 1;
    let names = seen
        .iter()
        .map(|(i, answers)| format!("{} ({answers} of {total})", short(i)))
        .collect::<Vec<_>>()
        .join(", ");
    let mut detail = match seen.len() {
        1 => format!("1 gateway machine gave the {total} answer(s) within 24 hours: {names}"),
        n => format!(
            "{n} gateway machines gave the {total} answers within 24 hours, each reviewed: {names}"
        ),
    };
    match (notes.is_empty(), earlier.is_empty()) {
        (true, true) => {}
        (true, false) => detail.push_str("; all give the reviewed gateway's review"),
        (false, _) => {
            detail.push_str("; ");
            detail.push_str(&notes.join("; "));
        }
    }
    Check::new(12, "gateway_replicas", status, detail)
}

/// The reviewed gateway's tier, lowered by a replica that fails on its own, not by one that only differs.
fn replicas_tier(reviewed: &review::Review, earlier: &[review::Review]) -> Tier {
    let failed = earlier.iter().filter(|r| !failing(r).is_empty());
    Tier::worst(std::iter::once(reviewed.tier).chain(failed.map(|r| r.tier)))
}

/// The worst of the gateway's and the candidates' tiers, never above `warning`, and no
/// verdict without a candidate.
fn route_tier(gateway: Tier, candidates: &[Tier]) -> Tier {
    let empty = candidates.is_empty().then_some(Tier::None);
    let worst = Tier::worst(
        std::iter::once(gateway)
            .chain(candidates.iter().copied())
            .chain(empty),
    );
    match worst {
        Tier::Affirming => Tier::Warning,
        other => other,
    }
}

/// The gateway machine and each candidate of one answer; the candidates are reviewed without
/// `listed_repeatedly`, which needs the other answers.
type Reviewed = (bundle::Bundle, review::Review);

fn candidates_of(answer: Bundle, images: &Images) -> Result<(bundle::Bundle, Vec<Reviewed>)> {
    let model = answer.model.clone();
    let (gateway, candidates) = answer.machines()?;
    let candidates = candidates
        .into_iter()
        .map(|c| {
            let extra = vec![model_requested(&Report::parse(&c.report)?, &model)];
            let review = review::machine(&c, images, Role::Candidate, extra)?;
            Ok((c, review))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((gateway, candidates))
}

fn with(mut candidate: review::Review, check: Check) -> review::Review {
    candidate.checks.push(check);
    candidate.checks.sort_by_key(|c| c.link);
    candidate.tier = verdict::tier(&candidate.checks, &verdict::CANDIDATE);
    candidate
}

/// Reviews the newest of `answers` (one model's gateway answers) and counts, for each of its
/// candidates, the earlier answers within 24 hours that list it with the same review. With
/// `previous`, each candidate's launcher log is also compared with the current entry's.
/// Deterministic: the same answers and previous logs give the same review.
pub fn review(
    mut answers: Vec<Bundle>,
    images: &Images,
    previous: Option<&history::Previous>,
) -> Result<Review> {
    answers.sort_by_key(|a| a.fetched_at);
    let latest = answers.pop().context("no gateway answer to review")?;
    let (host, model, fetched_at) = (latest.host.clone(), latest.model.clone(), latest.fetched_at);
    let (nonce, peer_spki_sha256) = (latest.nonce.clone(), latest.peer_spki_sha256.clone());
    let earlier = answers
        .into_iter()
        .filter(|a| a.fetched_at < fetched_at && fetched_at - a.fetched_at < MAX_AGE_SECS)
        .map(|a| {
            ensure!(
                a.model == model && a.host == host,
                "an earlier answer is for {} on {}, not {model}",
                a.model,
                a.host
            );
            let at = a.fetched_at;
            let (gateway, candidates) = candidates_of(a, images)?;
            let gateway = review::machine(&gateway, images, Role::Gateway, Vec::new())?;
            let listings = candidates
                .iter()
                .map(|(_, c)| (identity(c), outcome(c)))
                .collect();
            Ok((
                Earlier {
                    fetched_at: at,
                    listings,
                },
                gateway,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let (earlier, replicas): (Vec<Earlier>, Vec<review::Review>) = earlier.into_iter().unzip();
    let (gateway, candidates) = candidates_of(latest, images)?;
    let gateway = review::machine(&gateway, images, Role::Gateway, Vec::new())?;
    let gateway_tier = replicas_tier(&gateway, &replicas);
    let candidates: Vec<review::Review> = candidates
        .into_iter()
        .map(|(bundle, c)| {
            let listing = listed_repeatedly(&c, fetched_at, &earlier);
            let listed = with(c, listing);
            match previous {
                Some(p) => with(listed, history::check(&history::of_bundle(p, &bundle))),
                None => listed,
            }
        })
        .collect();
    let listings = candidates.len();
    let (candidates, disagreeing) = distinct(candidates)?;
    let tiers: Vec<Tier> = candidates.iter().map(|c| c.tier).collect();
    Ok(Review {
        watcher: concat!("sealed-review-watcher/", env!("CARGO_PKG_VERSION")),
        host,
        model,
        fetched_at,
        nonce,
        peer_spki_sha256,
        tier: route_tier(gateway_tier, &tiers),
        route: route_checks(listings, candidates.len(), &disagreeing)
            .into_iter()
            .chain(std::iter::once(replicas_check(&gateway, &replicas)))
            .collect(),
        earlier: earlier.iter().map(|e| e.fetched_at).collect(),
        gateway,
        candidates,
    })
}

/// One review per machine, in the answer's order, and the machines whose listings disagree. The
/// gateway lists a machine once for each context group it serves. Its listings must agree on every
/// fact, the signed measurements and the keys among them; where only their checks differ, each
/// check keeps its worst result.
pub(crate) fn distinct(listed: Vec<review::Review>) -> Result<(Vec<review::Review>, Vec<String>)> {
    let mut machines: Vec<Vec<review::Review>> = Vec::with_capacity(listed.len());
    for candidate in listed {
        let same = machines.iter_mut().find(|m| {
            m[0].facts.instance_id == candidate.facts.instance_id
                && m[0].facts.tls_key == candidate.facts.tls_key
        });
        match same {
            None => machines.push(vec![candidate]),
            Some(listings) => listings.push(candidate),
        }
    }
    let mut disagreeing = Vec::new();
    let kept = machines
        .into_iter()
        .map(|listings| {
            let (review, agree) = merged(listings)?;
            if !agree {
                disagreeing.push(review.facts.instance_id.clone());
            }
            Ok(review)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((kept, disagreeing))
}

/// The review without its results: what every listing of one machine must have in common.
fn common(review: &review::Review) -> Result<serde_json::Value> {
    let mut value = serde_json::to_value(review)?;
    let fields = value.as_object_mut().context("a review is an object")?;
    fields.remove("checks");
    fields.remove("tier");
    fields.insert(
        "ran".into(),
        review
            .checks
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>()
            .into(),
    );
    Ok(value)
}

/// One machine's listings as one review, and whether every check gave them the same status.
fn merged(mut listings: Vec<review::Review>) -> Result<(review::Review, bool)> {
    let mut kept = listings.remove(0);
    let expected = common(&kept)?;
    for listing in &listings {
        ensure!(
            common(listing)? == expected,
            "machine {} is listed more than once with different facts",
            kept.facts.instance_id
        );
    }
    let mut agree = true;
    for (i, check) in kept.checks.iter_mut().enumerate() {
        let mut results: Vec<Check> = vec![check.clone()];
        for listing in &listings {
            let other = &listing.checks[i];
            let known = results.iter().any(|r| {
                (r.status, &r.detail, &r.services) == (other.status, &other.detail, &other.services)
            });
            if !known {
                results.push(other.clone());
            }
        }
        if results.len() == 1 {
            continue;
        }
        agree &= results.iter().all(|r| r.status == results[0].status);
        results.sort_by_key(|r| std::cmp::Reverse(r.status.rank()));
        *check = results.remove(0);
        for other in results {
            check.detail.push_str(&format!(
                "; another listing of this machine in the same answer: {}, {}",
                other.status.name(),
                other.detail
            ));
        }
    }
    if !agree {
        kept.tier = verdict::tier(&kept.checks, &verdict::CANDIDATE);
    }
    Ok((kept, agree))
}

#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;

    const MODEL: &str = "vendor/model-1";
    const ROUTE: &str = "cloud-api.near.ai/vendor/model-1";

    fn report(model: Option<&str>, fingerprint: Option<&str>) -> Report {
        let mut value = serde_json::json!({
            "signing_address": "0x01",
            "signing_algo": "ecdsa",
            "request_nonce": "00",
            "intel_quote": "",
            "info": {
                "app_id": "a", "instance_id": "i", "app_name": "n", "vm_config": "{}",
                "tcb_info": { "app_compose": "{}", "event_log": [] },
            },
        });
        if let Some(m) = model {
            value["model_name"] = m.into();
        }
        if let Some(fp) = fingerprint {
            value["tls_cert_fingerprint"] = fp.into();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn route_is_at_most_warning() {
        use Tier::*;
        assert_eq!(route_tier(Affirming, &[Affirming, Affirming]), Warning);
        assert_eq!(route_tier(Warning, &[Affirming]), Warning);
        assert_eq!(route_tier(Affirming, &[None, Affirming]), None);
        assert_eq!(route_tier(Contraindicated, &[None]), Contraindicated);
        assert_eq!(route_tier(Affirming, &[]), None);
    }

    #[test]
    fn repeated_listings_are_named_on_the_route() {
        let detail = |listings, machines| route_checks(listings, machines, &[]).remove(0).detail;
        assert_eq!(detail(3, 3), "3 candidate machine(s)");
        assert!(detail(4, 3).starts_with("4 candidate listings of 3 machine(s): "));
        assert_eq!(route_checks(0, 0, &[])[0].status, Status::Unknown);
        assert_eq!(route_checks(4, 3, &[])[0].status, Status::Pass);
        let named = route_checks(4, 3, &["19aea1693533".to_owned()]).remove(0);
        assert_eq!(named.status, Status::Warn);
        assert!(
            named.detail.contains("the listings of 19aea169 gave"),
            "{}",
            named.detail
        );
    }

    const AT: u64 = 1_800_000_000;

    fn listing(instance: &str, tls: &str) -> review::Review {
        review::sample(instance, Some(tls.repeat(32)), AT)
    }

    fn earlier(age: u64, candidates: &[review::Review]) -> Earlier {
        Earlier {
            fetched_at: AT - age,
            listings: candidates
                .iter()
                .map(|c| (identity(c), outcome(c)))
                .collect(),
        }
    }

    #[test]
    fn a_machine_listed_hours_apart_with_the_same_review_passes() {
        let machine = listing("model-1", "cc");
        let check = listed_repeatedly(
            &machine,
            AT,
            &[earlier(3 * 3600, slice::from_ref(&machine))],
        );
        assert_eq!(check.status, Status::Pass);
        assert_eq!(
            check.detail,
            "listed with the same review by 2 of 2 answers over 3.0 h within 24 hours"
        );
    }

    #[test]
    fn a_machine_seen_once_or_too_briefly_warns() {
        let machine = listing("model-1", "cc");
        let once = listed_repeatedly(
            &machine,
            AT,
            &[earlier(3 * 3600, &[listing("model-2", "dd")])],
        );
        assert_eq!(once.status, Status::Warn);
        assert_eq!(
            once.detail,
            "listed only by this answer, of 2 within 24 hours"
        );
        let alone = listed_repeatedly(&machine, AT, &[]);
        assert_eq!(alone.detail, "listed only by this answer within 24 hours");
        let brief = listed_repeatedly(&machine, AT, &[earlier(3600, slice::from_ref(&machine))]);
        assert_eq!(brief.status, Status::Warn);
        assert!(
            brief.detail.ends_with("the listings must span 2.0 h"),
            "{}",
            brief.detail
        );
    }

    #[test]
    fn a_listing_with_another_review_or_key_does_not_count() {
        let machine = listing("model-1", "cc");
        let mut changed = listing("model-1", "cc");
        changed.checks[0].status = Status::Fail;
        let other_key = listing("model-1", "ee");
        let check = listed_repeatedly(
            &machine,
            AT,
            &[
                earlier(5 * 3600, &[changed]),
                earlier(4 * 3600, &[other_key]),
            ],
        );
        assert_eq!(check.status, Status::Warn);
        assert!(
            check
                .detail
                .ends_with("1 earlier answer(s) listed it with a different review"),
            "{}",
            check.detail
        );
    }

    #[test]
    fn the_listing_decides_the_candidate_tier() {
        let pass = |age| {
            let machine = listing("model-1", "cc");
            let earlier = [earlier(age, slice::from_ref(&machine))];
            let listing = listed_repeatedly(&machine, AT, &earlier);
            with(machine, listing)
        };
        let checks = |r: &review::Review| r.checks.iter().map(|c| c.id).collect::<Vec<_>>();
        let repeated = pass(3 * 3600);
        assert_eq!(checks(&repeated).last(), Some(&"listed_repeatedly"));
        assert_eq!(repeated.tier, Tier::Affirming);
        assert_eq!(
            pass(600).tier,
            Tier::Warning,
            "seen too briefly warns, not none"
        );
    }

    fn gateway_machine(instance: &str) -> review::Review {
        review::sample(instance, Some("0b".repeat(32)), AT)
    }

    #[test]
    fn one_gateway_machine_is_named() {
        let check = replicas_check(&gateway_machine("70b8203c95f2"), &[]);
        assert_eq!(check.status, Status::Pass);
        assert_eq!(
            check.detail,
            "1 gateway machine gave the 1 answer(s) within 24 hours: 70b8203c (1 of 1)"
        );
    }

    #[test]
    fn replicas_with_the_same_review_pass_and_are_each_named() {
        let earlier = [
            gateway_machine("f4f07f9febb0"),
            gateway_machine("665b98ffa369"),
            gateway_machine("f4f07f9febb0"),
        ];
        let check = replicas_check(&gateway_machine("70b8203c95f2"), &earlier);
        assert_eq!(check.status, Status::Pass);
        assert_eq!(
            check.detail,
            "3 gateway machines gave the 4 answers within 24 hours, each reviewed: 70b8203c (1 of 4), \
             f4f07f9f (2 of 4), 665b98ff (1 of 4); all give the reviewed gateway's review"
        );
    }

    #[test]
    fn a_replica_on_another_compose_warns_and_names_what_differs() {
        let mut other = gateway_machine("f4f07f9febb0");
        other.facts.compose_hash = "df993ef7".repeat(8);
        other.checks[0].status = Status::Warn;
        let check = replicas_check(&gateway_machine("70b8203c95f2"), &[other]);
        assert_eq!(check.status, Status::Warn);
        let first = gateway_machine("x").checks[0].id;
        assert!(
            check.detail.ends_with(&format!(
                "f4f07f9f differs: compose df993ef7, checks {first}"
            )),
            "{}",
            check.detail
        );
    }

    #[test]
    fn a_replica_failing_on_its_own_fails_and_lowers_the_route() {
        let failed = || {
            let mut f = gateway_machine("f4f07f9febb0");
            f.checks[0].status = Status::Fail;
            f.tier = Tier::Contraindicated;
            f
        };
        let differing = |tier| {
            let mut d = gateway_machine("665b98ffa369");
            d.facts.os_image_hash = "45".repeat(32);
            d.tier = tier;
            d
        };
        let mut reviewed = gateway_machine("70b8203c95f2");
        reviewed.tier = Tier::Affirming;
        assert_eq!(
            replicas_tier(&reviewed, &[differing(Tier::None)]),
            Tier::Affirming,
            "a replica that only differs does not lower the gateway"
        );
        let check = replicas_check(&reviewed, &[failed(), differing(Tier::Affirming)]);
        assert_eq!(check.status, Status::Fail);
        assert!(check.detail.contains("665b98ff differs: OS image 45454545"));
        assert!(check.detail.contains("f4f07f9f fails "));
        assert_eq!(replicas_tier(&reviewed, &[failed()]), Tier::Contraindicated);
    }

    fn answer(model: &str, fetched_at: u64) -> Bundle {
        Bundle {
            host: HOST.into(),
            model: model.into(),
            fetched_at,
            nonce: "00".repeat(32),
            peer_spki_sha256: "aa".repeat(32),
            report: "{}".into(),
            collateral: Vec::new(),
            candidates: Vec::new(),
            provenance: Vec::new(),
        }
    }

    #[test]
    fn answers_stay_24_hours_in_their_directory() {
        let dir = std::env::temp_dir().join(format!("sr-gateway-answers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        save(&dir, &answer(MODEL, AT - MAX_AGE_SECS), AT - MAX_AGE_SECS).unwrap();
        save(&dir, &answer(MODEL, AT - 3600), AT - 3600).unwrap();
        let saved = save(&dir, &answer(MODEL, AT), AT).unwrap();
        assert_eq!((saved.kept, saved.dropped), (vec![AT - 3600], 1));
        let times: Vec<u64> = answers(&dir)
            .unwrap()
            .iter()
            .map(|a| a.fetched_at)
            .collect();
        assert_eq!(times, [AT - 3600, AT]);
        assert_eq!(
            answers(&saved.path).unwrap().len(),
            1,
            "one saved answer reads too"
        );
        assert!(save(&dir, &answer("org/other", AT + 1), AT + 1).is_err());
        assert!(save(&saved.path, &answer(MODEL, AT + 2), AT + 2).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn candidate_must_serve_the_requested_model() {
        let status = |m| model_requested(&report(m, None), MODEL).status;
        assert_eq!(status(Some(MODEL)), Status::Pass);
        assert_eq!(status(Some("org/other")), Status::Fail);
        assert_eq!(status(None), Status::Fail);
    }

    #[test]
    fn model_name_is_checked_before_it_reaches_the_url() {
        assert!(url(MODEL, "00").is_ok());
        assert!(url("a&nonce=00", "00").is_err());
        assert!(url("", "00").is_err());
    }

    #[test]
    fn the_default_route_is_the_model_through_the_gateway() {
        assert_eq!(crate::gate::connect(ROUTE), (HOST, Some(MODEL)));
    }
}
