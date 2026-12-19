use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use reqwest::header::ACCEPT;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::bundle::{self, Collateral, Gpu, MAX_AGE_SECS};
use crate::compose;
use crate::drift::Change;
use crate::fetch;
use crate::image::Images;
use crate::report::Report;
use crate::review::{self, Role};
use crate::verdict::{self, Check, Status, Tier};

/// NEAR's gateway, which NEAR recommends to its users over the direct model hosts.
pub const HOST: &str = "cloud-api.near.ai";

/// The model the watcher reviews by default, and its feed name through the gateway: `<HOST>/<MODEL>`.
pub const MODEL: &str = "z-ai/glm-5.3-flash";
pub const ROUTE: &str = "cloud-api.near.ai/z-ai/glm-5.3-flash";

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
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub collateral: Vec<Collateral>,
    #[serde(default)]
    pub gpu: Option<Gpu>,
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

fn url(model: &str, nonce: &str) -> Result<String> {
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

fn answer_request(client: &reqwest::Client, url: &str) -> reqwest::RequestBuilder {
    client
        .get(url)
        .header(ACCEPT, "application/json")
        .header("x-no-aliasing", "true")
}

/// Fetches the gateway's answer for `model` with our nonce, without an API key, then the collateral
/// for every quote in it and NRAS's verdict on each candidate's GPU evidence.
pub async fn fetch(model: &str) -> Result<Bundle> {
    let client = fetch::client()?;
    let nonce = fetch::new_nonce()?;
    let url = url(model, &nonce)?;
    let response = fetch::send_rate_limited(|| answer_request(&client, &url), HOST).await?;
    let (report, peer_spki_sha256) = fetch::body_and_peer(response).await?;
    let fetched_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let answer = Answer::parse(&report)?;
    let (collateral, _) =
        fetch::evidence(&client, &Report::parse(answer.gateway_attestation.get())?).await?;
    let mut candidates = Vec::with_capacity(answer.model_attestations.len());
    for raw in &answer.model_attestations {
        let (collateral, gpu) = fetch::evidence(&client, &Report::parse(raw.get())?).await?;
        candidates.push(Evidence { collateral, gpu });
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

    /// The compose the gateway machine measured.
    pub fn compose(&self) -> Result<String> {
        let answer = Answer::parse(&self.report)?;
        Ok(Report::parse(answer.gateway_attestation.get())?
            .info
            .tcb_info
            .app_compose)
    }

    /// The gateway machine and each candidate as a machine bundle, with this answer's nonce and time.
    fn machines(self) -> Result<(bundle::Bundle, Vec<bundle::Bundle>)> {
        let answer = Answer::parse(&self.report)?;
        ensure!(
            answer.model_attestations.len() == self.candidates.len(),
            "{} candidates in the answer, evidence for {}",
            answer.model_attestations.len(),
            self.candidates.len()
        );
        let part = |raw: &RawValue, collateral, gpu| bundle::Bundle {
            host: self.host.clone(),
            fetched_at: self.fetched_at,
            nonce: self.nonce.clone(),
            peer_spki_sha256: self.peer_spki_sha256.clone(),
            report: raw.get().to_owned(),
            collateral,
            gpu,
            registry: None,
        };
        let candidates = answer
            .model_attestations
            .iter()
            .zip(self.candidates)
            .map(|(raw, e)| part(raw, e.collateral, e.gpu))
            .collect();
        Ok((
            part(answer.gateway_attestation, self.collateral, None),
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
    let mut detail = match answers {
        1 => "listed only by this answer within 24 hours".to_owned(),
        n => format!(
            "listed with the same review by {n} answers over {} within 24 hours",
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

fn route_checks(listings: usize, machines: usize) -> Vec<Check> {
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
        n => Check::new(
            12,
            "candidates",
            Status::Pass,
            format!(
                "{n} candidate listings of {machines} machine(s): the gateway lists a machine once \
                 for each context group it serves, and each repeat gave the same review"
            ),
        ),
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
fn candidates_of(answer: Bundle, images: &Images) -> Result<(bundle::Bundle, Vec<review::Review>)> {
    let model = answer.model.clone();
    let (gateway, candidates) = answer.machines()?;
    let candidates = candidates
        .iter()
        .map(|c| {
            let extra = vec![model_requested(&Report::parse(&c.report)?, &model)];
            review::machine(c, images, Role::Candidate, extra)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((gateway, candidates))
}

fn with_listing(mut candidate: review::Review, at: u64, earlier: &[Earlier]) -> review::Review {
    candidate
        .checks
        .push(listed_repeatedly(&candidate, at, earlier));
    candidate.checks.sort_by_key(|c| c.link);
    candidate.tier = verdict::tier(&candidate.checks, &verdict::CANDIDATE);
    candidate
}

/// Reviews the newest of `answers` (one model's gateway answers) and counts, for each of its
/// candidates, the earlier answers within 24 hours that list it with the same review.
/// Deterministic: the same answers give the same review.
pub fn review(mut answers: Vec<Bundle>, images: &Images) -> Result<Review> {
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
            let (_, candidates) = candidates_of(a, images)?;
            Ok(Earlier {
                fetched_at: at,
                listings: candidates
                    .iter()
                    .map(|c| (identity(c), outcome(c)))
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let (gateway, candidates) = candidates_of(latest, images)?;
    let gateway = review::machine(&gateway, images, Role::Gateway, Vec::new())?;
    let candidates: Vec<review::Review> = candidates
        .into_iter()
        .map(|c| with_listing(c, fetched_at, &earlier))
        .collect();
    let listings = candidates.len();
    let candidates = distinct(candidates)?;
    let tiers: Vec<Tier> = candidates.iter().map(|c| c.tier).collect();
    Ok(Review {
        watcher: concat!("sealed-review-watcher/", env!("CARGO_PKG_VERSION")),
        host,
        model,
        fetched_at,
        nonce,
        peer_spki_sha256,
        tier: route_tier(gateway.tier, &tiers),
        route: route_checks(listings, candidates.len()),
        earlier: earlier.iter().map(|e| e.fetched_at).collect(),
        gateway,
        candidates,
    })
}

/// One review per machine, in the answer's order. The gateway lists a machine once for each context
/// group it serves; a repeat is dropped only when its review is the same in every field.
pub(crate) fn distinct(listed: Vec<review::Review>) -> Result<Vec<review::Review>> {
    let mut kept: Vec<(serde_json::Value, review::Review)> = Vec::with_capacity(listed.len());
    for candidate in listed {
        let value = serde_json::to_value(&candidate)?;
        let first = kept.iter().find(|(_, k)| {
            k.facts.instance_id == candidate.facts.instance_id
                && k.facts.tls_key == candidate.facts.tls_key
        });
        match first {
            None => kept.push((value, candidate)),
            Some((first, _)) => ensure!(
                *first == value,
                "machine {} is listed more than once with different reviews",
                candidate.facts.instance_id
            ),
        }
    }
    Ok(kept.into_iter().map(|(_, review)| review).collect())
}

#[cfg(test)]
mod tests {
    use std::slice;

    use super::*;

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
        let detail = |listings, machines| route_checks(listings, machines).remove(0).detail;
        assert_eq!(detail(3, 3), "3 candidate machine(s)");
        assert!(detail(4, 3).starts_with("4 candidate listings of 3 machine(s): "));
        assert_eq!(route_checks(0, 0)[0].status, Status::Unknown);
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
            "listed with the same review by 2 answers over 3.0 h within 24 hours"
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
        assert_eq!(once.detail, "listed only by this answer within 24 hours");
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
            with_listing(machine, AT, &earlier)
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
