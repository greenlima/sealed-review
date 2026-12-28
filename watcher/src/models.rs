//! NEAR's sealed models: the gateway's catalog, an attestation answer asked for every model but
//! those a third party attests itself, and the sealed ones, whoever owns them, grouped by the
//! machine each answer names, with the deployments its launcher log leaves running, and the models
//! the catalog deprecates. A model is sealed by its answer, not by its owner. A listing, not a
//! review: the model name, the machine's info and the log are as the answers state,
//! unchecked against the quote; each machine's review is `gateway check`'s. Against an earlier saved
//! run it names the models and machines that came or went.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use reqwest::header::ACCEPT;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::envelope::Evidence;
use crate::launcher::{self, Deployment};
use crate::{fetch, gateway, routes};

const CATALOG_URL: &str = "https://cloud-api.near.ai/v1/models";
/// The catalog's `owned_by` for the models NEAR serves on its own machines.
const OWN: &str = "nearai";
/// The catalog's `owned_by` for the models a third party serves under its own attestation.
const THIRD_PARTY: &str = "attested 3p";

/// The catalog and every answer as received, so a listing can be re-run offline.
#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub fetched_at: u64,
    /// The gateway's catalog exactly as received.
    pub catalog: String,
    pub asked: BTreeMap<String, Asked>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asked {
    /// The gateway's answer exactly as received.
    Answer(String),
    Refused {
        status: u16,
        message: String,
    },
}

#[derive(Deserialize)]
struct Catalog {
    data: Vec<Offered>,
}

#[derive(Deserialize)]
struct Offered {
    id: String,
    owned_by: String,
    #[serde(default)]
    deprecation_date: Option<String>,
    #[serde(default)]
    successor_model_id: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    model_attestations: Vec<Attestation>,
}

#[derive(Deserialize)]
struct Attestation {
    model_name: Option<String>,
    info: Info,
    compose_manager_attestation: Option<LauncherLog>,
    #[serde(default, deserialize_with = "crate::report::present")]
    dstack_attestation: Option<Value>,
}

#[derive(Default, Deserialize)]
struct LauncherLog {
    #[serde(default)]
    actions: Vec<Value>,
}

/// A machine as one answer names it, with its launcher's actions.
struct Named {
    info: Info,
    actions: Vec<Value>,
    sdk_only: bool,
    evidence: Option<Evidence>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Info {
    pub instance_id: String,
    pub app_name: String,
    pub compose_hash: String,
    pub os_image_hash: String,
}

#[derive(Deserialize)]
struct Refusal {
    error: RefusalError,
}

#[derive(Deserialize)]
struct RefusalError {
    message: String,
}

#[derive(Serialize)]
pub struct Listing {
    pub fetched_at: u64,
    /// Models in the gateway's catalog.
    pub catalog: usize,
    /// Most models first.
    pub machines: Vec<Machine>,
    pub sealed: Vec<Sealed>,
    pub excluded: Vec<Excluded>,
    /// Models the catalog gives a deprecation date, sealed or not.
    pub deprecated: Vec<Deprecated>,
    /// Models in the feed's list of routes that are not sealed in this run.
    pub listed_unsealed: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_previous: Option<Since>,
}

#[derive(Serialize)]
pub struct Machine {
    #[serde(flatten)]
    pub info: Info,
    pub models: Vec<String>,
    /// Actions in the longest launcher log any answer gave for the machine.
    pub actions: usize,
    /// What that log leaves running: the deployment files and their services.
    pub deployments: Vec<Deployment>,
    /// An answer for it carries `dstack_attestation`, which NEAR verifies with its SDK only, so
    /// no review by this build passes it.
    pub sdk_only: bool,
    /// What the first such answer's envelope states of itself, unverified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

#[derive(Serialize)]
pub struct Sealed {
    pub model: String,
    pub owned_by: String,
    /// The instance ids of the machines its answer names.
    pub machines: Vec<String>,
    /// In the feed's reviewed list of routes.
    pub listed: bool,
    /// Every machine its answer names carries `dstack_attestation`.
    pub sdk_only: bool,
}

#[derive(Serialize)]
pub struct Deprecated {
    pub model: String,
    /// As the catalog gives it.
    pub date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
    /// In the feed's reviewed list of routes.
    pub listed: bool,
}

#[derive(Serialize)]
pub struct Excluded {
    pub model: String,
    pub owned_by: String,
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// NEAR's own, but its answer names no machine serving it.
    NoReport,
    /// A third party's machine, under its own attestation, which this review does not cover.
    ThirdParty,
    /// Not NEAR's, and the gateway gives no TEE evidence for it: served at its vendor outside a
    /// TEE, only the gateway attested.
    Incognito,
}

/// What changed since an earlier saved run.
#[derive(Serialize)]
pub struct Since {
    pub previous_fetched_at: u64,
    /// In the catalog now, not then.
    pub models_added: Vec<String>,
    pub models_removed: Vec<String>,
    /// Sealed now, not then: new models and models that gained a machine.
    pub sealed_added: Vec<String>,
    pub sealed_removed: Vec<String>,
    pub machines_added: Vec<String>,
    pub machines_removed: Vec<String>,
    /// Given a deprecation date since.
    pub deprecated_added: Vec<String>,
}

impl Since {
    pub fn changed(&self) -> bool {
        [
            &self.models_added,
            &self.models_removed,
            &self.sealed_added,
            &self.sealed_removed,
            &self.machines_added,
            &self.machines_removed,
            &self.deprecated_added,
        ]
        .iter()
        .any(|list| !list.is_empty())
    }
}

impl Saved {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text)
            .with_context(|| format!("{} is no saved models run", path.display()))
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        std::fs::write(path, serde_json::to_string_pretty(self)?)
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// Fetches the gateway's catalog, then an answer for every model a third party does not attest
/// itself, without an API key.
pub async fn fetch() -> Result<Saved> {
    let client = fetch::client()?;
    let request = || client.get(CATALOG_URL).header(ACCEPT, "application/json");
    let catalog = fetch::capped(fetch::send_rate_limited(request, gateway::HOST).await?).await?;
    let fetched_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut asked = BTreeMap::new();
    for offered in parse_catalog(&catalog)?
        .data
        .iter()
        .filter(|o| o.owned_by != THIRD_PARTY)
    {
        asked.insert(offered.id.clone(), ask(&client, &offered.id).await?);
    }
    Ok(Saved {
        fetched_at,
        catalog,
        asked,
    })
}

async fn ask(client: &reqwest::Client, model: &str) -> Result<Asked> {
    let url = gateway::url(model, &fetch::new_nonce()?)?;
    let response =
        fetch::send_waiting(|| gateway::answer_request(client, &url), gateway::HOST).await?;
    let status = response.status();
    let body = fetch::capped(response).await?;
    if status.is_success() {
        return Ok(Asked::Answer(body));
    }
    let message = serde_json::from_str::<Refusal>(&body)
        .map(|r| r.error.message)
        .unwrap_or_else(|_| body.chars().take(200).collect());
    Ok(Asked::Refused {
        status: status.as_u16(),
        message,
    })
}

fn parse_catalog(text: &str) -> Result<Catalog> {
    serde_json::from_str(text).context("not the gateway's model catalog")
}

/// The machines an answer names for `model`, each once; a machine naming another model is left out.
fn serving(model: &str, raw: &str) -> Result<Vec<Named>> {
    let answer: Answer =
        serde_json::from_str(raw).with_context(|| format!("{model}: not a gateway answer"))?;
    let mut seen = BTreeSet::new();
    Ok(answer
        .model_attestations
        .into_iter()
        .filter(|a| a.model_name.as_deref().is_none_or(|name| name == model))
        .filter(|a| seen.insert(a.info.instance_id.clone()))
        .map(|a| Named {
            info: a.info,
            actions: a.compose_manager_attestation.unwrap_or_default().actions,
            sdk_only: a.dstack_attestation.is_some(),
            evidence: crate::report::evidence(a.dstack_attestation.as_ref()).and_then(Result::ok),
        })
        .collect())
}

fn machine(named: Named) -> Machine {
    Machine {
        actions: named.actions.len(),
        deployments: launcher::workload(&named.actions).deployments,
        info: named.info,
        models: Vec::new(),
        sdk_only: named.sdk_only,
        evidence: named.evidence,
    }
}

fn excluded(offered: &Offered, reason: Reason, detail: Option<String>) -> Excluded {
    Excluded {
        model: offered.id.clone(),
        owned_by: offered.owned_by.clone(),
        reason,
        detail,
    }
}

pub fn list(saved: &Saved) -> Result<Listing> {
    let catalog = parse_catalog(&saved.catalog)?;
    let mut machines: BTreeMap<String, Machine> = BTreeMap::new();
    let mut sealed = Vec::new();
    let mut out = Vec::new();
    let deprecated = catalog
        .data
        .iter()
        .filter_map(|o| {
            Some(Deprecated {
                model: o.id.clone(),
                date: o.deprecation_date.clone()?,
                successor: o.successor_model_id.clone(),
                listed: routes::listed(&o.id),
            })
        })
        .collect();
    for offered in &catalog.data {
        if offered.owned_by == THIRD_PARTY {
            out.push(excluded(offered, Reason::ThirdParty, None));
            continue;
        }
        let unsealed = match offered.owned_by == OWN {
            true => Reason::NoReport,
            false => Reason::Incognito,
        };
        let named = match saved.asked.get(&offered.id) {
            Some(Asked::Answer(raw)) => serving(&offered.id, raw)?,
            Some(Asked::Refused { status, message }) => {
                let detail = format!("HTTP {status}: {message}");
                out.push(excluded(offered, unsealed, Some(detail)));
                continue;
            }
            None if unsealed == Reason::Incognito => {
                out.push(excluded(offered, unsealed, None));
                continue;
            }
            None => bail!("no answer saved for {}", offered.id),
        };
        if named.is_empty() {
            let detail = "the answer names no machine serving it".to_owned();
            out.push(excluded(offered, unsealed, Some(detail)));
            continue;
        }
        sealed.push(Sealed {
            model: offered.id.clone(),
            owned_by: offered.owned_by.clone(),
            machines: named.iter().map(|n| n.info.instance_id.clone()).collect(),
            listed: routes::listed(&offered.id),
            sdk_only: named.iter().all(|n| n.sdk_only),
        });
        for n in named {
            let id = n.info.instance_id.clone();
            let (sdk_only, evidence) = (n.sdk_only, n.evidence.clone());
            let mut kept = match machines.remove(&id) {
                Some(known) if known.actions >= n.actions.len() => known,
                Some(known) => Machine {
                    models: known.models,
                    sdk_only: known.sdk_only,
                    evidence: known.evidence,
                    ..machine(n)
                },
                None => machine(n),
            };
            kept.models.push(offered.id.clone());
            kept.sdk_only |= sdk_only;
            kept.evidence = kept.evidence.or(evidence);
            machines.insert(id, kept);
        }
    }
    let mut machines: Vec<Machine> = machines.into_values().collect();
    machines.sort_by(|a, b| {
        b.models
            .len()
            .cmp(&a.models.len())
            .then_with(|| a.info.instance_id.cmp(&b.info.instance_id))
    });
    sealed.sort_by(|a, b| a.model.cmp(&b.model));
    out.sort_by(|a, b| a.reason.cmp(&b.reason).then_with(|| a.model.cmp(&b.model)));
    let listed_unsealed = routes::models()
        .iter()
        .filter(|m| !sealed.iter().any(|s| &s.model == *m))
        .cloned()
        .collect();
    Ok(Listing {
        fetched_at: saved.fetched_at,
        catalog: catalog.data.len(),
        machines,
        sealed,
        excluded: out,
        deprecated,
        listed_unsealed,
        since_previous: None,
    })
}

fn gained(now: &BTreeSet<&str>, then: &BTreeSet<&str>) -> Vec<String> {
    now.difference(then).map(|s| (*s).to_owned()).collect()
}

fn offered(listing: &Listing) -> BTreeSet<&str> {
    listing
        .sealed
        .iter()
        .map(|s| s.model.as_str())
        .chain(listing.excluded.iter().map(|e| e.model.as_str()))
        .collect()
}

fn sealed(listing: &Listing) -> BTreeSet<&str> {
    listing.sealed.iter().map(|s| s.model.as_str()).collect()
}

fn deprecated(listing: &Listing) -> BTreeSet<&str> {
    listing
        .deprecated
        .iter()
        .map(|d| d.model.as_str())
        .collect()
}

fn instances(listing: &Listing) -> BTreeSet<&str> {
    listing
        .machines
        .iter()
        .map(|m| m.info.instance_id.as_str())
        .collect()
}

/// The models and machines that came or went between `previous` and `now`.
pub fn since(previous: &Listing, now: &Listing) -> Since {
    let (models_now, models_then) = (offered(now), offered(previous));
    let (sealed_now, sealed_then) = (sealed(now), sealed(previous));
    let (machines_now, machines_then) = (instances(now), instances(previous));
    let (deprecated_now, deprecated_then) = (deprecated(now), deprecated(previous));
    Since {
        previous_fetched_at: previous.fetched_at,
        models_added: gained(&models_now, &models_then),
        models_removed: gained(&models_then, &models_now),
        sealed_added: gained(&sealed_now, &sealed_then),
        sealed_removed: gained(&sealed_then, &sealed_now),
        machines_added: gained(&machines_now, &machines_then),
        machines_removed: gained(&machines_then, &machines_now),
        deprecated_added: gained(&deprecated_now, &deprecated_then),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAVED: &str = include_str!("../tests/fixtures/near-models.json");

    fn saved(catalog: &[(&str, &str)], asked: Vec<(&str, Asked)>) -> Saved {
        let data: Vec<_> = catalog
            .iter()
            .map(|(id, owned_by)| serde_json::json!({ "id": id, "owned_by": owned_by }))
            .collect();
        Saved {
            fetched_at: 1,
            catalog: serde_json::json!({ "data": data }).to_string(),
            asked: asked
                .into_iter()
                .map(|(model, a)| (model.to_owned(), a))
                .collect(),
        }
    }

    fn answer(machines: &[(&str, &str)]) -> Asked {
        let attestations: Vec<_> = machines
            .iter()
            .map(|(instance, model)| {
                serde_json::json!({
                    "model_name": model,
                    "info": {
                        "instance_id": instance, "app_name": "dstack", "compose_hash": "c",
                        "os_image_hash": "o"
                    }
                })
            })
            .collect();
        Asked::Answer(serde_json::json!({ "model_attestations": attestations }).to_string())
    }

    #[test]
    fn groups_nears_own_models_by_the_machine_each_answer_names() {
        let saved: Saved = serde_json::from_str(SAVED).unwrap();
        let listing = list(&saved).unwrap();
        assert_eq!(listing.catalog, 63);
        assert_eq!(listing.sealed.len(), 12);
        assert_eq!(listing.machines.len(), 6);
        let busiest = &listing.machines[0];
        assert!(busiest.info.instance_id.starts_with("a8a25faab3ef"));
        assert_eq!(busiest.models.len(), 10);
        assert!(busiest.models.iter().any(|m| m == "z-ai/glm-5.3-flash"));
        assert_eq!(busiest.actions, 10);
        let running: Vec<_> = busiest
            .deployments
            .iter()
            .flat_map(|d| {
                d.services
                    .iter()
                    .map(move |s| (d.file.as_str(), s.as_str()))
            })
            .collect();
        assert!(running.contains(&("prod/pack-small-models.yaml", "pd-router-glm53-a")));
        assert!(running.contains(&(
            "prod/pack-small-models.yaml",
            "model-vllm-whisper-large-v3-tp1"
        )));
        let files: BTreeSet<_> = listing
            .machines
            .iter()
            .flat_map(|m| m.deployments.iter().map(|d| d.file.as_str()))
            .collect();
        assert_eq!(files.len(), 7, "{files:?}");
        let glm = listing
            .sealed
            .iter()
            .find(|s| s.model == "z-ai/glm-5.3-flash")
            .unwrap();
        assert_eq!(glm.machines.len(), 2);
        let count = |r| listing.excluded.iter().filter(|e| e.reason == r).count();
        assert_eq!(count(Reason::ThirdParty), 4);
        assert_eq!(count(Reason::Incognito), 47);
        assert_eq!(count(Reason::NoReport), 0);
        let listed: Vec<&str> = listing
            .sealed
            .iter()
            .filter(|s| s.listed)
            .map(|s| s.model.as_str())
            .collect();
        assert_eq!(listed.len(), routes::models().len());
        assert!(listing.listed_unsealed.is_empty());
        assert!(listing.deprecated.is_empty());
        assert!(listing.machines.iter().all(|m| !m.sdk_only));
    }

    #[test]
    fn a_model_is_sealed_by_its_answer_not_its_owner() {
        let refused = Asked::Refused {
            status: 503,
            message: "attestation is not supported for external providers".into(),
        };
        let s = saved(
            &[
                ("vendor/tee", "vendor"),
                ("vendor/out", "vendor"),
                ("vendor/unasked", "openai"),
                ("3p/x", THIRD_PARTY),
            ],
            vec![
                ("vendor/tee", answer(&[("m1", "vendor/tee")])),
                ("vendor/out", refused),
            ],
        );
        let listing = list(&s).unwrap();
        let sealed: Vec<_> = listing
            .sealed
            .iter()
            .map(|s| (s.model.as_str(), s.owned_by.as_str()))
            .collect();
        assert_eq!(sealed, [("vendor/tee", "vendor")]);
        let reasons: Vec<_> = listing
            .excluded
            .iter()
            .map(|e| (e.model.as_str(), e.reason, e.detail.as_deref()))
            .collect();
        assert_eq!(
            reasons,
            [
                ("3p/x", Reason::ThirdParty, None),
                (
                    "vendor/out",
                    Reason::Incognito,
                    Some("HTTP 503: attestation is not supported for external providers")
                ),
                ("vendor/unasked", Reason::Incognito, None),
            ]
        );
    }

    #[test]
    fn names_deprecated_models_their_successors_and_the_reviewed_routes_among_them() {
        let route = routes::models()[0].as_str();
        let refused = || Asked::Refused {
            status: 503,
            message: "No provider found".into(),
        };
        let asked = || {
            vec![
                ("own/old", refused()),
                ("own/new", refused()),
                (route, refused()),
            ]
        };
        let before = list(&saved(
            &[("own/old", OWN), ("own/new", OWN), (route, OWN)],
            asked(),
        ))
        .unwrap();
        let catalog = serde_json::json!({ "data": [
            { "id": "own/old", "owned_by": OWN, "deprecation_date": "2026-12-21T13:00:00Z",
              "successor_model_id": "own/new" },
            { "id": "own/new", "owned_by": OWN, "deprecation_date": null },
            { "id": route, "owned_by": OWN, "deprecation_date": "2027-01-31T00:00:00Z" },
        ]});
        let now = Saved {
            catalog: catalog.to_string(),
            ..saved(&[], asked())
        };
        let listing = list(&now).unwrap();
        let named: Vec<_> = listing
            .deprecated
            .iter()
            .map(|d| {
                (
                    d.model.as_str(),
                    d.date.as_str(),
                    d.successor.as_deref(),
                    d.listed,
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                ("own/old", "2026-12-21T13:00:00Z", Some("own/new"), false),
                (route, "2027-01-31T00:00:00Z", None, true),
            ]
        );
        let changes = since(&before, &listing);
        assert!(changes.changed());
        let mut expected = vec!["own/old", route];
        expected.sort_unstable();
        assert_eq!(changes.deprecated_added, expected);
        assert!(since(&listing, &listing).deprecated_added.is_empty());
    }

    #[test]
    fn a_machine_an_answer_gives_dstack_attestation_for_is_sdk_only() {
        let attested = |machines: &[(&str, bool)], model: &str| {
            let attestations: Vec<_> = machines
                .iter()
                .map(|(instance, sdk_only)| {
                    let mut a = serde_json::json!({
                        "model_name": model,
                        "info": {
                            "instance_id": instance, "app_name": "dstack", "compose_hash": "c",
                            "os_image_hash": "o"
                        }
                    });
                    if *sdk_only {
                        a["dstack_attestation"] = Value::String(String::new());
                    }
                    a
                })
                .collect();
            Asked::Answer(serde_json::json!({ "model_attestations": attestations }).to_string())
        };
        let s = saved(
            &[("own/a", OWN), ("own/b", OWN)],
            vec![
                ("own/a", attested(&[("m1", true)], "own/a")),
                ("own/b", attested(&[("m1", false), ("m2", false)], "own/b")),
            ],
        );
        let listing = list(&s).unwrap();
        let machines: Vec<_> = listing
            .machines
            .iter()
            .map(|m| (m.info.instance_id.as_str(), m.sdk_only))
            .collect();
        assert_eq!(machines, [("m1", true), ("m2", false)]);
        assert!(listing.machines.iter().all(|m| m.evidence.is_none()));
        let sealed: Vec<_> = listing
            .sealed
            .iter()
            .map(|s| (s.model.as_str(), s.sdk_only))
            .collect();
        assert_eq!(sealed, [("own/a", true), ("own/b", false)]);
    }

    #[test]
    fn a_machine_keeps_what_its_envelope_states() {
        let attestation = serde_json::json!({
            "model_name": "own/a",
            "info": {
                "instance_id": "m1", "app_name": "dstack", "compose_hash": "c", "os_image_hash": "o"
            },
            "dstack_attestation": include_str!("../tests/fixtures/snp/envelope.hex").trim(),
        });
        let answer = serde_json::json!({ "model_attestations": [attestation] }).to_string();
        let listing = list(&saved(
            &[("own/a", OWN)],
            vec![("own/a", Asked::Answer(answer))],
        ))
        .unwrap();
        let m = &listing.machines[0];
        assert!(m.sdk_only);
        let Some(Evidence::SevSnp(snp)) = &m.evidence else {
            panic!("{:?}", m.evidence);
        };
        assert_eq!(snp.cpu, Some("Turin"));
        let json = serde_json::to_value(m).unwrap();
        assert_eq!(json["evidence"]["platform"], "sev-snp");
    }

    #[test]
    fn a_refusal_or_a_machine_naming_another_model_is_no_report() {
        let refused = Asked::Refused {
            status: 503,
            message: "No provider found".into(),
        };
        let s = saved(
            &[("own/a", OWN), ("own/b", OWN), ("own/c", OWN)],
            vec![
                ("own/a", refused),
                ("own/b", answer(&[("m1", "own/other")])),
                ("own/c", answer(&[("m1", "own/c"), ("m1", "own/c")])),
            ],
        );
        let listing = list(&s).unwrap();
        let reasons: Vec<_> = listing
            .excluded
            .iter()
            .map(|e| (e.model.as_str(), e.reason))
            .collect();
        assert_eq!(
            reasons,
            [("own/a", Reason::NoReport), ("own/b", Reason::NoReport)]
        );
        assert_eq!(
            listing.excluded[0].detail.as_deref(),
            Some("HTTP 503: No provider found")
        );
        assert_eq!(listing.machines.len(), 1);
        assert_eq!(listing.machines[0].models, ["own/c"]);
        assert_eq!(listing.listed_unsealed, routes::models());
        let missing = saved(&[("own/d", OWN)], Vec::new());
        let error = list(&missing).map(|_| ()).unwrap_err();
        assert!(error.to_string().contains("own/d"));
    }

    #[test]
    fn a_machine_runs_what_its_longest_launcher_log_leaves_running() {
        let logged = |model: &str, actions: Value| {
            let attestation = serde_json::json!({
                "model_name": model,
                "info": {
                    "instance_id": "m1", "app_name": "dstack", "compose_hash": "c",
                    "os_image_hash": "o"
                },
                "compose_manager_attestation": { "actions": actions }
            });
            Asked::Answer(serde_json::json!({ "model_attestations": [attestation] }).to_string())
        };
        let up = |file: &str, services: &str| serde_json::json!({"action": "compose_up", "file": file, "file_sha256": "s1", "services": services});
        let s = saved(
            &[("own/a", OWN), ("own/b", OWN), ("own/c", OWN)],
            vec![
                (
                    "own/a",
                    logged("own/a", serde_json::json!([up("a.yaml", "['proxy-a']")])),
                ),
                (
                    "own/b",
                    logged(
                        "own/b",
                        serde_json::json!([
                            up("a.yaml", "['proxy-a']"),
                            up("b.yaml", "['router-b']"),
                            {"action": "compose_down", "file": "a.yaml", "services": "['proxy-a']"}
                        ]),
                    ),
                ),
                ("own/c", answer(&[("m1", "own/c")])),
            ],
        );
        let listing = list(&s).unwrap();
        let m = &listing.machines[0];
        assert_eq!(m.models, ["own/a", "own/b", "own/c"]);
        assert_eq!(m.actions, 3);
        let running: Vec<_> = m
            .deployments
            .iter()
            .map(|d| (d.file.as_str(), d.services.clone()))
            .collect();
        assert_eq!(running, [("b.yaml", vec!["router-b".to_owned()])]);
    }

    #[test]
    fn names_the_models_and_machines_that_came_or_went() {
        let before = saved(
            &[("own/a", OWN), ("own/b", OWN), ("vendor/x", "openai")],
            vec![
                ("own/a", answer(&[("m1", "own/a")])),
                ("own/b", answer(&[("m2", "own/b")])),
            ],
        );
        let after = saved(
            &[
                ("own/a", OWN),
                ("own/b", OWN),
                ("own/new", OWN),
                ("vendor/y", "openai"),
            ],
            vec![
                ("own/a", answer(&[("m1", "own/a"), ("m3", "own/a")])),
                (
                    "own/b",
                    Asked::Refused {
                        status: 503,
                        message: "gone".into(),
                    },
                ),
                ("own/new", answer(&[("m3", "own/new")])),
            ],
        );
        let (before, after) = (list(&before).unwrap(), list(&after).unwrap());
        let changes = since(&before, &after);
        assert!(changes.changed());
        assert!(changes.deprecated_added.is_empty());
        assert_eq!(changes.models_added, ["own/new", "vendor/y"]);
        assert_eq!(changes.models_removed, ["vendor/x"]);
        assert_eq!(changes.sealed_added, ["own/new"]);
        assert_eq!(changes.sealed_removed, ["own/b"]);
        assert_eq!(changes.machines_added, ["m3"]);
        assert_eq!(changes.machines_removed, ["m2"]);
        assert!(!since(&after, &after).changed());
    }
}
