use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use dcap_qvl::QuoteCollateralV3;
use dcap_qvl::quote::TDReport10;
use sha2::{Digest, Sha256};

use crate::bundle::{Bundle, Source, Stream};
use crate::feed::Boot;
use crate::gate::{self, Pass};
use crate::report::Report;
use crate::verdict::Status;
use crate::{fetch, gateway, history, image, quote};

/// The `key_mode` of a report whose key lives in one serving process and rotates on restart.
pub const MODE: &str = "ephemeral";

/// Separates an ephemeral Ed25519 key's quote binding from every other report-data layout.
const DOMAIN: &[u8] = b"nearai-ephemeral-ed25519-model-key-v1\0";

/// A reviewed candidate whose own status the gate's policy accepts: its instance and what it booted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub instance_id: String,
    pub boot: Boot,
}

/// An instance whose own key its quote ties to a reviewed machine, for one request.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub instance_id: String,
    /// Ed25519 public key, in lower-case hex.
    pub key: String,
}

/// The first half of an ephemeral Ed25519 report's report data, for `key` serving `model` through
/// the gateway, which binds no model TLS key.
pub fn binding(key: &[u8], model: &str) -> Result<[u8; 32]> {
    let length = u32::try_from(model.len()).context("the model id is too long")?;
    Ok(Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(key)
        .chain_update(length.to_be_bytes())
        .chain_update(model.as_bytes())
        .chain_update([0u8])
        .finalize()
        .into())
}

/// Intel's standard collateral for each candidate the entry's evidence holds, by instance id.
pub fn collateral(bundles: &[Bundle]) -> HashMap<String, QuoteCollateralV3> {
    bundles
        .iter()
        .filter_map(|b| {
            let id = Report::parse(&b.report).ok()?.info.instance_id;
            let data = b
                .collateral(Source::Intel, Stream::Standard)?
                .data
                .clone()?;
            Some((id, data))
        })
        .collect()
}

/// The candidates' collateral behind entry `seq`, from its evidence release under `base`, kept in `cache`.
pub async fn evidence(
    base: &str,
    seq: u64,
    cache: &Path,
) -> Result<HashMap<String, QuoteCollateralV3>> {
    let bundles = history::bundles(base, seq, cache)
        .await
        .with_context(|| format!("reading entry {seq}'s evidence"))?;
    Ok(collateral(&bundles))
}

/// A reviewed instance's own key for `model`, from the gateway at `base` in ephemeral mode, its quote
/// checked against the Intel collateral in the evidence of the entry `pass` rests on, under `evidence`.
pub async fn own_key(evidence: &str, base: &str, pass: &Pass, model: &str) -> Result<Verified> {
    let collateral = self::evidence(evidence, pass.seq, &image::cache("evidence")?).await?;
    let nonce = fetch::new_nonce()?;
    let answer = gate::report(base, gate::system_roots()?, &pass.tls_keys, model, &nonce).await?;
    let nonce: [u8; 32] = hex::decode(&nonce)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("the nonce is not 32 bytes"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    choose(&answer, model, &nonce, &pass.instances, &collateral, now)
}

/// The first candidate of an ephemeral gateway `answer` whose own key checks out, or every
/// candidate's reason for refusing it.
pub fn choose(
    answer: &str,
    model: &str,
    nonce: &[u8; 32],
    machines: &[Machine],
    collateral: &HashMap<String, QuoteCollateralV3>,
    now: u64,
) -> Result<Verified> {
    let candidates = gateway::candidates(answer)?;
    ensure!(!candidates.is_empty(), "the gateway listed no instance");
    let mut refused = Vec::with_capacity(candidates.len());
    for raw in candidates {
        match check(raw, model, nonce, machines, collateral, now) {
            Ok(verified) => return Ok(verified),
            Err(e) => refused.push(format!("{e:#}")),
        }
    }
    bail!(
        "no instance's own key checks out against the verdict: {}",
        refused.join("; ")
    )
}

/// One candidate of an ephemeral answer: a reviewed instance, booted as reviewed, whose quote
/// verifies against the entry's collateral at `now` and binds its key, `model` and `nonce`.
pub fn check(
    raw: &str,
    model: &str,
    nonce: &[u8; 32],
    machines: &[Machine],
    collateral: &HashMap<String, QuoteCollateralV3>,
    now: u64,
) -> Result<Verified> {
    let report = Report::parse(raw).context("not a NEAR attestation report")?;
    let id = &report.info.instance_id;
    let short = &id[..id.len().min(12)];
    ensure!(
        !report.sdk_only(),
        "instance {short}: {}",
        report.unappraised()
    );
    ensure!(
        report.key_mode.as_deref() == Some(MODE),
        "instance {short} gave no ephemeral key"
    );
    ensure!(
        report.signing_algo == "ed25519",
        "instance {short} signs with {}, not Ed25519",
        report.signing_algo
    );
    let machine = machines
        .iter()
        .find(|m| &m.instance_id == id)
        .with_context(|| format!("instance {short} is not one the verdict accepts"))?;
    let collateral = collateral.get(id).with_context(|| {
        format!("instance {short}: the entry's evidence holds no Intel collateral for it")
    })?;
    let quote = hex::decode(&report.intel_quote).context("intel_quote is not hex")?;
    let appraisal = quote::appraise(&quote, collateral, now).with_context(|| {
        format!("instance {short}: its quote does not verify against the entry's collateral")
    })?;
    ensure!(
        quote::tcb_status(&appraisal) != Status::Fail,
        "instance {short}: TCB status {}",
        appraisal.status
    );
    let differ = booted_otherwise(&report, &appraisal.td, &machine.boot)?;
    ensure!(
        differ.is_empty(),
        "instance {short} booted otherwise than reviewed: {}",
        differ.join(", ")
    );
    let key = hex::decode(report.signing_address.trim_start_matches("0x"))
        .ok()
        .filter(|k| k.len() == 32)
        .with_context(|| format!("instance {short}: its key is not 32 bytes of hex"))?;
    let expected = [binding(&key, model)?.as_slice(), nonce].concat();
    ensure!(
        appraisal.td.report_data[..] == expected[..],
        "instance {short}: its quote does not bind this key, {model} and our nonce"
    );
    Ok(Verified {
        instance_id: id.clone(),
        key: hex::encode(key),
    })
}

/// What `report` and its verified quote boot otherwise than `reviewed`; a value the verdict did
/// not record counts as different, so nothing is taken on trust.
fn booted_otherwise(
    report: &Report,
    td: &TDReport10,
    reviewed: &Boot,
) -> Result<Vec<&'static str>> {
    let compose = hex::encode(Sha256::digest(report.info.tcb_info.app_compose.as_bytes()));
    let os_image = hex::encode(report.vm_config()?.os_image_hash);
    let mrtd = hex::encode(td.mr_td);
    let rtmr = [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3].map(hex::encode);
    let same = |recorded: Option<&String>, now: &str| recorded.is_some_and(|r| r == now);
    let recorded_rtmr = |i: usize| reviewed.rtmr.as_ref().map(|r| &r[i]);
    let values = [
        ("compose", same(reviewed.compose_hash.as_ref(), &compose)),
        ("OS image", same(reviewed.os_image_hash.as_ref(), &os_image)),
        ("MRTD", same(reviewed.mrtd.as_ref(), &mrtd)),
        ("RTMR0", same(recorded_rtmr(0), &rtmr[0])),
        ("RTMR1", same(recorded_rtmr(1), &rtmr[1])),
        ("RTMR2", same(recorded_rtmr(2), &rtmr[2])),
        ("RTMR3", same(recorded_rtmr(3), &rtmr[3])),
    ];
    Ok(values
        .into_iter()
        .filter(|(_, same)| !same)
        .map(|(what, _)| what)
        .collect())
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ephemeral");
    const KEYS: [&str; 2] = [
        "aa35c50c9d7870ca42eaa03acacce1c1efa0fa33f294dec5ef5bf76846050e00",
        "19ba6682081b124834a696bfac9e4a284abc3f79fcb507cf97c693918ebb7e7e",
    ];

    /// NEAR's ephemeral answer for GLM 5.3 Flash of 21 Dec 2026, its candidates cut to the fields
    /// read here, with the nonce and time it was fetched, and entry 52's released evidence.
    struct Fixture {
        answer: String,
        model: String,
        nonce: [u8; 32],
        at: u64,
        machines: Vec<Machine>,
        collateral: HashMap<String, QuoteCollateralV3>,
    }

    fn fixture() -> Fixture {
        let read = |name: &str| std::fs::read(format!("{FIXTURES}/{name}")).unwrap();
        let request: Value = serde_json::from_slice(&read("request.json")).unwrap();
        let name = "evidence-000052.tar.gz";
        let bundles = history::archived(&read("SHA256SUMS"), name, &read(name)).unwrap();
        let machines = bundles
            .iter()
            .map(|b| {
                let report = Report::parse(&b.report).unwrap();
                Machine {
                    instance_id: report.info.instance_id.clone(),
                    boot: crate::drift::boot(&report).unwrap(),
                }
            })
            .collect();
        Fixture {
            answer: String::from_utf8(read("answer.json")).unwrap(),
            model: request["model"].as_str().unwrap().to_owned(),
            nonce: hex::decode(request["nonce"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            at: request["at"].as_u64().unwrap(),
            machines,
            collateral: collateral(&bundles),
        }
    }

    impl Fixture {
        fn candidate(&self, i: usize, edit: impl FnOnce(&mut Value)) -> String {
            let answer: Value = serde_json::from_str(&self.answer).unwrap();
            let mut candidate = answer["model_attestations"][i].clone();
            edit(&mut candidate);
            candidate.to_string()
        }

        fn check(&self, raw: &str) -> Result<Verified> {
            check(
                raw,
                &self.model,
                &self.nonce,
                &self.machines,
                &self.collateral,
                self.at,
            )
        }

        fn refusal(&self, raw: &str) -> String {
            format!("{:#}", self.check(raw).unwrap_err())
        }
    }

    #[test]
    fn each_reviewed_instance_s_own_key_checks_out() {
        let f = fixture();
        for (i, key) in KEYS.iter().enumerate() {
            let verified = f.check(&f.candidate(i, |_| {})).unwrap();
            assert_eq!(verified.key, *key);
        }
        let chosen = choose(
            &f.answer,
            &f.model,
            &f.nonce,
            &f.machines,
            &f.collateral,
            f.at,
        );
        assert_eq!(chosen.unwrap().key, KEYS[0]);
    }

    #[test]
    fn the_binding_covers_the_model_and_the_nonce() {
        let f = fixture();
        let raw = f.candidate(0, |_| {});
        let other = check(
            &raw,
            "z-ai/glm-5.3",
            &f.nonce,
            &f.machines,
            &f.collateral,
            f.at,
        );
        assert!(format!("{:#}", other.unwrap_err()).contains("does not bind this key"));
        let nonce = [0u8; 32];
        let other = check(&raw, &f.model, &nonce, &f.machines, &f.collateral, f.at);
        assert!(format!("{:#}", other.unwrap_err()).contains("does not bind this key"));
    }

    #[test]
    fn another_instance_s_key_is_refused() {
        let f = fixture();
        let raw = f.candidate(0, |c| c["signing_address"] = KEYS[1].into());
        assert!(f.refusal(&raw).contains("does not bind this key"));
    }

    #[test]
    fn an_instance_the_verdict_did_not_accept_is_refused() {
        let mut f = fixture();
        f.machines
            .retain(|m| !m.instance_id.starts_with("19aea169"));
        let raw = f.candidate(0, |_| {});
        assert!(f.refusal(&raw).contains("is not one the verdict accepts"));
        let chosen = choose(
            &f.answer,
            &f.model,
            &f.nonce,
            &f.machines,
            &f.collateral,
            f.at,
        );
        assert_eq!(chosen.unwrap().key, KEYS[1]);
    }

    #[test]
    fn a_restarted_or_unrecorded_machine_is_refused() {
        let mut f = fixture();
        for m in &mut f.machines {
            if let Some(rtmr) = &mut m.boot.rtmr {
                rtmr[3] = "00".repeat(48);
            }
        }
        let raw = f.candidate(0, |_| {});
        assert!(
            f.refusal(&raw)
                .ends_with("booted otherwise than reviewed: RTMR3")
        );
        for m in &mut f.machines {
            m.boot = Boot::default();
        }
        assert!(
            f.refusal(&raw)
                .ends_with("compose, OS image, MRTD, RTMR0, RTMR1, RTMR2, RTMR3")
        );
    }

    #[test]
    fn collateral_past_its_validity_or_missing_is_refused() {
        let mut f = fixture();
        let raw = f.candidate(0, |_| {});
        f.at += 400 * 86_400;
        assert!(
            f.refusal(&raw)
                .contains("does not verify against the entry's collateral")
        );
        f.collateral.clear();
        assert!(f.refusal(&raw).contains("holds no Intel collateral"));
    }

    #[test]
    fn only_an_ephemeral_ed25519_report_without_dstack_attestation_counts() {
        let f = fixture();
        let default = f.candidate(0, |c| {
            c.as_object_mut().unwrap().remove("key_mode");
        });
        assert!(f.refusal(&default).contains("gave no ephemeral key"));
        let ecdsa = f.candidate(0, |c| c["signing_algo"] = "ecdsa".into());
        assert!(f.refusal(&ecdsa).contains("not Ed25519"));
        let sdk_only = f.candidate(0, |c| c["dstack_attestation"] = "".into());
        assert!(f.refusal(&sdk_only).contains("dstack_attestation"));
    }

    #[test]
    fn with_no_candidate_left_every_reason_is_given() {
        let mut f = fixture();
        f.machines.clear();
        let refused = choose(
            &f.answer,
            &f.model,
            &f.nonce,
            &f.machines,
            &f.collateral,
            f.at,
        );
        let reason = format!("{:#}", refused.unwrap_err());
        assert_eq!(
            reason.matches("is not one the verdict accepts").count(),
            2,
            "{reason}"
        );
    }
}
