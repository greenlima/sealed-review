use anyhow::Context;
use dstack_types::VmConfig;
use serde::Deserialize;
use serde_json::Value;

use crate::envelope::{self, Evidence};

/// The fields of a NEAR model endpoint's `/v1/attestation/report` that the checks read.
#[derive(Debug, Deserialize)]
pub struct Report {
    #[serde(default)]
    pub model_name: Option<String>,
    pub signing_address: String,
    pub signing_algo: String,
    pub request_nonce: String,
    #[serde(default)]
    pub intel_quote: String,
    /// The event log taken with `intel_quote`: a list from a model machine, the same list as a JSON
    /// string from the gateway. Its boot events carry no payload.
    #[serde(default, deserialize_with = "listed")]
    pub event_log: Option<Vec<Event>>,
    #[serde(default)]
    pub tls_cert_fingerprint: Option<String>,
    /// `ephemeral` for a key that lives in one serving process; absent in the default mode.
    #[serde(default)]
    pub key_mode: Option<String>,
    #[serde(default)]
    pub nvidia_payload: Option<String>,
    pub info: Info,
    #[serde(default)]
    pub compose_manager_attestation: Option<ComposeManager>,
    /// RFC 9458 key configuration, hex.
    #[serde(default)]
    pub ohttp_key_config: Option<String>,
    #[serde(default)]
    pub ohttp_attestation: Option<OhttpAttestation>,
    /// AMD SEV-SNP or Intel TDX evidence that NEAR verifies with its SDK only, never through
    /// `intel_quote`: kept when the field is present, even empty or null.
    #[serde(default, deserialize_with = "present")]
    pub dstack_attestation: Option<Value>,
}

fn listed<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<Event>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Log {
        List(Vec<Event>),
        Text(String),
    }
    match Option::<Log>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Log::List(events)) => Ok(Some(events)),
        Some(Log::Text(text)) => serde_json::from_str(&text)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Why a report carrying `dstack_attestation` is not appraised from its `intel_quote`.
pub const SDK_ONLY: &str = "the report carries dstack_attestation, which NEAR verifies with its SDK only: intel_quote not appraised";

pub(crate) fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// What a `dstack_attestation` value states of itself; none for an empty or non-string value.
pub fn evidence(field: Option<&Value>) -> Option<anyhow::Result<Evidence>> {
    match field? {
        Value::String(text) if !text.is_empty() => Some(envelope::read(text)),
        _ => None,
    }
}

/// [`SDK_ONLY`], with what the envelope states of itself when it reads.
pub fn unappraised(field: Option<&Value>) -> String {
    match evidence(field) {
        Some(Ok(e)) => format!("{SDK_ONLY} ({})", e.describe()),
        Some(Err(e)) => format!("{SDK_ONLY} ({e})"),
        None => SDK_ONLY.to_owned(),
    }
}

/// The report signer's signature over the OHTTP key configuration.
#[derive(Debug, Deserialize)]
pub struct OhttpAttestation {
    pub signing_algo: String,
    pub signing_key: String,
    pub key_config: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
pub struct Info {
    pub app_id: String,
    pub instance_id: String,
    pub app_name: String,
    pub vm_config: String,
    pub tcb_info: TcbInfo,
}

#[derive(Debug, Deserialize)]
pub struct TcbInfo {
    pub app_compose: String,
    /// A copy that NEAR's proxy saves when it starts, so events measured later are missing from it.
    pub event_log: Vec<Event>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Event {
    pub imr: u32,
    pub event_type: u32,
    pub digest: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub event_payload: String,
}

/// The launcher's own attestation: its action log, bound to a quote with the client nonce.
#[derive(Debug, Deserialize)]
pub struct ComposeManager {
    pub actions_hash: String,
    pub nonce: String,
    pub nonce_source: String,
    pub quote: String,
    /// Kept as JSON values: `actions_hash` is the SHA-256 of their compact, key-sorted encoding.
    pub actions: Vec<serde_json::Value>,
}

impl Report {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(raw)?)
    }

    /// The events to replay: those taken with the quote, or the copy in `info` where a report has no other.
    pub fn events(&self) -> &[Event] {
        self.event_log
            .as_deref()
            .unwrap_or(&self.info.tcb_info.event_log)
    }

    /// It carries `dstack_attestation`, so its `intel_quote` is not appraised.
    pub fn sdk_only(&self) -> bool {
        self.dstack_attestation.is_some()
    }

    pub fn unappraised(&self) -> String {
        unappraised(self.dstack_attestation.as_ref())
    }

    pub fn vm_config(&self) -> anyhow::Result<VmConfig> {
        serde_json::from_str(&self.info.vm_config).context("vm_config is not a dstack VmConfig")
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn report(edit: impl FnOnce(&mut Value)) -> Report {
        let mut value = json!({
            "signing_address": "0x01",
            "signing_algo": "ecdsa",
            "request_nonce": "00",
            "intel_quote": "",
            "info": {
                "app_id": "a", "instance_id": "i", "app_name": "n", "vm_config": "{}",
                "tcb_info": { "app_compose": "{}", "event_log": [] },
            },
        });
        edit(&mut value);
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn the_events_taken_with_the_quote_come_first() {
        let event = json!({ "imr": 3, "event_type": 1, "digest": "", "event": "e" });
        let count = |field: Option<Value>| {
            let report = report(|r| {
                if let Some(field) = field {
                    r["event_log"] = field;
                }
            });
            report.events().len()
        };
        assert_eq!(count(None), 0, "the copy in info, which is empty here");
        assert_eq!(count(Some(Value::Null)), 0);
        assert_eq!(count(Some(json!([event]))), 1);
        assert_eq!(count(Some(json!([event, event]).to_string().into())), 2);
        for wrong in [json!("not a list"), json!(1), json!([{ "imr": 3 }])] {
            let mut value = serde_json::to_value(json!({
                "signing_address": "0x01", "signing_algo": "ecdsa", "request_nonce": "00",
                "info": {
                    "app_id": "a", "instance_id": "i", "app_name": "n", "vm_config": "{}",
                    "tcb_info": { "app_compose": "{}", "event_log": [] },
                },
            }))
            .unwrap();
            value["event_log"] = wrong;
            assert!(serde_json::from_value::<Report>(value).is_err());
        }
    }

    #[test]
    fn dstack_attestation_is_seen_even_empty_or_null() {
        assert!(!report(|_| {}).sdk_only());
        for field in [json!("0a1b"), json!(""), Value::Null, json!({})] {
            assert!(report(|r| r["dstack_attestation"] = field).sdk_only());
        }
    }

    #[test]
    fn the_unappraised_reason_names_what_the_envelope_states() {
        let envelope = include_str!("../tests/fixtures/snp/envelope.hex").trim();
        let reason = |field: Value| report(|r| r["dstack_attestation"] = field).unappraised();
        assert_eq!(reason(json!("")), SDK_ONLY);
        assert_eq!(reason(Value::Null), SDK_ONLY);
        let snp = reason(json!(envelope));
        assert!(
            snp.starts_with(&format!(
                "{SDK_ONLY} (AMD SEV-SNP report v5 from a Turin CPU"
            )),
            "{snp}"
        );
        assert!(reason(json!("0a1b")).ends_with("(dstack_attestation is not a dstack envelope)"));
    }

    #[test]
    fn a_report_without_intel_quote_parses() {
        let report = report(|r| {
            r.as_object_mut().unwrap().remove("intel_quote");
            r["dstack_attestation"] = "0a1b".into();
        });
        assert_eq!((report.intel_quote.as_str(), report.sdk_only()), ("", true));
    }
}
