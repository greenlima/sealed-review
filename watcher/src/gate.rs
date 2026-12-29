use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_TYPE};
use ring::signature::{ED25519, UnparsedPublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::feed::{Current, Feed, HeadRef, Keys, METHOD, OpenCheck};
use crate::fetch::{USER_AGENT, capped, spki_sha256};
use crate::instance::{self, Machine};
use crate::mirror::{self, State};
use crate::verdict::Tier;

/// Fresh connections tried to reach a machine the verdict reviewed.
pub const TRIES: u32 = 4;
/// How often a signature not yet recorded is asked for, a second apart.
const SIGNATURE_TRIES: u32 = 5;

#[derive(Debug, Clone, Copy)]
pub struct Policy {
    pub accept_warning: bool,
}

impl Policy {
    fn passes(self, status: Tier) -> bool {
        status == Tier::Affirming || (self.accept_warning && status == Tier::Warning)
    }
}

/// The verdict a request may rest on.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Pass {
    pub seq: u64,
    pub status: Tier,
    pub exp: u64,
    pub corrected_by: Option<u64>,
    pub tls_keys: Vec<String>,
    /// For a gateway route, the reviewed model keys whose status the policy accepts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub model_keys: Vec<String>,
    /// The verdict's checks that did not pass, with their reasons.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<OpenCheck>,
    /// For a gateway route, the reviewed candidates whose own status the policy accepts, which
    /// NEAR's ephemeral mode lets a request be encrypted to one at a time.
    #[serde(skip)]
    pub instances: Vec<Machine>,
}

/// A short name for a check's scope: `route`, or the machine's role and instance.
pub fn scope_name(scope: &str) -> String {
    let mut parts = scope.split('/');
    let first = parts.next().unwrap_or_default();
    let (role, instance) = match first {
        "candidate" | "gateway" => (first, parts.next().unwrap_or_default()),
        "route" => return first.to_owned(),
        _ => ("machine", first),
    };
    format!("{role} {}", &instance[..instance.len().min(8)])
}

#[derive(Debug, Serialize)]
pub struct Admission {
    pub host: String,
    pub contract: String,
    pub height: u64,
    #[serde(flatten)]
    pub pass: Pass,
}

/// Every reason the mirror's state and the host's current verdict refuse a request; none means it passes.
pub fn decide(
    state: &State,
    kids: &[String],
    feed_head: Option<&HeadRef>,
    current: Option<&Current>,
    policy: Policy,
) -> std::result::Result<Pass, Vec<String>> {
    let mut reasons = Vec::new();
    if state.keys != 0 {
        reasons.push(format!(
            "the mirror contract is not locked: {} access key(s)",
            state.keys
        ));
    }
    if state.kids != mirror::sorted(kids.to_vec()) {
        reasons.push(format!(
            "the mirror holds feed keys {}, not {}",
            state.kids.join(", "),
            kids.join(", ")
        ));
    }
    let announced = state.head.as_ref().map(|h| (h.seq, h.sha256.as_str()));
    if announced != feed_head.map(|h| (h.seq, h.sha256.as_str())) {
        reasons.push("the mirror's entries do not end at its announced head".into());
    }
    let Some(current) = current else {
        reasons.push("the feed has no verdict for this host".into());
        return Err(reasons);
    };
    if let Some(ended) = &current.ended {
        let instead = ended
            .successor
            .as_ref()
            .map(|s| format!("; use {s}"))
            .unwrap_or_default();
        reasons.push(format!(
            "entry {} ended this host: {}{instead}",
            current.seq, ended.reason
        ));
        return Err(reasons);
    }
    if current.method > METHOD {
        reasons.push(format!(
            "verdict {} follows method {}, which this build does not know; use a release that does",
            current.seq, current.method
        ));
    }
    if current.expired {
        reasons.push(format!(
            "verdict {} expired at {}",
            current.seq, current.exp
        ));
    }
    if !policy.passes(current.status) {
        let hint = match current.status {
            Tier::Warning => "; pass --accept warning to accept it",
            _ => "",
        };
        reasons.push(format!(
            "verdict {} is {}{hint}",
            current.seq,
            serde_json::to_value(current.status).unwrap_or_default()
        ));
    }
    if current.tls_keys.is_empty() {
        reasons.push(format!("verdict {} reviewed no machine", current.seq));
    }
    let accepted: Vec<_> = current
        .model_keys
        .iter()
        .filter(|k| policy.passes(k.status))
        .collect();
    let model_keys: Vec<String> = accepted.iter().map(|k| k.key.clone()).collect();
    let ids: HashSet<&str> = accepted
        .iter()
        .filter_map(|k| k.instance_id.as_deref())
        .collect();
    let instances = current
        .machines
        .iter()
        .filter(|m| m.scope.starts_with("candidate/"))
        .filter_map(|m| {
            let id = m.instance_id.as_deref().filter(|id| ids.contains(id))?;
            Some(Machine {
                instance_id: id.to_owned(),
                boot: m.boot.clone(),
            })
        })
        .collect();
    let lenient = Policy {
        accept_warning: true,
    };
    let follows_from_status = !policy.passes(current.status)
        && current.model_keys.iter().any(|k| lenient.passes(k.status));
    if connect(&current.host).1.is_some() && model_keys.is_empty() && !follows_from_status {
        reasons.push(format!(
            "verdict {} has no accepted model key to encrypt a request to",
            current.seq
        ));
    }
    if !reasons.is_empty() {
        return Err(reasons);
    }
    Ok(Pass {
        seq: current.seq,
        status: current.status,
        exp: current.exp,
        corrected_by: current.corrected_by,
        tls_keys: current.tls_keys.clone(),
        model_keys,
        open: current.open.clone(),
        instances,
    })
}

/// Where a client connects for a feed name, and the model a gateway route is for: a gateway
/// route is named `<host>/<model id>`, and model ids hold `/` themselves.
pub fn connect(name: &str) -> (&str, Option<&str>) {
    match name.split_once('/') {
        Some((host, model)) => (host, Some(model)),
        None => (name, None),
    }
}

/// Reads the feed from the mirror through `rpcs`, verifies it and decides for `host`.
pub async fn gate(
    host: &str,
    contract: &str,
    keys: Keys,
    policy: Policy,
    now: u64,
    rpcs: &[String],
) -> Result<Admission> {
    let kids = keys.kids();
    let observed = mirror::observe(contract, keys.checkpoint().is_some(), rpcs).await?;
    let Some((state, entries)) = observed.agreed else {
        let errors: Vec<String> = observed
            .providers
            .iter()
            .filter_map(|p| p.error.as_ref().map(|e| format!("{}: {e}", p.rpc)))
            .collect();
        bail!(
            "refused: the providers do not agree on the mirror at block {} ({})",
            observed.height,
            errors.join("; ")
        );
    };
    if let Some(c) = keys.checkpoint() {
        ensure!(
            mirror::same_checkpoint(&state, Some(c)),
            "refused: the mirror's checkpoint is not entry {} {}",
            c.seq,
            c.sha256
        );
    }
    let feed =
        Feed::from_entries(entries, keys).context("refused: the mirror's entries do not verify")?;
    let summary = feed.summary(now);
    let current = summary.current.iter().find(|c| c.host == host);
    match decide(&state, &kids, summary.head.as_ref(), current, policy) {
        Ok(pass) => Ok(Admission {
            host: host.to_owned(),
            contract: contract.to_owned(),
            height: observed.height,
            pass,
        }),
        Err(reasons) => Err(Refusal {
            reasons,
            open: current.map(|c| c.open.clone()).unwrap_or_default(),
        }
        .into()),
    }
}

/// Every reason a request is refused, and the checks the host's verdict did not pass.
#[derive(Debug)]
pub struct Refusal {
    pub reasons: Vec<String>,
    pub open: Vec<OpenCheck>,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused: {}", self.reasons.join("; "))
    }
}

impl std::error::Error for Refusal {}

/// The usual certificate check, then the server key must be one the verdict reviewed.
#[derive(Debug)]
struct Pinned {
    inner: Arc<dyn ServerCertVerifier>,
    allowed: HashSet<String>,
    seen: Mutex<Option<String>>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let spki = spki_sha256(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("server certificate: {e}")))?;
        let reviewed = self.allowed.contains(&spki);
        *self.seen.lock().expect("lock") = Some(spki);
        if !reviewed {
            return Err(rustls::Error::General("server key was not reviewed".into()));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The system's roots, as reqwest uses them.
pub fn system_roots() -> Result<Arc<dyn ServerCertVerifier>> {
    Ok(Arc::new(rustls_platform_verifier::Verifier::new(
        provider(),
    )?))
}

#[derive(Debug)]
pub struct Answer {
    pub tls_key: String,
    /// The answer's JSON; for a streamed request, the array of its events.
    pub response: Value,
    /// The exact request and response bodies, as a response signature covers them.
    pub sent: String,
    pub received: String,
}

/// An answer's exact bytes and NEAR's signature for them, as `ask --save` writes them; through
/// the gateway the request and answer stay encrypted to keys the record does not hold.
#[derive(Debug, Serialize, Deserialize)]
pub struct Recorded {
    pub model: String,
    pub model_key: String,
    pub stream: bool,
    pub sent: String,
    pub received: String,
    pub signature: Value,
}

impl Recorded {
    pub fn signer(&self) -> Result<Signer> {
        signer(
            &self.signature,
            &self.model,
            &self.model_key,
            self.sent.as_bytes(),
            self.received.as_bytes(),
        )
    }
}

/// Who signed an answer, once the signature verified over its exact bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum Signer {
    /// The model key the request was encrypted to (`provider_tee`).
    Model(String),
    /// The gateway (`gateway`), whose key the verdict does not review; it shows no model wrote it.
    Gateway(String),
}

/// Checks a NEAR response signature: Ed25519 over its `text`, and the text naming `model` and
/// the hashes of exactly `sent` and `received`; a model signature must be by `model_key`.
pub fn signer(
    signature: &Value,
    model: &str,
    model_key: &str,
    sent: &[u8],
    received: &[u8],
) -> Result<Signer> {
    ensure!(
        signature["signing_algo"] == "ed25519",
        "the signature is not Ed25519: {}",
        signature["signing_algo"]
    );
    let key = signature["signing_address"]
        .as_str()
        .context("the signature names no key")?
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    let public = hex::decode(&key)
        .ok()
        .filter(|k| k.len() == 32)
        .context("the signing key is not 32 bytes of hex")?;
    let bytes = signature["signature"]
        .as_str()
        .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
        .context("the signature is not hex")?;
    let text = signature["text"]
        .as_str()
        .context("the signature has no text")?;
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(text.as_bytes(), &bytes)
        .map_err(|_| anyhow!("the signature does not verify with key {}", &key[..16]))?;
    let hashes = format!(
        "{}:{}",
        hex::encode(Sha256::digest(sent)),
        hex::encode(Sha256::digest(received))
    );
    match signature["signature_kind"].as_str() {
        Some("provider_tee") => {
            ensure!(
                text == format!("{model}:{hashes}"),
                "the model's signature covers other bytes or another model"
            );
            ensure!(
                key.eq_ignore_ascii_case(model_key),
                "signed by model key {}, not the reviewed key the request was encrypted to",
                &key[..16]
            );
            Ok(Signer::Model(key))
        }
        Some("gateway") => {
            ensure!(text == hashes, "the gateway's signature covers other bytes");
            Ok(Signer::Gateway(key))
        }
        Some(kind) => bail!("the signature's kind {kind} is unknown"),
        None => bail!("the signature names no kind"),
    }
}

/// The first choice's text: the message of an answer, or every delta of a stream's events.
pub fn reply_text(response: &Value) -> Option<String> {
    match response.as_array() {
        Some(events) => events
            .iter()
            .map(|event| {
                event["choices"][0]["delta"]["content"]
                    .as_str()
                    .unwrap_or("")
            })
            .collect::<String>()
            .into(),
        None => response["choices"][0]["message"]["content"]
            .as_str()
            .map(String::from),
    }
}

/// The id a signature is recorded under: the answer's, or a stream's first event's.
pub fn answer_id(response: &Value) -> Option<&str> {
    match response.as_array() {
        Some(events) => events.first()?["id"].as_str(),
        None => response["id"].as_str(),
    }
}

/// A streamed answer's events: each `data:` line's JSON, up to `[DONE]`.
fn events(text: &str) -> Result<Value> {
    let mut events = Vec::new();
    for line in text.lines() {
        let Some(data) = line.strip_prefix("data:").map(str::trim) else {
            continue;
        };
        if data == "[DONE]" {
            return Ok(Value::Array(events));
        }
        events.push(serde_json::from_str(data).context("a stream event is not JSON")?);
    }
    bail!("the stream ended without [DONE]")
}

/// Posts `request` to `{base}/v1/chat/completions` on a connection to a reviewed machine only:
/// the server key is checked in the handshake, so nothing is sent to any other.
pub async fn ask(
    base: &str,
    roots: Arc<dyn ServerCertVerifier>,
    tls_keys: &[String],
    api_key: &str,
    headers: &[(&'static str, String)],
    request: &Value,
) -> Result<Answer> {
    let body = serde_json::to_string(request)?;
    let mut unreviewed = Vec::new();
    for _ in 0..TRIES {
        let (client, pinned) = pinned_client(&roots, tls_keys)?;
        let sent = headers
            .iter()
            .fold(
                client.post(format!("{base}/v1/chat/completions")),
                |post, (name, value)| post.header(*name, value),
            )
            .header(AUTHORIZATION, format!("Bearer {api_key}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .body(body.clone())
            .send()
            .await;
        let seen = pinned.seen.lock().expect("lock").clone();
        let response = match (sent, seen) {
            (Ok(response), Some(seen)) if tls_keys.contains(&seen) => (response, seen),
            (Err(_), Some(seen)) if !tls_keys.contains(&seen) => {
                unreviewed.push(seen);
                continue;
            }
            (Err(e), _) => return Err(e).context("request failed"),
            (Ok(_), _) => bail!("the connection's server key was not checked"),
        };
        let (response, tls_key) = response;
        let status = response.status();
        let text = capped(response).await?;
        if !status.is_success() {
            bail!("the model answered {status}: {text}");
        }
        let response = match request["stream"].as_bool() {
            Some(true) => events(&text)?,
            _ => serde_json::from_str(&text).context("the answer is not JSON")?,
        };
        return Ok(Answer {
            tls_key,
            response,
            sent: body,
            received: text,
        });
    }
    bail!(
        "refused: {TRIES} connections reached only unreviewed machines ({}); nothing was sent",
        unreviewed
            .iter()
            .map(|k| k.get(..16).unwrap_or(k))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// A client whose connections succeed only to a server key in `tls_keys`, and what it saw.
fn pinned_client(
    roots: &Arc<dyn ServerCertVerifier>,
    tls_keys: &[String],
) -> Result<(reqwest::Client, Arc<Pinned>)> {
    let pinned = Arc::new(Pinned {
        inner: roots.clone(),
        allowed: tls_keys.iter().cloned().collect(),
        seen: Mutex::new(None),
    });
    let tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(pinned.clone())
        .with_no_client_auth();
    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .https_only(true)
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(300))
        .user_agent(USER_AGENT)
        .build()?;
    Ok((client, pinned))
}

/// `value` with every byte but RFC 3986's unreserved ones percent-encoded, for a URL.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Fetches the gateway's keyless answer for `model` in NEAR's ephemeral mode, with `nonce`, only
/// from a reviewed gateway machine; the mode takes no TLS binding, so the pinned connection stands in.
pub async fn report(
    base: &str,
    roots: Arc<dyn ServerCertVerifier>,
    tls_keys: &[String],
    model: &str,
    nonce: &str,
) -> Result<String> {
    let url = format!(
        "{base}/v1/attestation/report?model={}&signing_algo=ed25519&key_mode={}&nonce={nonce}",
        encoded(model),
        instance::MODE
    );
    let (client, _) = pinned_client(&roots, tls_keys)?;
    let response = client
        .get(&url)
        .header(ACCEPT, "application/json")
        .header("x-no-aliasing", "true")
        .send()
        .await
        .context("the attestation request failed")?;
    let status = response.status();
    let text = capped(response).await?;
    ensure!(
        status.is_success(),
        "the attestation request answered {status}: {text}"
    );
    Ok(text)
}

/// Fetches the Ed25519 signature NEAR recorded for answer `chat_id`, only from a reviewed
/// machine; one not yet recorded is asked for again, at most `SIGNATURE_TRIES` times.
pub async fn signature(
    base: &str,
    roots: Arc<dyn ServerCertVerifier>,
    tls_keys: &[String],
    api_key: &str,
    chat_id: &str,
    model: &str,
) -> Result<Value> {
    let url = format!(
        "{base}/v1/signature/{}?signing_algo=ed25519&model={}",
        encoded(chat_id),
        encoded(model)
    );
    for attempt in 1..=SIGNATURE_TRIES {
        let (client, _) = pinned_client(&roots, tls_keys)?;
        let response = client
            .get(&url)
            .header(AUTHORIZATION, format!("Bearer {api_key}"))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .context("the signature request failed")?;
        let status = response.status();
        let text = capped(response).await?;
        if status == StatusCode::NOT_FOUND && attempt < SIGNATURE_TRIES {
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        if !status.is_success() {
            bail!("the signature request answered {status}: {text}");
        }
        let signature: Value = serde_json::from_str(&text).context("the signature is not JSON")?;
        if let Some(code) = signature.get("error_code") {
            bail!(
                "no signature is available ({code}): {}",
                signature["message"]
            );
        }
        return Ok(signature);
    }
    bail!("no signature was recorded for {chat_id}")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use ring::signature::{Ed25519KeyPair, KeyPair as _};
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::feed::{Ended, ModelKey};
    use crate::verdict::Status;

    fn kids() -> Vec<String> {
        vec!["kid".into(), "other".into()]
    }

    fn state(keys: usize, kid: &str, seq: u64) -> State {
        State {
            code_hash: "code".into(),
            keys,
            kids: mirror::sorted(vec![kid.into(), "other".into()]),
            checkpoint: None,
            head: Some(mirror::Head {
                seq,
                sha256: "head".into(),
            }),
        }
    }

    fn head(seq: u64) -> HeadRef {
        HeadRef {
            seq,
            sha256: "head".into(),
        }
    }

    fn current(status: Tier, expired: bool) -> Current {
        Current {
            host: "model.example".into(),
            seq: 2,
            method: 1,
            status,
            exp: 200,
            expired,
            corrected_by: None,
            correction: None,
            tls_keys: vec!["aa".into()],
            model_keys: Vec::new(),
            open: Vec::new(),
            machines: Vec::new(),
            ended: None,
            neighbours: Vec::new(),
        }
    }

    fn route(model_key: Option<Tier>) -> Current {
        Current {
            host: "cloud-api.near.ai/z-ai/glm-5.3-flash".into(),
            model_keys: model_key
                .map(|status| ModelKey {
                    key: "cc".into(),
                    status,
                    instance_id: None,
                })
                .into_iter()
                .collect(),
            ..current(Tier::Warning, false)
        }
    }

    #[test]
    fn a_stream_is_read_up_to_done() {
        let text =
            "data: {\"a\":1}\n\n: keep-alive\nevent: error\ndata: {\"b\":2}\n\ndata: [DONE]\n\n";
        assert_eq!(events(text).unwrap(), json!([{ "a": 1 }, { "b": 2 }]));
        assert!(events("data: {\"a\":1}\n\n").is_err());
        assert!(events("data: not json\n\ndata: [DONE]\n").is_err());
        let chunks = json!([
            { "choices": [{ "delta": { "role": "assistant", "content": "Par" } }] },
            { "choices": [{ "delta": { "content": "is" } }] },
        ]);
        assert_eq!(reply_text(&chunks).as_deref(), Some("Paris"));
        let answer = json!({ "choices": [{ "message": { "content": "Paris" } }] });
        assert_eq!(reply_text(&answer).as_deref(), Some("Paris"));
    }

    #[test]
    fn a_gateway_route_needs_an_accepted_model_key() {
        let decide = |current: &Current| {
            decide(
                &state(0, "kid", 2),
                &kids(),
                Some(&head(2)),
                Some(current),
                LENIENT,
            )
        };
        let refused = decide(&route(None)).unwrap_err();
        assert!(refused[0].contains("no accepted model key"), "{refused:?}");
        assert!(decide(&route(Some(Tier::None))).is_err());
        let pass = decide(&route(Some(Tier::Warning))).unwrap();
        assert_eq!(pass.model_keys, ["cc"]);
    }

    #[test]
    fn only_accepted_candidates_are_offered_for_their_own_keys() {
        let reviewed = |scope: &str, id: &str| crate::feed::Reviewed {
            scope: scope.into(),
            instance_id: Some(id.into()),
            workload: None,
            boot: crate::feed::Boot {
                mrtd: Some(id.repeat(2)),
                ..crate::feed::Boot::default()
            },
            tls_key: None,
        };
        let key = |id: &str, status| ModelKey {
            key: id.repeat(32),
            status,
            instance_id: Some(id.into()),
        };
        let current = Current {
            model_keys: vec![key("a1", Tier::Warning), key("b2", Tier::None)],
            machines: vec![
                reviewed("gateway/g1/aa", "a1"),
                reviewed("candidate/a1/cc", "a1"),
                reviewed("candidate/b2/dd", "b2"),
                reviewed("candidate/c3/ee", "c3"),
            ],
            ..route(None)
        };
        let pass = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&current),
            LENIENT,
        )
        .unwrap();
        assert_eq!(
            pass.instances,
            [Machine {
                instance_id: "a1".into(),
                boot: current.machines[1].boot.clone(),
            }]
        );
    }

    #[test]
    fn a_refused_warning_does_not_repeat_its_consequence() {
        let strict = |current: &Current| {
            decide(
                &state(0, "kid", 2),
                &kids(),
                Some(&head(2)),
                Some(current),
                STRICT,
            )
            .unwrap_err()
        };
        let refused = strict(&route(Some(Tier::Warning)));
        assert_eq!(
            refused,
            ["verdict 2 is \"warning\"; pass --accept warning to accept it"]
        );
        let refused = strict(&route(Some(Tier::None)));
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused[1].contains("no accepted model key"), "{refused:?}");
    }

    #[test]
    fn a_passed_warning_carries_its_reasons() {
        let open = OpenCheck {
            scope: "candidate/19aea1693533dc2d/aaf70a60".into(),
            id: "nvswitch".into(),
            status: Status::Warn,
            detail: "no switch evidence".into(),
        };
        let warning = Current {
            open: vec![open.clone()],
            ..current(Tier::Warning, false)
        };
        let pass = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&warning),
            LENIENT,
        )
        .unwrap();
        assert_eq!(pass.open, [open]);
        assert_eq!(scope_name(&pass.open[0].scope), "candidate 19aea169");
        assert_eq!(scope_name("19aea1693533dc2d/aaf70a60"), "machine 19aea169");
        assert_eq!(scope_name("route"), "route");
    }

    const STRICT: Policy = Policy {
        accept_warning: false,
    };
    const LENIENT: Policy = Policy {
        accept_warning: true,
    };

    #[test]
    fn an_affirming_verdict_passes() {
        let pass = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&current(Tier::Affirming, false)),
            STRICT,
        )
        .unwrap();
        assert_eq!((pass.seq, pass.tls_keys), (2, vec!["aa".to_string()]));
    }

    #[test]
    fn the_key_set_must_match_in_any_order() {
        let affirming = current(Tier::Affirming, false);
        let decide = |kids: &[String]| {
            decide(
                &state(0, "kid", 2),
                kids,
                Some(&head(2)),
                Some(&affirming),
                STRICT,
            )
        };
        assert!(decide(&["other".into(), "kid".into()]).is_ok());
        let refused = decide(&["kid".into()]).unwrap_err();
        assert!(refused[0].contains("feed keys"), "{refused:?}");
    }

    #[test]
    fn a_gateway_route_connects_to_its_host() {
        assert_eq!(
            connect("cloud-api.near.ai/z-ai/glm-5.3-flash"),
            ("cloud-api.near.ai", Some("z-ai/glm-5.3-flash"))
        );
        assert_eq!(
            connect("glm-5-3-flash.completions.near.ai"),
            ("glm-5-3-flash.completions.near.ai", None)
        );
    }

    #[test]
    fn a_warning_passes_only_when_accepted() {
        let warning = current(Tier::Warning, false);
        let refused = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&warning),
            STRICT,
        )
        .unwrap_err();
        assert!(refused[0].contains("--accept warning"), "{refused:?}");
        assert!(
            decide(
                &state(0, "kid", 2),
                &kids(),
                Some(&head(2)),
                Some(&warning),
                LENIENT
            )
            .is_ok()
        );
        for status in [Tier::None, Tier::Contraindicated] {
            let bad = current(status, false);
            assert!(
                decide(
                    &state(0, "kid", 2),
                    &kids(),
                    Some(&head(2)),
                    Some(&bad),
                    LENIENT
                )
                .is_err()
            );
        }
    }

    #[test]
    fn every_reason_is_given() {
        let refused = decide(
            &state(1, "third", 3),
            &kids(),
            Some(&head(2)),
            Some(&current(Tier::Affirming, true)),
            LENIENT,
        )
        .unwrap_err();
        assert_eq!(refused.len(), 4, "{refused:?}");
        let none = decide(&state(0, "kid", 2), &kids(), Some(&head(2)), None, LENIENT).unwrap_err();
        assert_eq!(none, ["the feed has no verdict for this host"]);
    }

    #[test]
    fn a_verdict_of_a_method_this_build_does_not_know_is_refused() {
        let later = Current {
            method: METHOD + 1,
            ..current(Tier::Affirming, false)
        };
        let refused = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&later),
            LENIENT,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            [format!(
                "verdict 2 follows method {}, which this build does not know; use a release that does",
                METHOD + 1
            )]
        );
    }

    #[test]
    fn an_ended_host_is_refused_with_its_successor() {
        let ended = Current {
            ended: Some(Ended {
                reason: "served through the gateway only".into(),
                successor: Some("cloud-api.near.ai/z-ai/glm-5.3-flash".into()),
            }),
            ..current(Tier::None, false)
        };
        let refused = decide(
            &state(0, "kid", 2),
            &kids(),
            Some(&head(2)),
            Some(&ended),
            LENIENT,
        )
        .unwrap_err();
        assert_eq!(
            refused,
            [
                "entry 2 ended this host: served through the gateway only; use cloud-api.near.ai/z-ai/glm-5.3-flash"
            ]
        );
    }

    struct Server {
        base: String,
        roots: Arc<dyn ServerCertVerifier>,
        tls_key: String,
        connections: Arc<AtomicUsize>,
        requests: Arc<AtomicUsize>,
    }

    /// A local TLS server under a throwaway CA, answering one chat completion per connection.
    async fn server() -> Server {
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca)
            .unwrap();
        let tls_key = spki_sha256(leaf.der()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("https://{}", listener.local_addr().unwrap());
        let (connections, requests) =
            (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (c, r) = (connections.clone(), requests.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                c.fetch_add(1, Ordering::SeqCst);
                let (acceptor, r) = (acceptor.clone(), r.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 16 * 1024];
                    let Ok(n) = tls.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let seen = r.fetch_add(1, Ordering::SeqCst);
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let (status, body) = match head.split_whitespace().nth(1) {
                        Some(path) if path.starts_with("/v1/signature/") && seen == 0 => (
                            "404 Not Found",
                            r#"{"error":{"message":"not yet","type":"x"}}"#,
                        ),
                        Some(path) if path.starts_with("/v1/signature/") => {
                            assert_eq!(
                                path,
                                "/v1/signature/chatcmpl-1?signing_algo=ed25519&model=z-ai%2Fglm"
                            );
                            ("200 OK", SIGNATURE)
                        }
                        _ => ("200 OK", ANSWER),
                    };
                    let reply = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        let mut store = RootCertStore::empty();
        store.add(ca.der().clone()).unwrap();
        let roots = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
            .build()
            .unwrap();
        Server {
            base,
            roots,
            tls_key,
            connections,
            requests,
        }
    }

    const ANSWER: &str = r#"{"choices":[{"message":{"content":"hello"}}]}"#;
    const SIGNATURE: &str =
        r#"{"text":"t","signature":"00","signing_address":"00","signing_algo":"ed25519"}"#;

    fn request() -> Value {
        json!({ "model": "test", "messages": [{ "role": "user", "content": "hi" }] })
    }

    #[tokio::test]
    async fn a_signature_not_yet_recorded_is_asked_for_again() {
        let s = server().await;
        let signature = signature(
            &s.base,
            s.roots.clone(),
            std::slice::from_ref(&s.tls_key),
            "test-key",
            "chatcmpl-1",
            "z-ai/glm",
        )
        .await
        .unwrap();
        assert_eq!(signature, serde_json::from_str::<Value>(SIGNATURE).unwrap());
        assert_eq!(s.requests.load(Ordering::SeqCst), 2);
        assert!(
            super::signature(&s.base, s.roots.clone(), &["00".repeat(32)], "k", "c", "m")
                .await
                .is_err()
        );
    }

    struct Signed {
        key: Ed25519KeyPair,
        sent: &'static [u8],
        received: &'static [u8],
    }

    impl Signed {
        fn new() -> Self {
            Self {
                key: Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap(),
                sent: br#"{"model":"z-ai/glm","encrypted_request":"aa"}"#,
                received: b"data: {\"id\":\"chatcmpl-1\"}\n\ndata: [DONE]\n\n",
            }
        }

        fn public(&self) -> String {
            hex::encode(self.key.public_key().as_ref())
        }

        fn hashes(&self) -> String {
            format!(
                "{}:{}",
                hex::encode(Sha256::digest(self.sent)),
                hex::encode(Sha256::digest(self.received))
            )
        }

        fn signature(&self, kind: Option<&str>, text: &str) -> Value {
            let mut signature = json!({
                "text": text,
                "signature": hex::encode(self.key.sign(text.as_bytes())),
                "signing_address": self.public(),
                "signing_algo": "ed25519",
            });
            if let Some(kind) = kind {
                signature["signature_kind"] = json!(kind);
            }
            signature
        }

        fn check(&self, signature: &Value, model_key: &str) -> Result<Signer> {
            signer(signature, "z-ai/glm", model_key, self.sent, self.received)
        }
    }

    #[test]
    fn a_model_signature_must_cover_these_bytes_by_the_reviewed_key() {
        let s = Signed::new();
        let text = format!("z-ai/glm:{}", s.hashes());
        let model = s.signature(Some("provider_tee"), &text);
        assert_eq!(
            s.check(&model, &s.public()).unwrap(),
            Signer::Model(s.public())
        );
        assert_eq!(
            s.check(&model, &s.public().to_uppercase()).unwrap(),
            Signer::Model(s.public())
        );
        let other = s.check(&model, &"ab".repeat(32)).unwrap_err().to_string();
        assert!(other.contains("not the reviewed key"), "{other}");
        let alias = s.signature(Some("provider_tee"), &format!("glm:{}", s.hashes()));
        assert!(s.check(&alias, &s.public()).is_err());
        let gateway_text = s.signature(Some("provider_tee"), &s.hashes());
        assert!(s.check(&gateway_text, &s.public()).is_err());
    }

    #[test]
    fn a_gateway_signature_is_named_as_such() {
        let s = Signed::new();
        let gateway = s.signature(Some("gateway"), &s.hashes());
        assert_eq!(
            s.check(&gateway, &"ab".repeat(32)).unwrap(),
            Signer::Gateway(s.public())
        );
        let modelled = s.signature(Some("gateway"), &format!("z-ai/glm:{}", s.hashes()));
        assert!(s.check(&modelled, &s.public()).is_err());
    }

    #[test]
    fn a_signature_that_does_not_verify_or_name_its_kind_is_refused() {
        let s = Signed::new();
        let text = format!("z-ai/glm:{}", s.hashes());
        let mut forged = s.signature(Some("provider_tee"), &text);
        forged["text"] = json!(format!("z-ai/glm:{}", "0".repeat(129)));
        let error = s.check(&forged, &s.public()).unwrap_err().to_string();
        assert!(error.contains("does not verify"), "{error}");
        let mut ecdsa = s.signature(Some("provider_tee"), &text);
        ecdsa["signing_algo"] = json!("ecdsa");
        assert!(s.check(&ecdsa, &s.public()).is_err());
        let mut short = s.signature(Some("provider_tee"), &text);
        short["signing_address"] = json!("ab");
        assert!(s.check(&short, &s.public()).is_err());
        for kind in [None, Some("enclave")] {
            let unknown = s.signature(kind, &text);
            assert!(s.check(&unknown, &s.public()).is_err());
        }
        let other_bytes = Signed {
            received: b"data: [DONE]\n\n",
            ..Signed::new()
        };
        assert!(
            other_bytes
                .check(&s.signature(Some("provider_tee"), &text), &s.public())
                .is_err()
        );
    }

    #[test]
    fn answers_recorded_from_near_verify_byte_for_byte() {
        for (fixture, stream) in [
            (include_str!("../tests/fixtures/signed-answer.json"), false),
            (include_str!("../tests/fixtures/signed-stream.json"), true),
        ] {
            let recorded: Recorded = serde_json::from_str(fixture).unwrap();
            assert_eq!(recorded.stream, stream);
            assert_eq!(recorded.signature["signature_kind"], "provider_tee");
            assert_eq!(
                recorded.signer().unwrap(),
                Signer::Model(recorded.model_key.clone())
            );
            let response = if stream {
                events(&recorded.received).unwrap()
            } else {
                serde_json::from_str(&recorded.received).unwrap()
            };
            assert!(answer_id(&response).is_some());
            let changes: [fn(&mut Recorded); 4] = [
                |r| r.received = r.received.replacen(',', ", ", 1),
                |r| r.sent = r.sent.replacen(',', ", ", 1),
                |r| r.model = r.model.replace("z-ai/", ""),
                |r| r.model_key = "ab".repeat(32),
            ];
            for change in changes {
                let mut changed: Recorded = serde_json::from_str(fixture).unwrap();
                change(&mut changed);
                assert!(changed.signer().is_err());
            }
        }
    }

    #[test]
    fn a_signature_id_is_the_answer_or_first_event() {
        assert_eq!(
            answer_id(&json!({ "id": "chatcmpl-1" })),
            Some("chatcmpl-1")
        );
        assert_eq!(
            answer_id(&json!([{ "id": "chatcmpl-2" }, { "id": "x" }])),
            Some("chatcmpl-2")
        );
        assert_eq!(answer_id(&json!([])), None);
        assert_eq!(encoded("z-ai/glm-5.3_flash~"), "z-ai%2Fglm-5.3_flash~");
    }

    #[tokio::test]
    async fn a_reviewed_machine_is_asked() {
        let s = server().await;
        let answer = ask(
            &s.base,
            s.roots.clone(),
            std::slice::from_ref(&s.tls_key),
            "test-key",
            &[],
            &request(),
        )
        .await
        .unwrap();
        assert_eq!(answer.tls_key, s.tls_key);
        assert_eq!(answer.response["choices"][0]["message"]["content"], "hello");
        assert_eq!(answer.sent, serde_json::to_string(&request()).unwrap());
        assert_eq!(answer.received, ANSWER);
        assert_eq!(s.requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nothing_is_sent_to_an_unreviewed_machine() {
        let s = server().await;
        let error = ask(
            &s.base,
            s.roots.clone(),
            &["00".repeat(32)],
            "test-key",
            &[],
            &request(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("nothing was sent"), "{error}");
        assert!(error.contains(&s.tls_key[..16]), "{error}");
        assert_eq!(s.connections.load(Ordering::SeqCst), TRIES as usize);
        assert_eq!(s.requests.load(Ordering::SeqCst), 0);
    }
}
