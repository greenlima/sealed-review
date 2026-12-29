//! Build attestations: GitHub's keyless Sigstore bundles for an image digest, verified offline
//! against Sigstore's trusted root pinned in `profiles/sigstore.json` (refreshed through TUF by the
//! development harness), from the source repository a reviewed table names for the image
//! (`profiles/provenance.json`), so that an image cannot name its own repository.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use der::asn1::{ObjectIdentifier, Utf8StringRef};
use der::{Decode, Encode};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    UnparsedPublicKey, VerificationAlgorithm,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

use crate::deploy::{self, File, hub};
use crate::moment::Moment;
use crate::report::Report;
use crate::verdict::{Check, Status};

const BUNDLE_V03: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
const IN_TOTO: &str = "application/vnd.in-toto+json";
const STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
const SLSA_V1: &str = "https://slsa.dev/provenance/v1";
const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
const GITHUB_HOSTED: &str = "github-hosted";
const LOG_KEY: &str = "PKIX_ECDSA_P256_SHA_256";
const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
/// Object identifiers by arc, so that the export guard does not read them as IPv4 addresses.
const KEY_USAGE: &[u32] = &[2, 5, 29, 15];
const EXTENDED_KEY_USAGE: &[u32] = &[2, 5, 29, 37];
const CODE_SIGNING: &[u32] = &[1, 3, 6, 1, 5, 5, 7, 3, 3];
/// Fulcio's certificate extensions, each a DER UTF8String.
const ISSUER: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 8];
const SIGNER: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 9];
const RUNNER: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 11];
const SOURCE: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 12];
const SOURCE_COMMIT: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 13];
const SOURCE_REF: &[u32] = &[1, 3, 6, 1, 4, 1, 57264, 1, 14];
pub const ID: &str = "image_provenance";
const LINK: u8 = 6;

#[derive(Debug, Deserialize)]
struct Table {
    repositories: BTreeMap<String, String>,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../profiles/provenance.json"))
        .expect("profiles/provenance.json holds the reviewed image repositories")
});

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrustedRoot {
    tlogs: Vec<Tlog>,
    certificate_authorities: Vec<Authority>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tlog {
    base_url: String,
    public_key: PublicKey,
    log_id: KeyId,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicKey {
    raw_bytes: String,
    key_details: String,
    valid_for: Option<Period>,
}

#[derive(Debug, Deserialize)]
struct Period {
    start: String,
    end: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyId {
    key_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Authority {
    cert_chain: Chain,
    valid_for: Period,
}

#[derive(Debug, Deserialize)]
struct Chain {
    certificates: Vec<Raw>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    raw_bytes: String,
}

static ROOT: LazyLock<TrustedRoot> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../profiles/sigstore.json"))
        .expect("profiles/sigstore.json holds Sigstore's trusted root")
});

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bundle {
    media_type: String,
    verification_material: Material,
    dsse_envelope: Envelope,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Material {
    certificate: Raw,
    tlog_entries: Vec<Entry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    log_index: String,
    log_id: KeyId,
    kind_version: KindVersion,
    integrated_time: String,
    inclusion_promise: Option<Promise>,
    inclusion_proof: Proof,
    canonicalized_body: String,
}

#[derive(Debug, Deserialize)]
struct KindVersion {
    kind: String,
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Promise {
    signed_entry_timestamp: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    log_index: String,
    root_hash: String,
    tree_size: String,
    hashes: Vec<String>,
    checkpoint: Checkpoint,
}

#[derive(Debug, Deserialize)]
struct Checkpoint {
    envelope: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload: String,
    payload_type: String,
    signatures: Vec<Signature>,
}

#[derive(Debug, Deserialize)]
struct Signature {
    sig: String,
}

/// Rekor's `dsse` 0.0.1 entry body.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Body {
    api_version: String,
    kind: String,
    spec: Spec,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    payload_hash: Hash,
    signatures: Vec<Logged>,
}

#[derive(Debug, Deserialize)]
struct Hash {
    algorithm: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct Logged {
    signature: String,
    verifier: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    subject: Vec<Subject>,
    predicate_type: String,
    predicate: Predicate,
}

#[derive(Debug, Deserialize)]
struct Subject {
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Predicate {
    build_definition: BuildDefinition,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BuildDefinition {
    #[serde(default)]
    resolved_dependencies: Vec<Dependency>,
}

#[derive(Debug, Deserialize)]
struct Dependency {
    #[serde(default)]
    digest: BTreeMap<String, String>,
}

/// GitHub's answer for `/repos/{repository}/attestations/{digest}`.
#[derive(Debug, Deserialize)]
struct Answer {
    attestations: Vec<Listed>,
}

#[derive(Debug, Deserialize)]
struct Listed {
    bundle: Value,
}

/// What a verified attestation says built the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Attested {
    pub repository: String,
    pub workflow: String,
    pub git_ref: String,
    pub commit: String,
    /// When Rekor logged the signature, seconds since the Unix epoch.
    pub logged_at: u64,
}

/// Every attestation of one answer: those that verified, and why each other one did not.
#[derive(Debug, Default, Serialize)]
pub struct Appraisal {
    pub verified: Vec<Attested>,
    pub refused: Vec<String>,
}

/// The reviewed source repository of an image (`docker.io/nearaidev/cloud-api@sha256:…`), if listed.
pub fn repository(image: &str) -> Option<&'static str> {
    let name = image.split('@').next().unwrap_or(image);
    let name = match name.rsplit_once(':') {
        Some((before, tag)) if !tag.contains('/') => before,
        _ => name,
    };
    TABLE.repositories.get(hub(name)).map(String::as_str)
}

/// Verifies every attestation in GitHub's answer for `digest` (hex SHA-256, `sha256:` optional).
pub fn appraise(answer: &str, digest: &str, repository: &str) -> Result<Appraisal> {
    let answer: Answer =
        serde_json::from_str(answer).context("not GitHub's attestations answer")?;
    let digest = digest.strip_prefix("sha256:").unwrap_or(digest);
    Ok(answer
        .attestations
        .into_iter()
        .map(|listed| {
            serde_json::from_value::<Bundle>(listed.bundle)
                .context("not a Sigstore bundle")
                .and_then(|bundle| verify(&bundle, digest, repository))
        })
        .fold(Appraisal::default(), |mut appraisal, result| {
            match result {
                Ok(attested) => appraisal.verified.push(attested),
                Err(e) => appraisal.refused.push(format!("{e:#}")),
            }
            appraisal
        }))
}

fn verify(bundle: &Bundle, digest: &str, repository: &str) -> Result<Attested> {
    ensure!(
        bundle.media_type == BUNDLE_V03,
        "bundle format {} (only {BUNDLE_V03} is read)",
        bundle.media_type
    );
    let [entry] = bundle.verification_material.tlog_entries.as_slice() else {
        bail!(
            "{} Rekor entries, one expected",
            bundle.verification_material.tlog_entries.len()
        );
    };
    let logged_at: u64 = entry.integrated_time.parse().context("Rekor's time")?;
    let body = logged(entry, logged_at)?;
    let cert_der = b64(&bundle.verification_material.certificate.raw_bytes)?;
    let leaf = Certificate::from_der(&cert_der).context("the signing certificate")?;
    chained(&leaf, logged_at)?;
    code_signing(&leaf)?;
    let envelope = &bundle.dsse_envelope;
    let [signature] = envelope.signatures.as_slice() else {
        bail!(
            "{} DSSE signatures, one expected",
            envelope.signatures.len()
        );
    };
    let signature = b64(&signature.sig)?;
    let payload = b64(&envelope.payload)?;
    let key = key_of(&leaf);
    let hash = if key.len() == 97 {
        ECDSA_WITH_SHA384
    } else {
        ECDSA_WITH_SHA256
    };
    UnparsedPublicKey::new(algorithm(hash, key)?, key)
        .verify(&pae(&envelope.payload_type, &payload), &signature)
        .map_err(|_| anyhow!("the DSSE signature is not the certificate's"))?;
    same_signature(&body, &payload, &signature, &cert_der)?;
    let attested = identity(&leaf, repository, logged_at)?;
    statement(envelope, &payload, digest, &attested.commit)?;
    Ok(attested)
}

/// Rekor's entry: in the log (inclusion proof, signed checkpoint) and promised (signed entry timestamp).
fn logged(entry: &Entry, at: u64) -> Result<Body> {
    ensure!(
        entry.kind_version.kind == "dsse" && entry.kind_version.version == "0.0.1",
        "Rekor entry kind {} {}",
        entry.kind_version.kind,
        entry.kind_version.version
    );
    let (tlog, key) = log_key(&entry.log_id.key_id, at)?;
    let log_id = b64(&entry.log_id.key_id)?;
    let body_bytes = b64(&entry.canonicalized_body)?;
    let proof = &entry.inclusion_proof;
    let index: u64 = proof.log_index.parse().context("the proof's index")?;
    let size: u64 = proof.tree_size.parse().context("the proof's tree size")?;
    let root = b64(&proof.root_hash)?;
    let path = proof
        .hashes
        .iter()
        .map(|h| {
            b64(h)?
                .try_into()
                .map_err(|_| anyhow!("a proof hash is not 32 bytes"))
        })
        .collect::<Result<Vec<[u8; 32]>>>()?;
    let leaf = leaf_hash(&body_bytes);
    ensure!(
        included(index, size, leaf, &path).is_some_and(|r| r.as_slice() == root),
        "the inclusion proof does not lead to the checkpoint's root"
    );
    checkpoint(&proof.checkpoint.envelope, tlog, &key, &log_id, size, &root)?;
    let promise = entry
        .inclusion_promise
        .as_ref()
        .context("no signed entry timestamp")?;
    let global: u64 = entry.log_index.parse().context("Rekor's index")?;
    let promised = format!(
        r#"{{"body":"{}","integratedTime":{at},"logID":"{}","logIndex":{global}}}"#,
        entry.canonicalized_body,
        hex::encode(&log_id)
    );
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key)
        .verify(promised.as_bytes(), &b64(&promise.signed_entry_timestamp)?)
        .map_err(|_| anyhow!("the signed entry timestamp is not the log's"))?;
    serde_json::from_slice(&body_bytes).context("Rekor's entry body")
}

/// The pinned log with this id, valid at `at`, and its P-256 point.
fn log_key(log_id: &str, at: u64) -> Result<(&'static Tlog, Vec<u8>)> {
    let tlog = ROOT
        .tlogs
        .iter()
        .find(|t| {
            t.log_id.key_id == log_id
                && t.public_key.key_details == LOG_KEY
                && t.public_key
                    .valid_for
                    .as_ref()
                    .is_some_and(|p| p.covers(at))
        })
        .with_context(|| {
            format!("log {log_id} is not in the pinned trusted root, or not valid then")
        })?;
    let spki_der = b64(&tlog.public_key.raw_bytes)?;
    ensure!(
        Sha256::digest(&spki_der).as_slice() == b64(log_id)?,
        "the log's id is not its key's hash"
    );
    let spki = SubjectPublicKeyInfoOwned::from_der(&spki_der).context("the log's key")?;
    Ok((tlog, spki.subject_public_key.raw_bytes().to_vec()))
}

/// The checkpoint names the proof's tree and is signed by the log's key (a signed note).
fn checkpoint(
    envelope: &str,
    tlog: &Tlog,
    key: &[u8],
    log_id: &[u8],
    size: u64,
    root: &[u8],
) -> Result<()> {
    let (text, signatures) = envelope
        .split_once("\n\n")
        .context("the checkpoint is not a signed note")?;
    let note = format!("{text}\n");
    let mut lines = note.lines();
    let (Some(origin), Some(tree), Some(hash)) = (lines.next(), lines.next(), lines.next()) else {
        bail!("the checkpoint lacks its origin, size or root");
    };
    let host = tlog.base_url.trim_start_matches("https://");
    ensure!(
        origin.starts_with(&format!("{host} - ")),
        "the checkpoint is from {origin}, not {host}"
    );
    ensure!(
        tree.parse::<u64>().ok() == Some(size) && b64(hash)? == root,
        "the checkpoint is not the inclusion proof's tree"
    );
    let signed = signatures
        .lines()
        .filter_map(|line| line.strip_prefix("\u{2014} "))
        .filter_map(|line| line.split_once(' '))
        .filter(|(name, _)| *name == host)
        .filter_map(|(_, sig)| STANDARD.decode(sig).ok())
        .any(|sig| {
            sig.len() > 4
                && sig[..4] == log_id[..4]
                && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
                    .verify(note.as_bytes(), &sig[4..])
                    .is_ok()
        });
    ensure!(signed, "the checkpoint is not signed by the log's key");
    Ok(())
}

fn leaf_hash(entry: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0]);
    hasher.update(entry);
    hasher.finalize().into()
}

fn node(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([1]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// The root an inclusion proof leads to (RFC 9162, 2.1.3, "Verifying an Inclusion Proof"), or `None` if the proof is malformed.
fn included(index: u64, size: u64, leaf: [u8; 32], path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if index >= size {
        return None;
    }
    let (mut f, mut s, mut root) = (index, size - 1, leaf);
    for sibling in path {
        if s == 0 {
            return None;
        }
        if f & 1 == 1 || f == s {
            root = node(sibling, &root);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            root = node(&root, sibling);
        }
        f >>= 1;
        s >>= 1;
    }
    (s == 0).then_some(root)
}

impl Period {
    fn covers(&self, at: u64) -> bool {
        let at = Moment::of_unix(at);
        let started = self.start.parse::<Moment>().is_ok_and(|s| s <= at);
        let open = self
            .end
            .as_ref()
            .is_none_or(|end| end.parse::<Moment>().is_ok_and(|e| at <= e));
        started && open
    }
}

fn unix(time: &x509_cert::time::Time) -> u64 {
    time.to_unix_duration().as_secs()
}

fn valid_at(cert: &Certificate, at: u64) -> bool {
    let validity = cert.tbs_certificate().validity();
    (unix(&validity.not_before)..=unix(&validity.not_after)).contains(&at)
}

fn key_of(cert: &Certificate) -> &[u8] {
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes()
}

fn algorithm(signature: &str, key: &[u8]) -> Result<&'static dyn VerificationAlgorithm> {
    Ok(match (signature, key.len()) {
        (ECDSA_WITH_SHA256, 65) => &ECDSA_P256_SHA256_ASN1,
        (ECDSA_WITH_SHA384, 65) => &ECDSA_P256_SHA384_ASN1,
        (ECDSA_WITH_SHA256, 97) => &ECDSA_P384_SHA256_ASN1,
        (ECDSA_WITH_SHA384, 97) => &ECDSA_P384_SHA384_ASN1,
        (oid, len) => bail!("signature {oid} with a {len}-byte key"),
    })
}

fn signed_by(cert: &Certificate, issuer: &Certificate) -> Result<()> {
    ensure!(
        cert.tbs_certificate().issuer() == issuer.tbs_certificate().subject(),
        "issued by another name"
    );
    let tbs = cert.tbs_certificate().to_der()?;
    let key = key_of(issuer);
    let oid = cert.signature_algorithm().oid.to_string();
    UnparsedPublicKey::new(algorithm(&oid, key)?, key)
        .verify(&tbs, cert.signature().raw_bytes())
        .map_err(|_| anyhow!("the signature does not verify"))
}

fn chain_to(leaf: &Certificate, authority: &Authority, at: u64) -> Result<()> {
    let chain = authority
        .cert_chain
        .certificates
        .iter()
        .map(|c| Ok(Certificate::from_der(&b64(&c.raw_bytes)?)?))
        .collect::<Result<Vec<Certificate>>>()?;
    chain.iter().try_fold(leaf, |child, issuer| {
        ensure!(valid_at(issuer, at), "a CA certificate was not valid then");
        signed_by(child, issuer)?;
        Ok(issuer)
    })?;
    Ok(())
}

/// The certificate chains to a pinned Fulcio CA, every certificate valid when Rekor logged the entry.
fn chained(leaf: &Certificate, at: u64) -> Result<()> {
    ensure!(
        valid_at(leaf, at),
        "the signing certificate was not valid when Rekor logged it"
    );
    let mut reasons = Vec::new();
    for authority in ROOT
        .certificate_authorities
        .iter()
        .filter(|a| a.valid_for.covers(at))
    {
        match chain_to(leaf, authority, at) {
            Ok(()) => return Ok(()),
            Err(e) => reasons.push(format!("{e:#}")),
        }
    }
    bail!(
        "not issued by a pinned Fulcio CA valid then ({})",
        reasons.join("; ")
    )
}

fn is(oid: &ObjectIdentifier, arcs: &[u32]) -> bool {
    oid.arcs().eq(arcs.iter().copied())
}

fn dotted(arcs: &[u32]) -> String {
    arcs.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn extension<'c>(cert: &'c Certificate, oid: &[u32]) -> Option<&'c [u8]> {
    cert.tbs_certificate()
        .extensions()?
        .iter()
        .find(|e| is(&e.extn_id, oid))
        .map(|e| e.extn_value.as_bytes())
}

fn text(cert: &Certificate, oid: &[u32]) -> Result<String> {
    let raw =
        extension(cert, oid).with_context(|| format!("the certificate has no {}", dotted(oid)))?;
    Ok(Utf8StringRef::from_der(raw)
        .with_context(|| format!("{} is not a UTF8String", dotted(oid)))?
        .as_str()
        .to_owned())
}

fn code_signing(leaf: &Certificate) -> Result<()> {
    let usage = extension(leaf, KEY_USAGE).context("the certificate has no key usage")?;
    ensure!(
        KeyUsage::from_der(usage)?.digital_signature(),
        "the certificate is not for signatures"
    );
    let extended =
        extension(leaf, EXTENDED_KEY_USAGE).context("the certificate has no extended key usage")?;
    ensure!(
        ExtendedKeyUsage::from_der(extended)?
            .0
            .iter()
            .any(|oid| is(oid, CODE_SIGNING)),
        "the certificate is not for code signing"
    );
    Ok(())
}

/// DSSE's pre-authentication encoding.
fn pae(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!("DSSEv1 {} {kind} {} ", kind.len(), payload.len()).into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

fn pem_der(pem: &[u8]) -> Result<Vec<u8>> {
    let body: String = std::str::from_utf8(pem)?
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    b64(&body)
}

/// Rekor's entry holds this payload, this signature and this certificate.
fn same_signature(body: &Body, payload: &[u8], signature: &[u8], cert_der: &[u8]) -> Result<()> {
    ensure!(
        body.kind == "dsse" && body.api_version == "0.0.1",
        "Rekor's body is {} {}",
        body.kind,
        body.api_version
    );
    ensure!(
        body.spec.payload_hash.algorithm == "sha256"
            && body.spec.payload_hash.value == hex::encode(Sha256::digest(payload)),
        "Rekor's entry is for another payload"
    );
    let [logged] = body.spec.signatures.as_slice() else {
        bail!(
            "Rekor's entry holds {} signatures",
            body.spec.signatures.len()
        );
    };
    ensure!(
        b64(&logged.signature)? == signature,
        "Rekor's entry holds another signature"
    );
    ensure!(
        pem_der(&b64(&logged.verifier)?)? == cert_der,
        "Rekor's entry holds another certificate"
    );
    Ok(())
}

/// Who signed: GitHub Actions, a workflow of the reviewed repository, on a GitHub-hosted runner.
fn identity(leaf: &Certificate, repository: &str, logged_at: u64) -> Result<Attested> {
    let issuer = text(leaf, ISSUER)?;
    ensure!(
        issuer == GITHUB_ISSUER,
        "issued for {issuer}, not GitHub Actions"
    );
    let source = format!("https://github.com/{repository}");
    let built_from = text(leaf, SOURCE)?;
    ensure!(
        built_from == source,
        "built from {built_from}, not {source}"
    );
    let signer = text(leaf, SIGNER)?;
    let workflow = signer
        .strip_prefix(&format!("{source}/"))
        .filter(|w| w.starts_with(".github/workflows/"))
        .and_then(|w| w.split('@').next())
        .with_context(|| format!("signed by {signer}, not a workflow of {source}"))?;
    let runner = text(leaf, RUNNER)?;
    ensure!(runner == GITHUB_HOSTED, "built on a {runner} runner");
    Ok(Attested {
        repository: repository.to_owned(),
        workflow: workflow.to_owned(),
        git_ref: text(leaf, SOURCE_REF)?,
        commit: text(leaf, SOURCE_COMMIT)?,
        logged_at,
    })
}

/// The statement is SLSA provenance for this digest, from the certificate's commit.
fn statement(envelope: &Envelope, payload: &[u8], digest: &str, commit: &str) -> Result<()> {
    ensure!(
        envelope.payload_type == IN_TOTO,
        "payload type {}",
        envelope.payload_type
    );
    let statement: Statement = serde_json::from_slice(payload).context("the in-toto statement")?;
    ensure!(
        statement.kind == STATEMENT_V1 && statement.predicate_type == SLSA_V1,
        "a {} statement of {}, not SLSA provenance v1",
        statement.kind,
        statement.predicate_type
    );
    ensure!(
        statement
            .subject
            .iter()
            .any(|s| s.digest.get("sha256").is_some_and(|d| d == digest)),
        "the attestation is for another image"
    );
    ensure!(
        statement
            .predicate
            .build_definition
            .resolved_dependencies
            .iter()
            .any(|d| d.digest.get("gitCommit").is_some_and(|c| c == commit)),
        "the provenance names another commit than the certificate"
    );
    Ok(())
}

fn b64(text: &str) -> Result<Vec<u8>> {
    STANDARD.decode(text).context("not base64")
}

/// GitHub's answer on the build attestations of one image digest, kept in the evidence as received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    /// The reviewed repository asked.
    pub repository: String,
    /// `sha256:` and the image's digest.
    pub digest: String,
    /// The body exactly as received; absent when GitHub has no attestation or did not answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    /// Why GitHub did not answer (rate limit, network).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// GitHub's answers by repository and digest, so each is asked once across earlier evidence and a run.
#[derive(Debug, Default)]
pub struct Asked(BTreeMap<(String, String), Lookup>);

impl Asked {
    /// Starts from the answers in earlier evidence; a question GitHub did not answer is asked again.
    pub fn seeded<'a>(earlier: impl IntoIterator<Item = &'a Lookup>) -> Self {
        Self(
            earlier
                .into_iter()
                .filter(|l| l.error.is_none())
                .map(|l| ((l.repository.clone(), l.digest.clone()), l.clone()))
                .collect(),
        )
    }
}

/// The reviewed repository and the `sha256:` digest of an image pinned by digest.
fn listed(image: &str) -> Option<(&'static str, String)> {
    let (_, digest) = image.split_once("@sha256:")?;
    let hex = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then(|| repository(image).map(|r| (r, format!("sha256:{digest}"))))?
}

/// GitHub's answer for each image of `report` (its measured compose and the running services of
/// `files`) that the reviewed table lists.
pub async fn ask(
    client: &reqwest::Client,
    report: &Report,
    files: &[File],
    asked: &mut Asked,
) -> Vec<Lookup> {
    let actions = report
        .compose_manager_attestation
        .as_ref()
        .map(|m| m.actions.as_slice());
    let (images, _) = deploy::images(&report.info.tcb_info.app_compose, actions, files);
    let mut lookups = Vec::new();
    for (repository, digest) in images.iter().filter_map(|i| listed(i)) {
        let key = (repository.to_owned(), digest);
        if !asked.0.contains_key(&key) {
            let url = format!("{}/{repository}/attestations/{}", deploy::API, key.1);
            let (answer, error) = match deploy::github(client, &url).await {
                Ok(answer) => (answer, None),
                Err(e) => {
                    eprintln!("GitHub, {repository} {}: {e:#}", key.1);
                    (None, Some(format!("{e:#}")))
                }
            };
            let lookup = Lookup {
                repository: key.0.clone(),
                digest: key.1.clone(),
                answer,
                error,
            };
            asked.0.insert(key.clone(), lookup);
        }
        lookups.push(asked.0[&key].clone());
    }
    lookups
}

/// `nearaidev/cloud-api@008c1a34f00d`
fn short(image: &str) -> String {
    let (name, digest) = image.split_once("@sha256:").unwrap_or((image, ""));
    match digest.get(..12) {
        Some(prefix) => format!("{}@{prefix}", hub(name)),
        None => hub(name).to_owned(),
    }
}

/// Whether one image's attestation verified, and the build it names or why not.
fn found(image: &str, lookups: &[Lookup]) -> (bool, String) {
    let Some((repository, digest)) = listed(image) else {
        let why = match image.contains("@sha256:") {
            true => "no reviewed source repository",
            false => "not pinned by digest",
        };
        return (false, why.to_owned());
    };
    let Some(lookup) = lookups
        .iter()
        .find(|l| l.repository == repository && l.digest == digest)
    else {
        return (false, "not asked at the fetch".to_owned());
    };
    if let Some(e) = &lookup.error {
        return (false, format!("GitHub gave no answer ({e})"));
    }
    let none = || (false, format!("no attestation in {repository}"));
    let Some(answer) = &lookup.answer else {
        return none();
    };
    let appraisal = match appraise(answer, &digest, repository) {
        Ok(appraisal) => appraisal,
        Err(e) => return (false, format!("{e:#}")),
    };
    let builds: BTreeSet<String> = appraisal
        .verified
        .iter()
        .map(|a| {
            let commit = a.commit.get(..12).unwrap_or(&a.commit);
            format!(
                "{} {} at {}, commit {commit}",
                repository, a.workflow, a.git_ref
            )
        })
        .collect();
    match (builds.is_empty(), appraisal.refused.is_empty()) {
        (false, _) => (
            true,
            format!("built by {}", Vec::from_iter(builds).join(" and ")),
        ),
        (true, true) => none(),
        (true, false) => (
            false,
            format!("not verified: {}", appraisal.refused.join("; ")),
        ),
    }
}

/// Link 6, informational: the build each of the provider's images names in its verified
/// attestation; `pass` when every one has one, otherwise `unknown`, never `warn` or `fail`.
/// Other images are upstream and not asked.
pub fn check(images: &BTreeSet<String>, unread: Option<&str>, lookups: &[Lookup]) -> Check {
    let (provider, upstream): (Vec<&String>, Vec<&String>) = images
        .iter()
        .partition(|i| deploy::provided(Some(i.as_str())));
    let mut verified = unread.is_none() && !provider.is_empty();
    let mut parts: Vec<String> = provider
        .iter()
        .map(|image| {
            let (ok, text) = found(image, lookups);
            verified &= ok;
            format!("{}: {text}", short(image))
        })
        .collect();
    if provider.is_empty() {
        parts.push("no image of the provider's".to_owned());
    }
    if !upstream.is_empty() {
        let names: Vec<String> = upstream.iter().map(|i| short(i)).collect();
        parts.push(format!("upstream, not asked: {}", names.join(", ")));
    }
    if let Some(e) = unread {
        parts.push(format!("running services not read: {e}"));
    }
    let status = if verified {
        Status::Pass
    } else {
        Status::Unknown
    };
    Check::new(LINK, ID, status, parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAVED: [(&str, &str, &str); 8] = [
        (
            include_str!("../tests/fixtures/provenance/cloud-api.json"),
            "docker.io/nearaidev/cloud-api",
            "d996bb08f36f0cc913ed7763f7c42bf4124e386a679e397a9acd8a3e69f3a704",
        ),
        (
            include_str!("../tests/fixtures/provenance/compose-manager.json"),
            "docker.io/nearaidev/compose-manager",
            "ae4332fdb0bfccf6410bc153a58d0b72a596a989cbb98fd5b6461fe32e079814",
        ),
        (
            include_str!("../tests/fixtures/provenance/compose-manager-launcher.json"),
            "docker.io/nearaidev/compose-manager-launcher",
            "69055bd12da3d2f065768a8551e73750f095662212beb4190f3c16859cd7dd9b",
        ),
        (
            include_str!("../tests/fixtures/provenance/compose-manager-otelcol.json"),
            "docker.io/nearaidev/compose-manager-otelcol",
            "ac9b349081fc86413c2e25b44558daa14e8b33669f9e50fc0fec92dc77ce768a",
        ),
        (
            include_str!("../tests/fixtures/provenance/cvm-ingress.json"),
            "docker.io/nearaidev/cvm-ingress",
            "9e9aacb7866a06aa6959fe1c6064f4c3ed62609af35e955df1b95e7325578435",
        ),
        (
            include_str!("../tests/fixtures/provenance/vllm-proxy-rs.json"),
            "docker.io/nearaidev/vllm-proxy-rs",
            "da494a7dc83f9e686d1f0d5b3d4fdf493d58e4a9bc8d7a442c74d3635c273a90",
        ),
        (
            include_str!("../tests/fixtures/provenance/vllm.json"),
            "docker.io/nearaidev/vllm",
            "2652c0481ca941da27dc9dea3557a6e671474dd627e78b0a26594b71b84242a2",
        ),
        (
            include_str!("../tests/fixtures/provenance/sglang.json"),
            "docker.io/nearaidev/sglang",
            "1fd6a3f923253998019e25d6363396ee892436c8547575c33cb70b6876ae6b1e",
        ),
    ];

    type Edit = Box<dyn FnOnce(&mut Value)>;

    fn launcher() -> (&'static str, &'static str) {
        (SAVED[2].0, SAVED[2].2)
    }

    /// The launcher's answer with `edit` applied to its only bundle.
    fn edited(edit: impl FnOnce(&mut Value)) -> String {
        let mut answer: Value = serde_json::from_str(launcher().0).unwrap();
        edit(&mut answer["attestations"][0]["bundle"]);
        answer.to_string()
    }

    fn refusal(answer: &str) -> String {
        let appraisal = appraise(answer, launcher().1, "nearai/compose-manager").unwrap();
        assert!(appraisal.verified.is_empty(), "{appraisal:?}");
        appraisal.refused.join("; ")
    }

    fn flip(text: &str) -> String {
        let mut bytes = b64(text).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        STANDARD.encode(bytes)
    }

    #[test]
    fn every_saved_attestation_verifies_from_its_reviewed_repository() {
        for (answer, image, digest) in SAVED {
            let repository = repository(&format!("{image}@sha256:{digest}")).unwrap();
            let appraisal = appraise(answer, digest, repository).unwrap();
            assert!(
                appraisal.refused.is_empty(),
                "{image}: {:?}",
                appraisal.refused
            );
            assert!(!appraisal.verified.is_empty(), "{image}");
            assert!(appraisal.verified.iter().all(|a| a.repository == repository
                && a.workflow.starts_with(".github/workflows/")
                && a.commit.len() == 40));
        }
        let cloud = appraise(SAVED[0].0, SAVED[0].2, "nearai/cloud-api").unwrap();
        let commits: Vec<&str> = cloud.verified.iter().map(|a| &a.commit[..12]).collect();
        assert_eq!(commits, ["45b24470dc94", "a61bf3b44498", "a61bf3b44498"]);
        let launcher = appraise(SAVED[2].0, SAVED[2].2, "nearai/compose-manager").unwrap();
        assert_eq!(
            launcher.verified,
            [Attested {
                repository: "nearai/compose-manager".into(),
                workflow: ".github/workflows/build.yml".into(),
                git_ref: "refs/heads/master".into(),
                commit: "77abaec8bd6822462714855e1a39c33bf0ff542d".into(),
                logged_at: 1_794_996_923,
            }]
        );
    }

    #[test]
    fn a_build_on_the_provider_s_own_runner_is_refused_and_says_so() {
        let answer = include_str!("../tests/fixtures/provenance/sglang-self-hosted.json");
        let digest = "da8d4e4b5ec667499b58a21e56050aae9bcfc4df9669b3ac27e2e20af033d681";
        let appraisal = appraise(answer, digest, "nearai/cvm-compose-files").unwrap();
        assert!(appraisal.verified.is_empty());
        assert_eq!(appraisal.refused, ["built on a self-hosted runner"]);
    }

    #[test]
    fn the_table_names_the_repository_not_the_image() {
        assert_eq!(
            repository("nearaidev/compose-manager-otelcol@sha256:ac9b"),
            Some("nearai/compose-manager")
        );
        assert_eq!(
            repository("docker.io/nearaidev/cloud-api:latest"),
            Some("nearai/cloud-api")
        );
        assert_eq!(repository("nearaidev/not-reviewed@sha256:e4a4"), None);
        assert_eq!(repository("nginx@sha256:dd"), None);
        let (answer, digest) = launcher();
        let other = appraise(answer, digest, "nearai/cloud-api").unwrap();
        assert!(other.verified.is_empty());
        assert!(other.refused[0].contains("not https://github.com/nearai/cloud-api"));
    }

    #[test]
    fn another_image_is_refused() {
        let (answer, _) = launcher();
        let wrong = SAVED[3].2;
        let appraisal = appraise(answer, wrong, "nearai/compose-manager").unwrap();
        assert!(
            appraisal.refused[0].contains("another image"),
            "{:?}",
            appraisal.refused
        );
    }

    #[test]
    fn a_changed_byte_anywhere_refuses_the_attestation() {
        let cases: [(&str, Edit); 8] = [
            (
                "DSSE signature",
                Box::new(|b| {
                    let sig = b["dsseEnvelope"]["signatures"][0]["sig"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let mut der = b64(&sig).unwrap();
                    der[10] ^= 1;
                    b["dsseEnvelope"]["signatures"][0]["sig"] = STANDARD.encode(der).into();
                }),
            ),
            (
                "not the certificate's",
                Box::new(|b| {
                    let payload = b["dsseEnvelope"]["payload"].as_str().unwrap().to_owned();
                    let mut statement: Value =
                        serde_json::from_slice(&b64(&payload).unwrap()).unwrap();
                    statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"]["ref"] =
                        "refs/heads/other".into();
                    b["dsseEnvelope"]["payload"] = STANDARD.encode(statement.to_string()).into();
                }),
            ),
            (
                "inclusion proof",
                Box::new(|b| {
                    let proof = &mut b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"];
                    let hash = proof["hashes"][3].as_str().unwrap().to_owned();
                    proof["hashes"][3] = flip(&hash).into();
                }),
            ),
            (
                "inclusion proof",
                Box::new(|b| {
                    let entry = &mut b["verificationMaterial"]["tlogEntries"][0];
                    let body = entry["canonicalizedBody"].as_str().unwrap().to_owned();
                    let text = String::from_utf8(b64(&body).unwrap()).unwrap();
                    entry["canonicalizedBody"] =
                        STANDARD.encode(text.replacen("sha256", "sha512", 1)).into();
                }),
            ),
            (
                "checkpoint",
                Box::new(|b| {
                    let checkpoint = &mut b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
                        ["checkpoint"]["envelope"];
                    let text = checkpoint.as_str().unwrap().to_owned();
                    let (note, signature) = text.split_once("\n\n").unwrap();
                    let (name, sig) = signature.trim_end().rsplit_once(' ').unwrap();
                    *checkpoint = format!("{note}\n\n{name} {}\n", flip(sig)).into();
                }),
            ),
            (
                "signed entry timestamp",
                Box::new(|b| {
                    let entry = &mut b["verificationMaterial"]["tlogEntries"][0];
                    let set = entry["inclusionPromise"]["signedEntryTimestamp"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let mut der = b64(&set).unwrap();
                    der[12] ^= 1;
                    entry["inclusionPromise"]["signedEntryTimestamp"] = STANDARD.encode(der).into();
                }),
            ),
            (
                "signed entry timestamp",
                Box::new(|b| {
                    b["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
                        "1794996924".into();
                }),
            ),
            (
                "signed entry timestamp",
                Box::new(|b| {
                    b["verificationMaterial"]["tlogEntries"][0]["logIndex"] = "1".into();
                }),
            ),
        ];
        for (expected, edit) in cases {
            let reason = refusal(&edited(edit));
            assert!(
                reason.contains(expected),
                "expected {expected:?}, got {reason}"
            );
        }
    }

    #[test]
    fn another_certificate_or_no_timestamp_is_refused() {
        let other_cert: Value = serde_json::from_str(SAVED[3].0).unwrap();
        let cert =
            other_cert["attestations"][0]["bundle"]["verificationMaterial"]["certificate"].clone();
        let reason = refusal(&edited(|b| b["verificationMaterial"]["certificate"] = cert));
        assert!(reason.contains("not the certificate's"), "{reason}");
        let reason = refusal(&edited(|b| {
            b["verificationMaterial"]["tlogEntries"][0]
                .as_object_mut()
                .unwrap()
                .remove("inclusionPromise");
        }));
        assert!(reason.contains("no signed entry timestamp"), "{reason}");
        let reason = refusal(&edited(|b| {
            b["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.1".into()
        }));
        assert!(reason.contains("only"), "{reason}");
    }

    /// RFC 9162's tree head, computed directly, against every inclusion proof of trees up to 9 leaves.
    #[test]
    fn inclusion_proofs_match_the_tree_head() {
        fn head(leaves: &[[u8; 32]]) -> [u8; 32] {
            if leaves.len() == 1 {
                return leaves[0];
            }
            let split = leaves.len().next_power_of_two() / 2;
            node(&head(&leaves[..split]), &head(&leaves[split..]))
        }
        fn path(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
            if leaves.len() == 1 {
                return Vec::new();
            }
            let split = leaves.len().next_power_of_two() / 2;
            if index < split {
                let mut p = path(&leaves[..split], index);
                p.push(head(&leaves[split..]));
                p
            } else {
                let mut p = path(&leaves[split..], index - split);
                p.push(head(&leaves[..split]));
                p
            }
        }
        for size in 1..=9usize {
            let leaves: Vec<[u8; 32]> = (0..size).map(|i| leaf_hash(&[i as u8])).collect();
            let root = head(&leaves);
            for index in 0..size {
                let proof = path(&leaves, index);
                assert_eq!(
                    included(index as u64, size as u64, leaves[index], &proof),
                    Some(root)
                );
                let wrong = (index + 1) % size;
                if wrong != index {
                    assert_ne!(
                        included(wrong as u64, size as u64, leaves[index], &proof),
                        Some(root)
                    );
                }
            }
            assert_eq!(included(size as u64, size as u64, leaves[0], &[]), None);
        }
    }

    fn saved(index: usize) -> (String, Lookup) {
        let (answer, image, digest) = SAVED[index];
        let image = format!("{image}@sha256:{digest}");
        let lookup = Lookup {
            repository: repository(&image).unwrap().into(),
            digest: format!("sha256:{digest}"),
            answer: Some(answer.into()),
            error: None,
        };
        (image, lookup)
    }

    #[test]
    fn image_provenance_passes_when_every_provider_image_names_its_build() {
        let (manager, manager_lookup) = saved(1);
        let (otelcol, otelcol_lookup) = saved(3);
        let upstream = format!("docker.io/library/nginx@sha256:{}", "ab".repeat(32));
        let images = BTreeSet::from([manager, otelcol, upstream]);
        let found = check(&images, None, &[manager_lookup, otelcol_lookup]);
        assert_eq!(
            (found.link, found.status),
            (6, Status::Pass),
            "{}",
            found.detail
        );
        let build = "built by nearai/compose-manager .github/workflows/build.yml at refs/heads/master, \
                     commit 77abaec8bd68";
        assert_eq!(
            found.detail,
            format!(
                "nearaidev/compose-manager-otelcol@ac9b349081fc: {build}; \
                 nearaidev/compose-manager@ae4332fdb0bf: {build}; \
                 upstream, not asked: library/nginx@abababababab"
            )
        );
    }

    #[test]
    fn image_provenance_is_unknown_and_never_warns_without_a_verified_build() {
        let (manager, answered) = saved(1);
        let (_, other_answer) = saved(2);
        let unlisted = format!(
            "docker.io/nearaidev/not-reviewed@sha256:{}",
            "cd".repeat(32)
        );
        let with = |edit: fn(&mut Lookup)| {
            let mut lookup = answered.clone();
            edit(&mut lookup);
            vec![lookup]
        };
        let launchers = vec![Lookup {
            answer: other_answer.answer.clone(),
            ..answered.clone()
        }];
        let cases: Vec<(&str, Vec<Lookup>, &str)> = vec![
            (&manager, Vec::new(), "not asked at the fetch"),
            (
                &manager,
                with(|l| {
                    l.answer = None;
                    l.error = Some("403 rate limited".into());
                }),
                "GitHub gave no answer (403 rate limited)",
            ),
            (
                &manager,
                with(|l| l.answer = None),
                "no attestation in nearai/compose-manager",
            ),
            (
                &manager,
                with(|l| l.answer = Some(r#"{"attestations":[]}"#.into())),
                "no attestation in nearai/compose-manager",
            ),
            (&manager, launchers, ": not verified: "),
            (&unlisted, Vec::new(), "no reviewed source repository"),
            (
                "nearaidev/cloud-api:latest",
                Vec::new(),
                "not pinned by digest",
            ),
        ];
        for (image, lookups, why) in cases {
            let found = check(&BTreeSet::from([image.to_owned()]), None, &lookups);
            assert_eq!(found.status, Status::Unknown, "{}", found.detail);
            assert!(found.detail.contains(why), "{why}: {}", found.detail);
        }
        let unread = check(
            &BTreeSet::from([manager]),
            Some("no copy of x.yaml"),
            &[answered],
        );
        assert_eq!(unread.status, Status::Unknown);
        assert!(
            unread
                .detail
                .ends_with("; running services not read: no copy of x.yaml")
        );
        let none = check(&BTreeSet::new(), None, &[]);
        assert_eq!(
            (none.status, none.detail.as_str()),
            (Status::Unknown, "no image of the provider's")
        );
    }

    #[test]
    fn earlier_answers_are_reused_and_unanswered_questions_asked_again() {
        let (_, answered) = saved(1);
        let failed = Lookup {
            answer: None,
            error: Some("timed out".into()),
            ..saved(2).1
        };
        let asked = Asked::seeded([&answered, &failed]);
        assert_eq!(asked.0.len(), 1);
        let key = (answered.repository.clone(), answered.digest.clone());
        assert_eq!(asked.0[&key], answered);
    }
}
