use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::bundle::{Bundle, MAX_AGE_SECS, Sweep};
use crate::correction::{self, Difference, Mistake};
use crate::gateway;
use crate::launcher::Workload;
use crate::pq;
use crate::review::{Facts, Review};
use crate::verdict::{Check, Status, Tier};

pub const PROFILE: &str = "tag:ietf.org,2026:rats/ear#04";
pub const POLICY: &str = "sealed-review/near-dstack/1";
/// An entry expires three days after the oldest fetch it reviews: for a gateway entry, its newest
/// answer, since the earlier answers only confirm the candidates' listings.
pub const LIFETIME_SECS: u64 = 3 * 24 * 60 * 60;
/// The latest review method this build knows how to read and draft by (METHOD.md); a draft follows
/// the method in force at its time.
pub const METHOD: u32 = 1;
/// The first method whose gateway entries name the gateway as their host, with a section per route.
pub const ROUTES_METHOD: u32 = 2;
/// A new method is announced in a signed entry at least this long before it applies.
const ANNOUNCE_SECS: u64 = 7 * 24 * 60 * 60;
pub const ALG: &str = "ES256";
const DEVELOPER: &str = "sealed-review";
const BUILD: &str = concat!("sealed-review-watcher/", env!("CARGO_PKG_VERSION"));
const KEY_RELEASE: &str = "key release: the app's keys go to any code its key-release contracts admit; those contracts are not checked";
const CODE: &str = "code: whether the services' code has flaws; the workload is the one running at the fetch, and a later deployment keeps the machine's identity";
const NOT_REVIEWED: [&str; 3] = [
    KEY_RELEASE,
    CODE,
    "machines: only the machines the last 24 hours' fetches reached; others may serve the same host",
];
const FORWARDING: &str = "forwarding: which machine the gateway forwards a request to; the candidates are not an inventory of those machines";
const ANSWERS: &str = "answers: a verdict reviews machines, not answers; watcher ask checks each answer's response signature, and a streamed answer may be signed by the gateway only";
const GATEWAY_NOT_REVIEWED: [&str; 4] = [KEY_RELEASE, CODE, FORWARDING, ANSWERS];
const ROUTES_NOT_REVIEWED: [&str; 5] = [
    KEY_RELEASE,
    CODE,
    FORWARDING,
    ANSWERS,
    "other models: only the routes with a section here; the gateway serves more",
];
/// DER SubjectPublicKeyInfo prefix of an uncompressed P-256 public key.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// Order of the P-256 group, and half of it: the mirror accepts only `s <= N / 2`.
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// The feed's public key: P-256, named in each entry's header by its RFC 7638 thumbprint.
#[derive(Clone)]
pub struct Key {
    point: Vec<u8>,
    pub kid: String,
}

impl Key {
    pub fn from_pem(text: &str) -> Result<Self> {
        ensure!(
            text.contains("-----BEGIN PUBLIC KEY-----"),
            "not a PEM public key"
        );
        let body: String = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let der = STANDARD.decode(body).context("PEM body is not base64")?;
        let point = der
            .strip_prefix(SPKI_P256.as_slice())
            .filter(|p| p.len() == 65 && p[0] == 0x04)
            .context("not an uncompressed P-256 public key")?;
        Ok(Self::from_point(point))
    }

    fn from_point(point: &[u8]) -> Self {
        let jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(&point[1..33]),
            URL_SAFE_NO_PAD.encode(&point[33..])
        );
        Self {
            point: point.to_vec(),
            kid: URL_SAFE_NO_PAD.encode(Sha256::digest(jwk)),
        }
    }

    fn verify(&self, input: &[u8], signature: &[u8]) -> Result<()> {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.point)
            .verify(input, signature)
            .map_err(|_| anyhow::anyhow!("signature does not verify with key {}", self.kid))
    }
}

/// The last entry signed by P-256 alone: its sequence number and the SHA-256 (hex) of
/// its compact JWS. Every later entry also needs an ML-DSA-65 signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub seq: u64,
    pub sha256: String,
}

impl std::str::FromStr for Checkpoint {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        let (seq, sha256) = text
            .split_once(':')
            .context("a checkpoint is <seq>:<sha256>")?;
        let sha256 = sha256.to_ascii_lowercase();
        ensure!(
            sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "the checkpoint's hash is not 64 hex digits"
        );
        Ok(Self {
            seq: seq.parse().context("the checkpoint's sequence number")?,
            sha256,
        })
    }
}

/// The feed's keys: P-256 keys, each on its own YubiKey, the first one not retired signing new
/// drafts; and post-quantum keys: ML-DSA-65 keys, one of which also signs every entry after the
/// checkpoint, and the SLH-DSA-SHA2-128s keys entries add, one of which then signs every entry.
#[derive(Clone)]
pub struct Keys {
    p256: Vec<Key>,
    pq: Vec<pq::Public>,
    checkpoint: Option<Checkpoint>,
}

/// The most keys of one post-quantum type a feed holds, given and added, as the second mirror
/// counts them.
const MAX_PQ: usize = 8;

impl Keys {
    /// Reads each PEM file as a P-256 or an ML-DSA-65 public key.
    pub fn read(paths: &[PathBuf], checkpoint: Option<Checkpoint>) -> Result<Self> {
        let (mut p256, mut pq) = (Vec::new(), Vec::new());
        for path in paths {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            match Key::from_pem(&text) {
                Ok(key) => p256.push(key),
                Err(_) => pq.push(pq::Public::from_pem(&text).with_context(|| {
                    format!(
                        "{} is neither a P-256 nor a post-quantum public key",
                        path.display()
                    )
                })?),
            }
        }
        Self::with_pq(p256, pq, checkpoint)
    }

    #[cfg(test)]
    pub fn new(keys: Vec<Key>) -> Result<Self> {
        Self::with_pq(keys, Vec::new(), None)
    }

    pub fn with_pq(
        p256: Vec<Key>,
        pq: Vec<pq::Public>,
        checkpoint: Option<Checkpoint>,
    ) -> Result<Self> {
        ensure!(!p256.is_empty(), "no P-256 feed key given");
        ensure!(
            pq.is_empty() == checkpoint.is_none(),
            "ML-DSA-65 keys and --checkpoint come together: the checkpoint is the last entry they do not sign"
        );
        if let Some(key) = pq.iter().find(|k| k.alg != pq::Alg::MlDsa) {
            bail!(
                "{} key {} is given; the feed's {} keys join through its entries",
                key.alg.name(),
                key.kid,
                key.alg.name()
            );
        }
        let mut seen = HashSet::with_capacity(p256.len() + pq.len());
        let kids = p256.iter().map(|k| &k.kid).chain(pq.iter().map(|k| &k.kid));
        ensure!(
            kids.into_iter().all(|kid| seen.insert(kid.as_str())),
            "a feed key is given twice"
        );
        Ok(Self {
            p256,
            pq,
            checkpoint,
        })
    }

    /// The P-256 keys, then the post-quantum keys, as a mirror created with them lists them.
    pub fn kids(&self) -> Vec<String> {
        let p256 = self.p256.iter().map(|k| k.kid.clone());
        p256.chain(self.pq.iter().map(|k| k.kid.clone())).collect()
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.checkpoint.as_ref()
    }

    fn get(&self, kid: &str) -> Option<&Key> {
        self.p256.iter().find(|k| k.kid == kid)
    }

    fn get_pq(&self, kid: &str) -> Option<&pq::Public> {
        self.pq.iter().find(|k| k.kid == kid)
    }

    fn after_checkpoint(&self, seq: u64) -> bool {
        self.checkpoint.as_ref().is_some_and(|c| seq > c.seq)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
    /// Signatures by the feed's other key types; released builds and the locked mirror ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sr_sigs: Vec<Cosignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cosignature {
    alg: String,
    kid: String,
    sig: String,
}

/// An entry's place in the feed; part of the signed claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub seq: u64,
    /// SHA-256 (hex) of the previous entry's compact JWS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corrects: Option<Correction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retires: Option<Retirement>,
    /// Released builds and the locked mirror ignore this field and read the entry's verdict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adds: Option<Addition>,
    /// From this entry on, entries signed by this post-quantum key are refused. It rides on a
    /// verdict, like `adds`, since a retirement entry naming a key released builds do not know
    /// would stop them reading the feed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drops: Option<Retirement>,
}

/// From this entry on, `kid` is one of the feed's post-quantum keys. The entry also carries a
/// verdict, and is signed by the new key and by the feed's keys as any entry is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addition {
    pub alg: String,
    pub kid: String,
    /// The DER SubjectPublicKeyInfo, base64url.
    pub key: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Correction {
    pub seq: u64,
    pub reason: String,
}

/// From this entry on, entries signed by `kid` are refused; it carries no verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retirement {
    pub kid: String,
    pub reason: String,
}

/// A signed notice that every entry issued from `from` on follows method `version`, as `page`
/// describes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodNext {
    pub version: u32,
    pub from: u64,
    pub page: String,
}

#[derive(Serialize)]
struct RetireEar {
    eat_profile: &'static str,
    iat: u64,
    ear_verifier_id: VerifierId,
    sr_feed: Link,
    sr_method: u32,
}

#[derive(Serialize)]
struct Ear<'a, S: Serialize> {
    eat_profile: &'static str,
    iat: u64,
    exp: u64,
    ear_verifier_id: VerifierId,
    ear_status: Tier,
    submods: BTreeMap<String, Appraisal<'a>>,
    sr_feed: Link,
    sr_method: u32,
    sr_scope: S,
}

#[derive(Serialize)]
struct VerifierId {
    developer: &'static str,
    build: &'static str,
}

#[derive(Serialize)]
struct Appraisal<'a> {
    ear_status: Tier,
    ear_appraisal_policy_ids: [&'static str; 1],
    eat_nonce: &'a str,
    ear_attester_claims: &'a Facts,
    ear_verifier_claims: VerifierClaims<'a>,
}

#[derive(Serialize)]
struct VerifierClaims<'a> {
    fetched_at: u64,
    /// The key of the client's connection, which the gate pins; absent for a machine behind the gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_spki_sha256: Option<&'a str>,
    /// The TLS key a machine behind the gateway binds in its own report; never pinned.
    #[serde(skip_serializing_if = "Option::is_none")]
    attested_tls_spki_sha256: Option<&'a str>,
    /// The key of the client's connection to the gateway in an entry with route sections, which
    /// only a route's section makes pinnable: builds that read one host per entry pin
    /// `tls_spki_sha256`, so they find no machine to reach and refuse.
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_spki_sha256: Option<&'a str>,
    checks: &'a [Check],
}

#[derive(Serialize)]
struct Scope<'a> {
    host: &'a str,
    /// Sweeps and report fetches of the last 24 hours.
    sweeps: usize,
    tries: u32,
    machines: usize,
    not_reviewed: [&'a str; 3],
}

/// A route through the gateway: `host` names it, `connect` is where the client connects.
#[derive(Serialize)]
struct GatewayScope<'a> {
    host: String,
    connect: &'a str,
    model: &'a str,
    /// The gateway machine and each candidate.
    machines: usize,
    /// Fetch times of the earlier answers within 24 hours whose listings the candidates were counted
    /// against; each is part of the entry's evidence.
    earlier_answers: &'a [u64],
    route: &'a [Check],
    not_reviewed: [&'a str; 4],
}

/// The gateway as one host, with a section per route through it.
#[derive(Serialize)]
struct RoutesScope<'a> {
    host: &'a str,
    connect: &'a str,
    /// The submods: per route, the gateway machine that answered and each candidate it listed.
    machines: usize,
    routes: BTreeMap<String, Section<'a>>,
    not_reviewed: [&'a str; 5],
}

/// One route's verdict: its status, from its answer and the machines it rests on.
#[derive(Serialize)]
struct Section<'a> {
    model: &'a str,
    ear_status: Tier,
    fetched_at: u64,
    /// The route's submods: the gateway machine first, then each candidate.
    machines: Vec<String>,
    earlier_answers: &'a [u64],
    route: &'a [Check],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    neighbours: Vec<Neighbour>,
}

/// A service that a finding of a machine serving a route names, outside the route's own services
/// as the machine's profile derives them; with no profile for the route's model, every service a
/// finding names. It lowers the route only through that finding's status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Neighbour {
    pub machine: String,
    pub service: String,
    pub check: String,
    pub status: Status,
}

fn neighbours(model: &str, label: &str, machine: &Review) -> Vec<Neighbour> {
    let own: Option<HashSet<&str>> = machine.profile.as_ref().map(|p| {
        p.models
            .iter()
            .filter(|s| s.path.model == model)
            .flat_map(|s| s.path.services.iter().map(String::as_str))
            .collect()
    });
    machine
        .checks
        .iter()
        .filter(|c| c.status != Status::Pass)
        .flat_map(|c| c.services.iter().map(move |s| (c, s)))
        .filter(|(_, s)| own.as_ref().is_none_or(|own| !own.contains(s.as_str())))
        .map(|(c, s)| Neighbour {
            machine: label.to_owned(),
            service: s.clone(),
            check: c.id.to_owned(),
            status: c.status,
        })
        .collect()
}

/// Why a host's verdicts stop. Its last entry carries this, status `none` and no machine; a later
/// verdict for the host replaces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    pub reason: String,
    /// The feed name a client uses instead, such as a gateway route for the same model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<String>,
}

#[derive(Serialize)]
struct EndScope<'a> {
    host: &'a str,
    ended: &'a Ended,
}

/// The signed claims a feed check reads; everything else in an entry is for its consumers.
#[derive(Debug, Deserialize)]
struct Head {
    eat_profile: String,
    iat: u64,
    exp: Option<u64>,
    ear_status: Option<Tier>,
    #[serde(default)]
    submods: BTreeMap<String, MachineRef>,
    sr_feed: Link,
    /// Absent in entries of method 1, every entry before the field existed.
    #[serde(default)]
    sr_method: Option<u32>,
    sr_scope: Option<HostOnly>,
}

#[derive(Debug)]
enum Body {
    Verdict(Verdict),
    Retire(Retirement),
}

#[derive(Debug)]
struct Verdict {
    host: String,
    status: Tier,
    exp: u64,
    submods: BTreeMap<String, MachineRef>,
    route: Vec<CheckRef>,
    /// A gateway entry's routes, each with its section; empty in an entry for one host.
    routes: BTreeMap<String, SectionRef>,
    ended: Option<Ended>,
    method_next: Option<MethodNext>,
}

impl Head {
    /// A retirement carries no verdict; every other entry carries a host, status and expiry.
    fn split(self) -> Result<(Link, Body)> {
        let Head {
            iat,
            exp,
            ear_status,
            submods,
            mut sr_feed,
            sr_scope,
            ..
        } = self;
        if let Some(retirement) = sr_feed.retires.take() {
            ensure!(
                exp.is_none()
                    && ear_status.is_none()
                    && sr_scope.is_none()
                    && submods.is_empty()
                    && sr_feed.corrects.is_none()
                    && sr_feed.adds.is_none()
                    && sr_feed.drops.is_none(),
                "a retirement carries no verdict and adds or drops no key"
            );
            return Ok((sr_feed, Body::Retire(retirement)));
        }
        let (Some(exp), Some(status), Some(scope)) = (exp, ear_status, sr_scope) else {
            bail!("a verdict needs exp, ear_status and sr_scope");
        };
        ensure!(
            sr_feed.corrects.is_some() || iat <= exp,
            "the entry expires before it is issued"
        );
        ensure!(
            scope.ended.is_none()
                || (status == Tier::None
                    && submods.is_empty()
                    && scope.route.is_empty()
                    && sr_feed.corrects.is_none()),
            "an ended host's last entry has status none, reviews no machine and corrects nothing"
        );
        sections(&scope, &submods)?;
        let verdict = Verdict {
            host: scope.host,
            status,
            exp,
            submods,
            route: scope.route,
            routes: scope.routes,
            ended: scope.ended,
            method_next: scope.method_next,
        };
        Ok((sr_feed, Body::Verdict(verdict)))
    }
}

/// Route sections belong to the gateway's entry, each names its routes' machines, and every machine
/// is in a section.
fn sections(scope: &HostOnly, submods: &BTreeMap<String, MachineRef>) -> Result<()> {
    if scope.routes.is_empty() {
        return Ok(());
    }
    ensure!(
        scope.host == gateway::HOST && scope.route.is_empty() && scope.ended.is_none(),
        "only an entry for {} holds route sections",
        gateway::HOST
    );
    let mut placed = HashSet::with_capacity(submods.len());
    for (route, section) in &scope.routes {
        let model = route
            .strip_prefix(gateway::HOST)
            .and_then(|r| r.strip_prefix('/'));
        ensure!(
            model.is_some_and(|m| !m.is_empty()),
            "{route} is not a route through {}",
            gateway::HOST
        );
        for machine in &section.machines {
            ensure!(
                submods.contains_key(machine),
                "{route}'s section names {machine}, which the entry does not review"
            );
            placed.insert(machine.as_str());
        }
    }
    ensure!(
        placed.len() == submods.len(),
        "every machine of an entry with route sections is in a section"
    );
    Ok(())
}

#[derive(Debug, Deserialize)]
struct HostOnly {
    host: String,
    #[serde(default)]
    route: Vec<CheckRef>,
    #[serde(default)]
    routes: BTreeMap<String, SectionRef>,
    #[serde(default)]
    ended: Option<Ended>,
    #[serde(default)]
    method_next: Option<MethodNext>,
}

/// A route's section in a gateway entry: what the route's verdict reads.
#[derive(Debug, Deserialize)]
struct SectionRef {
    ear_status: Tier,
    machines: Vec<String>,
    #[serde(default)]
    route: Vec<CheckRef>,
    #[serde(default)]
    neighbours: Vec<Neighbour>,
}

#[derive(Debug, Deserialize)]
struct MachineRef {
    ear_status: Tier,
    ear_attester_claims: SignerOnly,
    ear_verifier_claims: TlsOnly,
}

#[derive(Debug, Deserialize)]
struct SignerOnly {
    signing_key: String,
    #[serde(default)]
    instance_id: Option<String>,
    #[serde(default)]
    workload: Option<Workload>,
    #[serde(flatten)]
    boot: Boot,
}

#[derive(Debug, Deserialize)]
struct TlsOnly {
    #[serde(default)]
    tls_spki_sha256: Option<String>,
    #[serde(default)]
    attested_tls_spki_sha256: Option<String>,
    #[serde(default)]
    connection_spki_sha256: Option<String>,
    checks: Vec<CheckRef>,
}

#[derive(Debug, Deserialize)]
struct CheckRef {
    id: String,
    status: Status,
    #[serde(default)]
    detail: String,
}

/// The check a candidate's key must pass before a client encrypts to it.
const MODEL_KEY_BOUND: &str = "signer_bound";

/// One of these must pass too: the candidate was seen more than once, as `listed_repeatedly`, or
/// as `reached_directly` in entries written while NEAR still served the model directly.
const MODEL_KEY_SEEN: [&str; 2] = ["listed_repeatedly", "reached_directly"];

impl MachineRef {
    fn passed(&self, id: &str) -> bool {
        self.ear_verifier_claims
            .checks
            .iter()
            .any(|c| c.id == id && c.status == Status::Pass)
    }

    /// The Ed25519 key of a gateway candidate whose binding passed and which was seen more than once.
    fn model_key(&self, label: &str) -> Option<ModelKey> {
        if !label.starts_with("candidate/") {
            return None;
        }
        let passed =
            self.passed(MODEL_KEY_BOUND) && MODEL_KEY_SEEN.iter().any(|id| self.passed(id));
        let key = self
            .ear_attester_claims
            .signing_key
            .strip_prefix("ed25519:")?;
        passed.then(|| ModelKey {
            key: key.to_ascii_lowercase(),
            status: self.ear_status,
            instance_id: self.ear_attester_claims.instance_id.clone(),
        })
    }
}

struct Stored {
    jws: String,
    link: Link,
    body: Body,
    method: u32,
    added: Option<pq::Public>,
}

/// A checked next entry: the key that signs it, its link, what it holds, the method it follows
/// and the key it adds.
struct Next<'a> {
    key: &'a Key,
    link: Link,
    body: Body,
    method: u32,
    added: Option<pq::Public>,
}

/// Entries `000001.jwt`, `000002.jwt`, … from a directory, or as the mirror holds them; each verified on open.
pub struct Feed {
    dir: Option<PathBuf>,
    keys: Keys,
    /// Retired key ids, with the entry that retired each.
    retired: HashMap<String, u64>,
    /// Key ids added by entries, with the entry that added each; their keys join `keys`.
    added: HashMap<String, u64>,
    entries: Vec<Stored>,
    /// The method of the latest entry, and the announced next one until it applies.
    method: u32,
    method_next: Option<MethodNext>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub entries: usize,
    pub head: Option<HeadRef>,
    pub keys: Vec<KeyState>,
    /// The method the latest entry follows.
    pub method: u32,
    /// A method announced and not yet applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method_next: Option<MethodNext>,
    /// Per host, the latest verdict and whether a later entry corrected it.
    pub current: Vec<Current>,
}

#[derive(Debug, Serialize)]
pub struct KeyState {
    pub alg: &'static str,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_by: Option<u64>,
    pub retired_by: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct HeadRef {
    pub seq: u64,
    pub sha256: String,
}

#[derive(Debug, Serialize)]
pub struct Current {
    pub host: String,
    pub seq: u64,
    /// The method the verdict follows; a gate refuses one this build does not know.
    pub method: u32,
    pub status: Tier,
    pub exp: u64,
    pub expired: bool,
    pub corrected_by: Option<u64>,
    /// The correcting entry's reason: what the entry said, what is true and whether a result changes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correction: Option<String>,
    /// SHA-256 of the TLS key of each machine the verdict reviewed.
    pub tls_keys: Vec<String>,
    /// For a gateway route, the model keys a request may be encrypted to.
    pub model_keys: Vec<ModelKey>,
    /// Every check of the verdict that did not pass, with its reason: why it is not `affirming`.
    pub open: Vec<OpenCheck>,
    /// Each machine the verdict reviewed, with the workload it ran then.
    pub machines: Vec<Reviewed>,
    /// Set when the host's last entry ended it: the expiry check, `drift` and the gate skip it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
    /// For a route in a gateway entry, the services beside it that a finding names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub neighbours: Vec<Neighbour>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Reviewed {
    /// The machine's submod label.
    pub scope: String,
    pub instance_id: Option<String>,
    /// Absent in entries written before workloads were recorded, and for a machine without a launcher.
    pub workload: Option<Workload>,
    pub boot: Boot,
    /// SHA-256 of the TLS key the verdict recorded: on the client's connection, or attested in the
    /// report for a candidate behind the gateway.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<String>,
}

/// What a machine booted: its compose and OS image, and its TD measurements. A field is absent
/// when the entry or the quote did not record it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boot {
    #[serde(default)]
    pub compose_hash: Option<String>,
    #[serde(default)]
    pub os_image_hash: Option<String>,
    #[serde(default)]
    pub mrtd: Option<String>,
    #[serde(default)]
    pub rtmr: Option<[String; 4]>,
}

impl Boot {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenCheck {
    /// The machine's submod label, or `route` for a gateway route's own checks.
    pub scope: String,
    pub id: String,
    pub status: Status,
    pub detail: String,
}

/// Whether a feed name is a route through the gateway.
fn is_route(name: &str) -> bool {
    name.strip_prefix(gateway::HOST)
        .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'))
}

/// The entry a host's current verdict comes from.
struct Issued {
    seq: u64,
    method: u32,
    exp: u64,
    now: u64,
}

impl Issued {
    /// A host's verdict from the machines and route checks it rests on.
    fn current(
        &self,
        host: &str,
        status: Tier,
        machines: &[(&String, &MachineRef)],
        route: &[CheckRef],
        ended: Option<Ended>,
    ) -> Current {
        let pinned = |m: &MachineRef| {
            let claims = &m.ear_verifier_claims;
            claims
                .tls_spki_sha256
                .clone()
                .or_else(|| claims.connection_spki_sha256.clone())
        };
        let checks = machines.iter().flat_map(|(label, m)| {
            m.ear_verifier_claims
                .checks
                .iter()
                .map(move |c| (label.as_str(), c))
        });
        Current {
            host: host.to_owned(),
            seq: self.seq,
            method: self.method,
            status,
            exp: self.exp,
            expired: self.exp <= self.now,
            corrected_by: None,
            correction: None,
            tls_keys: machines.iter().filter_map(|(_, m)| pinned(m)).collect(),
            model_keys: machines
                .iter()
                .filter_map(|(label, m)| m.model_key(label))
                .collect(),
            open: checks
                .chain(route.iter().map(|c| ("route", c)))
                .filter(|(_, c)| c.status != Status::Pass)
                .map(|(scope, c)| OpenCheck {
                    scope: scope.to_owned(),
                    id: c.id.clone(),
                    status: c.status,
                    detail: c.detail.clone(),
                })
                .collect(),
            machines: machines
                .iter()
                .map(|(label, m)| Reviewed {
                    scope: (*label).clone(),
                    instance_id: m.ear_attester_claims.instance_id.clone(),
                    workload: m.ear_attester_claims.workload.clone(),
                    boot: m.ear_attester_claims.boot.clone(),
                    tls_key: pinned(m)
                        .or_else(|| m.ear_verifier_claims.attested_tls_spki_sha256.clone()),
                })
                .collect(),
            ended,
            neighbours: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelKey {
    /// Ed25519 public key, in hex.
    pub key: String,
    /// The candidate's own status.
    pub status: Tier,
    /// The candidate's instance, which NEAR's ephemeral mode gives a key of its own.
    #[serde(skip)]
    pub instance_id: Option<String>,
}

fn sha256_hex(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn b64_json<T: Serialize>(value: &T) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(value)?))
}

fn parts(jws: &str) -> Result<(&str, &str, Option<&str>)> {
    let mut split = jws.split('.');
    let (Some(header), Some(payload), signature, None) =
        (split.next(), split.next(), split.next(), split.next())
    else {
        bail!("not a compact JWS");
    };
    Ok((header, payload, signature))
}

fn decode<T: for<'de> Deserialize<'de>>(part: &str) -> Result<T> {
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part)?)?)
}

/// The header and claims of a signing input or entry.
fn open_claims(header: &str, payload: &str) -> Result<(Header, Head)> {
    let header: Header = decode(header).context("entry header")?;
    ensure!(header.alg == ALG, "algorithm {} is not {ALG}", header.alg);
    let head: Head = decode(payload).context("entry claims")?;
    ensure!(head.eat_profile == PROFILE, "profile {}", head.eat_profile);
    Ok((header, head))
}

fn entry_path(dir: &Path, seq: u64, ext: &str) -> PathBuf {
    dir.join(format!("{seq:06}.{ext}"))
}

/// The `.jwt` file names in `dir`, sorted; none if `dir` does not exist yet.
fn entry_names(dir: &Path) -> Result<Vec<String>> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("reading {}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in read {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if name.ends_with(".jwt") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

impl Feed {
    /// Verifies every entry: signature by a key not yet retired, sequence without gaps,
    /// previous-entry hash, corrections and retirements.
    pub fn open(dir: &Path, keys: Keys) -> Result<Self> {
        let names = entry_names(dir)?;
        let mut jws = Vec::with_capacity(names.len());
        for (i, name) in names.iter().enumerate() {
            ensure!(
                *name == format!("{:06}.jwt", i + 1),
                "entry {name} out of sequence"
            );
            jws.push(std::fs::read_to_string(dir.join(name))?.trim().to_owned());
        }
        Self::verified(Some(dir.to_owned()), jws, keys)
    }

    /// The same checks on entries held in memory, as read from the mirror.
    pub fn from_entries(jws: Vec<String>, keys: Keys) -> Result<Self> {
        Self::verified(None, jws, keys)
    }

    fn verified(dir: Option<PathBuf>, all: Vec<String>, keys: Keys) -> Result<Self> {
        let mut feed = Self {
            dir,
            keys,
            retired: HashMap::new(),
            added: HashMap::new(),
            entries: Vec::with_capacity(all.len()),
            method: 1,
            method_next: None,
        };
        for jws in all {
            let name = format!("{:06}", feed.entries.len() + 1);
            let stored = feed
                .check_signed(jws)
                .with_context(|| format!("entry {name}"))?;
            feed.push(stored);
        }
        Ok(feed)
    }

    fn check_signed(&self, jws: String) -> Result<Stored> {
        let (header, payload, signature) = parts(&jws)?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature.context("entry is unsigned")?)
            .context("signature is not base64url")?;
        ensure!(
            signature.len() == 64 && signature[32..] <= HALF_N[..],
            "signature is not low-S, so the mirror would refuse it"
        );
        let next = self.check_next(header, payload, true)?;
        next.key
            .verify(format!("{header}.{payload}").as_bytes(), &signature)?;
        if let Some(checkpoint) = self
            .keys
            .checkpoint
            .as_ref()
            .filter(|c| c.seq == next.link.seq)
        {
            let sha256 = sha256_hex(&jws);
            ensure!(
                sha256 == checkpoint.sha256,
                "entry {} is not the checkpoint: its SHA-256 is {sha256}, not {}",
                checkpoint.seq,
                checkpoint.sha256
            );
        }
        Ok(Stored {
            jws,
            link: next.link,
            body: next.body,
            method: next.method,
            added: next.added,
        })
    }

    /// The method that applies to an entry issued at `iat`: the announced one from its time on.
    fn method_at(&self, iat: u64) -> u32 {
        match &self.method_next {
            Some(next) if iat >= next.from => next.version,
            _ => self.method,
        }
    }

    /// The method a draft issued at `now` follows: the one in force then, if this build knows it.
    fn drafting(&self, now: u64) -> Result<u32> {
        let method = self.method_at(now);
        ensure!(
            method <= METHOD,
            "method {method} applies, and this build drafts by methods up to {METHOD}; use a release that knows it"
        );
        Ok(method)
    }

    /// Whether a gateway entry drafted at `now` holds a section per route.
    pub fn sections(&self, now: u64) -> bool {
        self.method_at(now) >= ROUTES_METHOD
    }

    /// An entry names the method that applies at its time, and announces a later one far enough ahead.
    fn check_method(&self, named: u32, iat: u64, announced: Option<&MethodNext>) -> Result<()> {
        let applies = self.method_at(iat);
        ensure!(
            named == applies,
            "the entry follows method {named}, but method {applies} applies at its time"
        );
        let Some(next) = announced else {
            return Ok(());
        };
        ensure!(
            next.version > applies,
            "announces method {}, not later than method {applies}",
            next.version
        );
        ensure!(
            next.from >= iat.saturating_add(ANNOUNCE_SECS),
            "announces method {} less than {} days ahead",
            next.version,
            ANNOUNCE_SECS / 86_400
        );
        ensure!(
            !next.page.trim().is_empty(),
            "announces method {} without its page",
            next.version
        );
        Ok(())
    }

    /// The signer and contents of a signing input, checked as the feed's next entry; a draft
    /// (`complete` false) may still lack its post-quantum signatures.
    fn check_next(&self, header: &str, payload: &str, complete: bool) -> Result<Next<'_>> {
        let (header, head) = open_claims(header, payload)?;
        let kid = header.kid;
        let key = self.signer(&kid)?;
        let (named, iat) = (head.sr_method.unwrap_or(1), head.iat);
        let (link, body) = head.split()?;
        let (announced, sectioned) = match &body {
            Body::Verdict(v) => (v.method_next.as_ref(), !v.routes.is_empty()),
            Body::Retire(_) => (None, false),
        };
        self.check_method(named, iat, announced)?;
        ensure!(
            !sectioned || named >= ROUTES_METHOD,
            "route sections follow method {ROUTES_METHOD}, and the entry follows method {named}"
        );
        let (seq, prev) = self.link_after();
        ensure!(
            (link.seq, &link.prev) == (seq, &prev),
            "entry {} does not follow entry {}",
            link.seq,
            seq - 1
        );
        if !self.keys.pq.is_empty() && !self.keys.after_checkpoint(seq) {
            ensure!(
                header.sr_sigs.is_empty() && link.drops.is_none(),
                "entry {seq} is at or before the checkpoint, so it carries no post-quantum signature and drops no key"
            );
        }
        let added = match &link.adds {
            Some(adds) if !self.keys.pq.is_empty() => Some(self.addition(adds, seq)?),
            _ => None,
        };
        let mut signers =
            self.cosigners(&header.sr_sigs, payload, seq, complete, added.as_ref())?;
        signers.push(kid);
        if let Some(drops) = link.drops.as_ref().filter(|_| !self.keys.pq.is_empty()) {
            ensure!(
                !drops.reason.trim().is_empty(),
                "drops key {} without a reason",
                drops.kid
            );
            self.retirable(&drops.kid, &signers, seq, true)?;
        }
        match (&body, &link.corrects) {
            (Body::Retire(r), _) => self.retirable(&r.kid, &signers, seq, false)?,
            (Body::Verdict(v), Some(c)) => {
                ensure!(c.seq < seq, "entry {seq} corrects a later entry");
                let target = self.verdict_at(c.seq)?;
                ensure!(
                    target.host == v.host,
                    "a correction must name an entry of the same host"
                );
                ensure!(
                    target.ended.is_none(),
                    "entry {} ends its host and is not corrected; a new verdict for the host replaces it",
                    c.seq
                );
            }
            (Body::Verdict(_), None) => {}
        }
        Ok(Next {
            key,
            link,
            body,
            method: named,
            added,
        })
    }

    /// The key an entry adds: a post-quantum key not yet the feed's, after the checkpoint.
    fn addition(&self, adds: &Addition, seq: u64) -> Result<pq::Public> {
        let alg = pq::Alg::of(&adds.alg).with_context(|| {
            format!(
                "adds a {} key; only {} and {} keys are added, since the locked mirror takes its pinned P-256 keys only",
                adds.alg,
                pq::Alg::MlDsa.name(),
                pq::Alg::SlhDsa.name()
            )
        })?;
        ensure!(
            self.keys.after_checkpoint(seq),
            "entry {seq} adds a key at or before the checkpoint"
        );
        let der = URL_SAFE_NO_PAD
            .decode(&adds.key)
            .context("the added key is not base64url")?;
        let key = pq::Public::from_der(&der)?;
        ensure!(
            (key.alg, &key.kid) == (alg, &adds.kid),
            "adds {} key {}, but the key given is {} key {}",
            alg.name(),
            adds.kid,
            key.alg.name(),
            key.kid
        );
        ensure!(
            self.keys.get(&key.kid).is_none() && self.keys.get_pq(&key.kid).is_none(),
            "key {} is already one of the feed's keys",
            key.kid
        );
        ensure!(
            self.keys.pq.iter().filter(|k| k.alg == alg).count() < MAX_PQ,
            "the feed has held {MAX_PQ} {} keys, as many as the second mirror takes",
            alg.name()
        );
        ensure!(
            !adds.reason.trim().is_empty(),
            "adds key {} without a reason",
            key.kid
        );
        Ok(key)
    }

    fn signer(&self, kid: &str) -> Result<&Key> {
        let key = self
            .keys
            .get(kid)
            .with_context(|| format!("signed by key {kid}, not one of the feed's keys"))?;
        if let Some(seq) = self.retired.get(kid) {
            bail!("signed by key {kid}, retired by entry {seq}");
        }
        Ok(key)
    }

    /// Whether entry `seq` needs a signature of type `alg` by one of the feed's keys: ML-DSA-65
    /// after the checkpoint, SLH-DSA-SHA2-128s too once the feed holds such a key not dropped.
    fn requires(&self, alg: pq::Alg, seq: u64) -> bool {
        self.keys.after_checkpoint(seq)
            && (alg == pq::Alg::MlDsa
                || self
                    .keys
                    .pq
                    .iter()
                    .any(|k| k.alg == alg && !self.retired.contains_key(&k.kid)))
    }

    /// The feed's post-quantum keys whose signatures an entry carries, each verified over its
    /// payload; a complete entry needs one of each type `requires`, and an entry adding a key also
    /// its signature, which does not count as the feed's. A build given no post-quantum key checks
    /// P-256 alone, as released builds do.
    fn cosigners(
        &self,
        sigs: &[Cosignature],
        payload: &str,
        seq: u64,
        complete: bool,
        adding: Option<&pq::Public>,
    ) -> Result<Vec<String>> {
        if self.keys.pq.is_empty() {
            return Ok(Vec::new());
        }
        let mut kids: Vec<String> = Vec::with_capacity(sigs.len());
        let mut signed = Vec::with_capacity(pq::Alg::ALL.len());
        let mut by_added = false;
        for cosig in sigs {
            let alg = pq::Alg::of(&cosig.alg).with_context(|| {
                format!(
                    "signature type {} is neither {} nor {}",
                    cosig.alg,
                    pq::Alg::MlDsa.name(),
                    pq::Alg::SlhDsa.name()
                )
            })?;
            let signature = URL_SAFE_NO_PAD
                .decode(&cosig.sig)
                .with_context(|| format!("the {} signature is not base64url", alg.name()))?;
            let key = match adding.filter(|k| k.kid == cosig.kid) {
                Some(added) => {
                    ensure!(!by_added, "key {} signs twice", cosig.kid);
                    by_added = true;
                    added
                }
                None => {
                    let key = self.keys.get_pq(&cosig.kid).with_context(|| {
                        format!("signed by key {}, not one of the feed's keys", cosig.kid)
                    })?;
                    if let Some(by) = self.retired.get(&cosig.kid) {
                        bail!("signed by key {}, retired by entry {by}", cosig.kid);
                    }
                    ensure!(!kids.contains(&cosig.kid), "key {} signs twice", cosig.kid);
                    kids.push(cosig.kid.clone());
                    signed.push(alg);
                    key
                }
            };
            ensure!(
                key.alg == alg,
                "key {} is an {} key, but its signature says {}",
                key.kid,
                key.alg.name(),
                alg.name()
            );
            key.verify(payload, &signature)?;
        }
        if let (Some(checkpoint), true) = (&self.keys.checkpoint, complete) {
            let missing = pq::Alg::ALL
                .into_iter()
                .find(|alg| !signed.contains(alg) && self.requires(*alg, seq));
            if let Some(alg) = missing {
                bail!(
                    "entry {seq} comes after checkpoint entry {}, so it needs an {} signature by one of the feed's keys (watcher pq sign)",
                    checkpoint.seq,
                    alg.name()
                );
            }
        }
        if let Some(added) = adding {
            ensure!(
                !complete || by_added,
                "entry {seq} adds key {}, which must sign it too",
                added.kid
            );
        }
        Ok(kids)
    }

    /// A key may be retired once, by the entry's other signers, if a key of its type remains
    /// wherever that type is required: a P-256 key by a retirement entry, which released builds
    /// read, a post-quantum key by a verdict entry that drops it, whose verdict they read instead.
    fn retirable(&self, kid: &str, signers: &[String], seq: u64, dropped: bool) -> Result<()> {
        let p256 = self.keys.get(kid).is_some();
        let alg = self.keys.get_pq(kid).map(|k| k.alg);
        match (dropped, p256, alg) {
            (false, true, _) | (true, false, Some(_)) => {}
            (false, false, Some(alg)) => bail!(
                "retires {} key {kid}; a verdict entry drops it (--drop-key), so released builds keep reading the feed",
                alg.name()
            ),
            (true, true, _) => {
                bail!("drops P-256 key {kid}; its own entry retires it (watcher retire)")
            }
            _ => bail!(
                "{} key {kid}, not one of the feed's keys",
                if dropped { "drops" } else { "retires" }
            ),
        }
        ensure!(
            !signers.iter().any(|s| s == kid),
            "a key cannot retire itself"
        );
        if let Some(seq) = self.retired.get(kid) {
            bail!("key {kid} was already retired by entry {seq}");
        }
        let alive = |other: &String| other != kid && !self.retired.contains_key(other);
        let (left, required, name) = match alg {
            Some(alg) if !p256 => (
                self.keys
                    .pq
                    .iter()
                    .filter(|k| k.alg == alg && alive(&k.kid))
                    .count(),
                self.requires(alg, seq),
                alg.name(),
            ),
            _ => (
                self.keys.p256.iter().filter(|k| alive(&k.kid)).count(),
                true,
                "P-256",
            ),
        };
        ensure!(
            left > 0 || !required,
            "retiring key {kid} would leave no {name} key"
        );
        Ok(())
    }

    fn push(&mut self, mut stored: Stored) {
        if stored.method != self.method {
            self.method = stored.method;
            self.method_next = None;
        }
        match &stored.body {
            Body::Retire(r) => {
                self.retired.insert(r.kid.clone(), stored.link.seq);
            }
            Body::Verdict(v) => {
                if let Some(next) = &v.method_next {
                    self.method_next = Some(next.clone());
                }
            }
        }
        if let Some(key) = stored.added.take() {
            self.added.insert(key.kid.clone(), stored.link.seq);
            self.keys.pq.push(key);
        }
        if let Some(drops) = stored
            .link
            .drops
            .as_ref()
            .filter(|_| !self.keys.pq.is_empty())
        {
            self.retired.insert(drops.kid.clone(), stored.link.seq);
        }
        self.entries.push(stored);
    }

    fn verdict_at(&self, seq: u64) -> Result<&Verdict> {
        let entry = seq
            .checked_sub(1)
            .and_then(|i| self.entries.get(usize::try_from(i).ok()?))
            .with_context(|| format!("no entry {seq}"))?;
        match &entry.body {
            Body::Verdict(v) => Ok(v),
            Body::Retire(_) => bail!("entry {seq} retires a key and holds no verdict"),
        }
    }

    /// The key that signs the next draft: the first given that is not retired and not `retiring`.
    fn next_signer(&self, retiring: Option<&str>) -> Result<&Key> {
        self.keys
            .p256
            .iter()
            .find(|k| !self.retired.contains_key(&k.kid) && Some(k.kid.as_str()) != retiring)
            .context("no feed key left to sign with")
    }

    /// For each post-quantum type entry `seq` needs, the keys that may sign it: those not retired
    /// and not `retiring`.
    fn next_cosigners(&self, seq: u64, retiring: Option<&str>) -> Vec<(pq::Alg, Vec<String>)> {
        pq::Alg::ALL
            .into_iter()
            .filter(|alg| self.requires(*alg, seq))
            .map(|alg| {
                let kids = self
                    .keys
                    .pq
                    .iter()
                    .filter(|k| {
                        k.alg == alg
                            && !self.retired.contains_key(&k.kid)
                            && Some(k.kid.as_str()) != retiring
                    })
                    .map(|k| k.kid.clone())
                    .collect();
                (alg, kids)
            })
            .collect()
    }

    /// The keys this feed was given, without those its entries added.
    pub fn kids(&self) -> Vec<String> {
        let mut kids = self.keys.kids();
        kids.retain(|kid| !self.added.contains_key(kid));
        kids
    }

    pub fn checkpoint(&self) -> Option<&Checkpoint> {
        self.keys.checkpoint()
    }

    fn dir(&self) -> Result<&Path> {
        self.dir
            .as_deref()
            .context("this feed was read from the mirror and has no directory")
    }

    fn link_after(&self) -> (u64, Option<String>) {
        (
            self.entries.len() as u64 + 1,
            self.entries.last().map(|e| sha256_hex(&e.jws)),
        )
    }

    fn next_link(&self) -> Link {
        let (seq, prev) = self.link_after();
        Link {
            seq,
            prev,
            corrects: None,
            retires: None,
            adds: None,
            drops: None,
        }
    }

    /// EAR claims for one review: one submod per machine, the worst machine's tier overall.
    pub fn verdict(&self, sweep: &Sweep, reviewed: &[(Bundle, Review)], now: u64) -> Result<Value> {
        let oldest = reviewed
            .iter()
            .map(|(b, _)| b.fetched_at)
            .min()
            .context("no machine reviewed")?;
        let exp = oldest + LIFETIME_SECS;
        ensure!(exp > now, "evidence is older than {LIFETIME_SECS} seconds");
        let (sweeps, tries) = sweep.recent(now);
        let mut submods = BTreeMap::new();
        for (bundle, review) in reviewed {
            ensure!(
                bundle.fresh(now),
                "a machine was fetched {MAX_AGE_SECS} seconds ago or earlier"
            );
            ensure!(
                review.host == sweep.host,
                "a bundle is from {}, not {}",
                review.host,
                sweep.host
            );
            let tls = &bundle.peer_spki_sha256;
            let label = format!(
                "{}/{}",
                review.facts.instance_id,
                tls.get(..16).unwrap_or(tls)
            );
            let appraisal = Appraisal {
                ear_status: review.tier,
                ear_appraisal_policy_ids: [POLICY],
                eat_nonce: &bundle.nonce,
                ear_attester_claims: &review.facts,
                ear_verifier_claims: VerifierClaims {
                    fetched_at: bundle.fetched_at,
                    tls_spki_sha256: Some(tls),
                    attested_tls_spki_sha256: None,
                    connection_spki_sha256: None,
                    checks: &review.checks,
                },
            };
            ensure!(
                submods.insert(label.clone(), appraisal).is_none(),
                "machine {label} reviewed twice"
            );
        }
        let ear = Ear {
            eat_profile: PROFILE,
            iat: now,
            exp,
            ear_verifier_id: VerifierId {
                developer: DEVELOPER,
                build: BUILD,
            },
            ear_status: Tier::worst(reviewed.iter().map(|(_, r)| r.tier)),
            submods,
            sr_feed: self.next_link(),
            sr_method: self.drafting(now)?,
            sr_scope: Scope {
                host: &sweep.host,
                sweeps,
                tries,
                machines: reviewed.len(),
                not_reviewed: NOT_REVIEWED,
            },
        };
        Ok(serde_json::to_value(ear)?)
    }

    /// EAR claims for one gateway answer: a submod for the gateway machine, whose TLS key the gate
    /// may pin, and one per candidate, whose attested key is only recorded.
    pub fn gateway_verdict(&self, review: &gateway::Review, now: u64) -> Result<Value> {
        let method = self.drafting(now)?;
        ensure!(
            method < ROUTES_METHOD,
            "method {method} applies, so a gateway entry holds a section per route"
        );
        let exp = review.fetched_at + LIFETIME_SECS;
        ensure!(exp > now, "evidence is older than {LIFETIME_SECS} seconds");
        ensure!(
            review.fetched_at.saturating_add(MAX_AGE_SECS) > now,
            "the gateway answer was fetched {MAX_AGE_SECS} seconds ago or earlier"
        );
        let mut submods = BTreeMap::new();
        submods.insert(
            label("gateway", &review.gateway, Some(&review.peer_spki_sha256)),
            routed(review, &review.gateway, true),
        );
        for candidate in &review.candidates {
            let name = label("candidate", candidate, candidate.facts.tls_key.as_deref());
            ensure!(
                submods
                    .insert(name.clone(), routed(review, candidate, false))
                    .is_none(),
                "machine {name} reviewed twice"
            );
        }
        let ear = Ear {
            eat_profile: PROFILE,
            iat: now,
            exp,
            ear_verifier_id: VerifierId {
                developer: DEVELOPER,
                build: BUILD,
            },
            ear_status: review.tier,
            submods,
            sr_feed: self.next_link(),
            sr_method: method,
            sr_scope: GatewayScope {
                host: format!("{}/{}", review.host, review.model),
                connect: &review.host,
                model: &review.model,
                machines: 1 + review.candidates.len(),
                earlier_answers: &review.earlier,
                route: &review.route,
                not_reviewed: GATEWAY_NOT_REVIEWED,
            },
        };
        Ok(serde_json::to_value(ear)?)
    }

    /// EAR claims for one gateway answer per route: the gateway as the host, a section per route
    /// with its status, and a submod for each machine of each route's answer. A machine serving
    /// several routes has a submod per route, since each model's report carries its own quote.
    pub fn routes_verdict(&self, reviews: &[gateway::Review], now: u64) -> Result<Value> {
        let method = self.drafting(now)?;
        ensure!(
            method >= ROUTES_METHOD,
            "a section per route follows method {ROUTES_METHOD}, and method {method} applies; draft one route per entry"
        );
        let oldest = reviews
            .iter()
            .map(|r| r.fetched_at)
            .min()
            .context("no route reviewed")?;
        let exp = oldest + LIFETIME_SECS;
        ensure!(exp > now, "evidence is older than {LIFETIME_SECS} seconds");
        let (mut submods, mut routes) = (BTreeMap::new(), BTreeMap::new());
        for review in reviews {
            ensure!(
                review.host == gateway::HOST,
                "an answer is from {}, not {}",
                review.host,
                gateway::HOST
            );
            ensure!(
                review.fetched_at.saturating_add(MAX_AGE_SECS) > now,
                "the answer for {} was fetched {MAX_AGE_SECS} seconds ago or earlier",
                review.model
            );
            let mut answered = routed(review, &review.gateway, true);
            let claims = &mut answered.ear_verifier_claims;
            claims.connection_spki_sha256 = claims.tls_spki_sha256.take();
            let gateway = (
                label("gateway", &review.gateway, Some(&review.peer_spki_sha256)),
                answered,
            );
            let candidates = review.candidates.iter().map(|c| {
                let key = c.facts.tls_key.as_deref();
                (label("candidate", c, key), routed(review, c, false))
            });
            let mut machines = Vec::with_capacity(1 + review.candidates.len());
            for (name, appraisal) in std::iter::once(gateway).chain(candidates) {
                let name = format!("{name}/{}", review.model);
                ensure!(
                    submods.insert(name.clone(), appraisal).is_none(),
                    "machine {name} reviewed twice"
                );
                machines.push(name);
            }
            let neighbours = review
                .candidates
                .iter()
                .zip(&machines[1..])
                .flat_map(|(c, name)| neighbours(&review.model, name, c))
                .collect();
            let section = Section {
                model: &review.model,
                ear_status: review.tier,
                fetched_at: review.fetched_at,
                machines,
                earlier_answers: &review.earlier,
                route: &review.route,
                neighbours,
            };
            let route = format!("{}/{}", review.host, review.model);
            ensure!(
                routes.insert(route.clone(), section).is_none(),
                "route {route} reviewed twice"
            );
        }
        let ear = Ear {
            eat_profile: PROFILE,
            iat: now,
            exp,
            ear_verifier_id: VerifierId {
                developer: DEVELOPER,
                build: BUILD,
            },
            ear_status: Tier::worst(reviews.iter().map(|r| r.tier)),
            sr_feed: self.next_link(),
            sr_method: method,
            sr_scope: RoutesScope {
                host: gateway::HOST,
                connect: gateway::HOST,
                machines: submods.len(),
                routes,
                not_reviewed: ROUTES_NOT_REVIEWED,
            },
            submods,
        };
        Ok(serde_json::to_value(ear)?)
    }

    /// An entry's claims, when it was issued, and the correction rules it must meet: a correction
    /// names the entry that made the mistake, not an earlier correction of it.
    pub fn correctable(&self, seq: u64) -> Result<(Value, u64)> {
        self.verdict_at(seq)?;
        let target = &self.entries[(seq - 1) as usize];
        if let Some(c) = &target.link.corrects {
            bail!("entry {seq} corrects entry {}; correct that one", c.seq);
        }
        let (_, payload, _) = parts(&target.jws)?;
        let claims: Value = decode(payload)?;
        let iat = claims["iat"].as_u64().context("the entry has no iat")?;
        Ok((claims, iat))
    }

    /// Entry `seq` stated again as `redraft`, the review of the same evidence by this build, with
    /// the reason in the feed's standard form and every difference from the entry.
    pub fn restatement(
        &self,
        seq: u64,
        mut redraft: Value,
        mistake: &Mistake,
        now: u64,
    ) -> Result<(Value, Vec<Difference>)> {
        let (original, _) = self.correctable(seq)?;
        let (reason, differences) = correction::reason(seq, &original, &redraft, mistake)?;
        redraft["iat"] = now.into();
        redraft["sr_method"] = self.drafting(now)?.into();
        redraft["sr_feed"] = serde_json::to_value(Link {
            corrects: Some(Correction { seq, reason }),
            ..self.next_link()
        })?;
        Ok((redraft, differences))
    }

    /// Restates entry `seq` with `status` for it and every machine in it; it keeps the entry's expiry.
    pub fn correction(&self, seq: u64, status: Tier, reason: &str, now: u64) -> Result<Value> {
        ensure!(!reason.trim().is_empty(), "a correction needs a reason");
        let (mut claims, _) = self.correctable(seq)?;
        let status = serde_json::to_value(status)?;
        let restate = |parts: Option<&mut serde_json::Map<String, Value>>| {
            for part in parts.into_iter().flat_map(|p| p.values_mut()) {
                part["ear_status"] = status.clone();
            }
        };
        restate(claims["submods"].as_object_mut());
        restate(
            claims["sr_scope"]
                .get_mut("routes")
                .and_then(Value::as_object_mut),
        );
        claims["ear_status"] = status;
        claims["iat"] = now.into();
        claims["sr_method"] = self.drafting(now)?.into();
        if let Some(scope) = claims["sr_scope"].as_object_mut() {
            scope.remove("method_next");
        }
        claims["sr_feed"] = serde_json::to_value(Link {
            corrects: Some(Correction {
                seq,
                reason: reason.to_owned(),
            }),
            ..self.next_link()
        })?;
        Ok(claims)
    }

    /// An entry that retires key `kid`; another key signs it.
    pub fn retirement(&self, kid: &str, reason: &str, now: u64) -> Result<Value> {
        ensure!(!reason.trim().is_empty(), "a retirement needs a reason");
        let ear = RetireEar {
            eat_profile: PROFILE,
            iat: now,
            ear_verifier_id: VerifierId {
                developer: DEVELOPER,
                build: BUILD,
            },
            sr_feed: Link {
                retires: Some(Retirement {
                    kid: kid.to_owned(),
                    reason: reason.to_owned(),
                }),
                ..self.next_link()
            },
            sr_method: self.drafting(now)?,
        };
        Ok(serde_json::to_value(ear)?)
    }

    /// The host's latest verdict, corrections aside.
    fn latest(&self, host: &str) -> Option<&Verdict> {
        self.entries.iter().rev().find_map(|e| match &e.body {
            Body::Verdict(v) if v.host == host && e.link.corrects.is_none() => Some(v),
            _ => None,
        })
    }

    /// The last entry of a host the feed reviews, status `none`, saying why its verdicts stop.
    pub fn end(&self, host: &str, ended: &Ended, now: u64) -> Result<Value> {
        ensure!(!ended.reason.trim().is_empty(), "an end needs a reason");
        ensure!(
            ended.successor.as_deref() != Some(host),
            "a host cannot succeed itself"
        );
        let latest = self
            .latest(host)
            .with_context(|| format!("the feed has no verdict for {host}"))?;
        ensure!(latest.ended.is_none(), "{host} has already ended");
        let ear = Ear {
            eat_profile: PROFILE,
            iat: now,
            exp: now + LIFETIME_SECS,
            ear_verifier_id: VerifierId {
                developer: DEVELOPER,
                build: BUILD,
            },
            ear_status: Tier::None,
            submods: BTreeMap::new(),
            sr_feed: self.next_link(),
            sr_method: self.drafting(now)?,
            sr_scope: EndScope { host, ended },
        };
        Ok(serde_json::to_value(ear)?)
    }

    /// Adds to a draft's claims the notice that every entry from `next.from` on follows
    /// `next.version`; `write_draft` checks it against the method in force.
    pub fn announce(claims: &mut Value, next: &MethodNext) -> Result<()> {
        let scope = claims["sr_scope"]
            .as_object_mut()
            .context("only a verdict entry announces a method")?;
        scope.insert("method_next".into(), serde_json::to_value(next)?);
        Ok(())
    }

    /// Adds to a verdict draft's claims a post-quantum key that joins the feed with this entry;
    /// `write_draft` checks it, and the new key signs the draft beside the feed's keys.
    pub fn add_key(claims: &mut Value, key: &pq::Public, reason: &str) -> Result<()> {
        ensure!(
            claims.get("sr_scope").is_some(),
            "only a verdict entry adds a key"
        );
        let link = claims["sr_feed"]
            .as_object_mut()
            .context("the draft has no sr_feed")?;
        let adds = Addition {
            alg: key.alg.name().into(),
            kid: key.kid.clone(),
            key: URL_SAFE_NO_PAD.encode(key.der()),
            reason: reason.to_owned(),
        };
        link.insert("adds".into(), serde_json::to_value(adds)?);
        Ok(())
    }

    /// Adds to a verdict draft's claims a post-quantum key that stops signing with this entry,
    /// which another of the feed's keys of its type signs.
    pub fn drop_key(claims: &mut Value, kid: &str, reason: &str) -> Result<()> {
        ensure!(
            claims.get("sr_scope").is_some(),
            "only a verdict entry drops a key"
        );
        let link = claims["sr_feed"]
            .as_object_mut()
            .context("the draft has no sr_feed")?;
        let drops = Retirement {
            kid: kid.to_owned(),
            reason: reason.to_owned(),
        };
        link.insert("drops".into(), serde_json::to_value(drops)?);
        Ok(())
    }

    /// Writes the unsigned signing input `BASE64URL(header).BASE64URL(claims)` for the user to sign,
    /// naming the key that must sign it.
    pub fn write_draft(&self, claims: &Value) -> Result<Drafted> {
        let retiring = claims["sr_feed"]["retires"]["kid"].as_str();
        let kid = self.next_signer(retiring)?.kid.clone();
        let header = Header {
            alg: ALG.into(),
            typ: "JWT".into(),
            kid: kid.clone(),
            sr_sigs: Vec::new(),
        };
        let (header, payload) = (b64_json(&header)?, b64_json(claims)?);
        let next = self
            .check_next(&header, &payload, false)
            .context("the draft is not a valid next entry")?;
        let dir = self.dir()?;
        std::fs::create_dir_all(dir)?;
        let path = entry_path(dir, next.link.seq, "draft");
        std::fs::write(&path, format!("{header}.{payload}"))
            .with_context(|| format!("writing {}", path.display()))?;
        let dropping = claims["sr_feed"]["drops"]["kid"].as_str();
        Ok(Drafted {
            path,
            kid,
            cosigners: self.next_cosigners(next.link.seq, dropping),
            adding: next.added.map(|k| k.kid),
        })
    }

    /// Joins a draft and the YubiKey's signature (DER or raw r‖s) into the next entry, once both verify.
    pub fn seal(&self, draft: &Path, signature: &Path) -> Result<PathBuf> {
        let input = std::fs::read_to_string(draft)
            .with_context(|| format!("reading {}", draft.display()))?;
        let (header, payload, rest) = parts(input.trim())?;
        ensure!(rest.is_none(), "the draft is already signed");
        let Next { key, link, .. } = self
            .check_next(header, payload, true)
            .with_context(|| format!("draft {}", draft.display()))?;
        let raw =
            std::fs::read(signature).with_context(|| format!("reading {}", signature.display()))?;
        let fixed = low_s(match raw.len() {
            64 => raw.try_into().expect("64 bytes"),
            _ => der_to_fixed(&raw)?,
        });
        let signing_input = format!("{header}.{payload}");
        let verified = key.verify(signing_input.as_bytes(), &fixed);
        if self.keys.after_checkpoint(link.seq) {
            verified.with_context(|| {
                format!(
                    "was {} signed on the YubiKey before its last `watcher pq sign`? \
                     The YubiKey signs the draft last",
                    draft.display()
                )
            })?;
        } else {
            verified?;
        }
        let jws = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(fixed));
        let path = entry_path(self.dir()?, link.seq, "jwt");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, jws.as_bytes()))
            .with_context(|| format!("writing {}", path.display()))?;
        Ok(path)
    }

    /// SHA-256 (hex) of each entry's compact JWS, in sequence order.
    pub fn hashes(&self) -> Vec<String> {
        self.entries.iter().map(|e| sha256_hex(&e.jws)).collect()
    }

    pub fn entry_file(&self, seq: u64) -> Result<PathBuf> {
        Ok(entry_path(self.dir()?, seq, "jwt"))
    }

    pub fn summary(&self, now: u64) -> Summary {
        self.summarised(&self.entries, now)
    }

    /// The host's verdict that entry `seq` followed: what its launcher logs were compared with.
    pub fn followed(&self, seq: u64, name: &str, now: u64) -> Option<Current> {
        let earlier = usize::try_from(seq.saturating_sub(1)).ok()?;
        self.summarised(self.entries.get(..earlier)?, now)
            .current
            .into_iter()
            .find(|c| c.host == name)
    }

    fn summarised(&self, entries: &[Stored], now: u64) -> Summary {
        let mut current: BTreeMap<&str, Current> = BTreeMap::new();
        let mut names_of: HashMap<u64, Vec<&str>> = HashMap::with_capacity(entries.len());
        for Stored {
            link, body, method, ..
        } in entries
        {
            let Body::Verdict(v) = body else {
                continue;
            };
            let at = Issued {
                seq: link.seq,
                method: *method,
                exp: v.exp,
                now,
            };
            if let Some(c) = &link.corrects {
                for name in names_of.get(&c.seq).into_iter().flatten() {
                    let Some(entry) = current.get_mut(name) else {
                        continue;
                    };
                    if entry.seq == c.seq {
                        let section = v.routes.get(&entry.host);
                        let machines: Vec<_> = match section {
                            Some(s) => s
                                .machines
                                .iter()
                                .filter_map(|m| v.submods.get_key_value(m))
                                .collect(),
                            None => v.submods.iter().collect(),
                        };
                        let status = section.map_or(v.status, |s| s.ear_status);
                        let route = section.map_or(&v.route, |s| &s.route);
                        *entry = Current {
                            seq: entry.seq,
                            method: entry.method,
                            exp: entry.exp,
                            expired: entry.expired,
                            corrected_by: Some(link.seq),
                            correction: Some(c.reason.clone()),
                            neighbours: section.map_or_else(Vec::new, |s| s.neighbours.clone()),
                            ..at.current(name, status, &machines, route, None)
                        };
                    }
                }
                continue;
            }
            if v.host != gateway::HOST {
                let machines: Vec<_> = v.submods.iter().collect();
                let verdict = at.current(&v.host, v.status, &machines, &v.route, v.ended.clone());
                current.insert(&v.host, verdict);
                names_of.insert(link.seq, vec![&v.host]);
                continue;
            }
            let dropped = current
                .keys()
                .copied()
                .filter(|name| is_route(name) && !v.routes.contains_key(*name))
                .collect::<Vec<_>>();
            let ended = v.ended.clone().unwrap_or_else(|| Ended {
                reason: format!("entry {} reviews the gateway without this route", link.seq),
                successor: None,
            });
            for name in dropped {
                current.insert(
                    name,
                    at.current(name, Tier::None, &[], &[], Some(ended.clone())),
                );
            }
            for (route, section) in &v.routes {
                let machines: Vec<_> = section
                    .machines
                    .iter()
                    .filter_map(|m| v.submods.get_key_value(m))
                    .collect();
                let verdict = Current {
                    neighbours: section.neighbours.clone(),
                    ..at.current(route, section.ear_status, &machines, &section.route, None)
                };
                current.insert(route, verdict);
            }
            names_of.insert(link.seq, v.routes.keys().map(String::as_str).collect());
        }
        Summary {
            entries: self.entries.len(),
            head: self.entries.last().map(|e| HeadRef {
                seq: e.link.seq,
                sha256: sha256_hex(&e.jws),
            }),
            keys: self
                .keys
                .p256
                .iter()
                .map(|k| (ALG, &k.kid))
                .chain(self.keys.pq.iter().map(|k| (k.alg.name(), &k.kid)))
                .map(|(alg, kid)| KeyState {
                    alg,
                    kid: kid.clone(),
                    added_by: self.added.get(kid).copied(),
                    retired_by: self.retired.get(kid).copied(),
                })
                .collect(),
            method: self.method,
            method_next: self.method_next.clone(),
            current: current.into_values().collect(),
        }
    }
}

/// What a draft says, as `watcher pq sign` shows it before signing.
pub struct Described {
    pub seq: u64,
    /// None for a retirement, which carries no verdict.
    pub status: Option<Tier>,
    pub host: Option<String>,
    pub adds: Option<String>,
    pub drops: Option<String>,
}

/// An unsigned draft's header and claims, as text and parsed.
fn read_draft(draft: &Path) -> Result<(String, Header, Head)> {
    let input =
        std::fs::read_to_string(draft).with_context(|| format!("reading {}", draft.display()))?;
    let (header, payload, rest) = parts(input.trim())?;
    ensure!(
        rest.is_none(),
        "the draft is already signed by the YubiKey; sign with the post-quantum keys first"
    );
    let (header, head) = open_claims(header, payload)?;
    Ok((payload.to_owned(), header, head))
}

pub fn describe(draft: &Path) -> Result<Described> {
    let (_, _, head) = read_draft(draft)?;
    Ok(Described {
        seq: head.sr_feed.seq,
        status: head.ear_status,
        host: head.sr_scope.map(|s| s.host),
        adds: head.sr_feed.adds.map(|a| a.kid),
        drops: head.sr_feed.drops.map(|d| d.kid),
    })
}

/// Adds a post-quantum signature over a draft's payload to its header, in place, replacing an
/// earlier one by the same key; the YubiKey then signs the changed draft. Needs no feed, so it
/// runs wherever the key file is. Returns the key the draft adds if it has not signed yet.
pub fn cosign(draft: &Path, secret: &pq::Secret) -> Result<Option<String>> {
    let (payload, mut header, head) = read_draft(draft)?;
    let (kid, alg) = (&secret.public().kid, secret.public().alg);
    if let Some(drops) = &head.sr_feed.drops {
        ensure!(
            drops.kid != *kid,
            "entry {} drops key {kid}, so another of the feed's {} keys signs it",
            head.sr_feed.seq,
            alg.name()
        );
    }
    header.sr_sigs.retain(|s| s.kid != *kid);
    header.sr_sigs.push(Cosignature {
        alg: alg.name().into(),
        kid: kid.clone(),
        sig: URL_SAFE_NO_PAD.encode(secret.sign(&payload)?),
    });
    let partial = draft.with_extension("draft.partial");
    std::fs::write(&partial, format!("{}.{payload}", b64_json(&header)?))
        .with_context(|| format!("writing {}", partial.display()))?;
    std::fs::rename(&partial, draft).with_context(|| format!("replacing {}", draft.display()))?;
    let unsigned = |a: &Addition| header.sr_sigs.iter().all(|s| s.kid != a.kid);
    Ok(head.sr_feed.adds.filter(unsigned).map(|a| a.kid))
}

/// A draft on disk, the key whose YubiKey must sign it, and for each post-quantum type it needs
/// the keys of which one signs it first.
pub struct Drafted {
    pub cosigners: Vec<(pq::Alg, Vec<String>)>,
    /// The post-quantum key the draft adds, which signs it too.
    pub adding: Option<String>,
    pub path: PathBuf,
    pub kid: String,
}

/// A gateway answer's machine as a submod: its role, instance and the start of its TLS key.
fn label(role: &str, machine: &Review, key: Option<&str>) -> String {
    let key = key.unwrap_or("none");
    format!(
        "{role}/{}/{}",
        machine.facts.instance_id,
        key.get(..16).unwrap_or(key)
    )
}

/// One machine of a gateway answer; only the gateway's key is on the client's connection.
fn routed<'a>(review: &'a gateway::Review, machine: &'a Review, pinned: bool) -> Appraisal<'a> {
    let key = if pinned {
        Some(review.peer_spki_sha256.as_str())
    } else {
        machine.facts.tls_key.as_deref()
    };
    Appraisal {
        ear_status: machine.tier,
        ear_appraisal_policy_ids: [POLICY],
        eat_nonce: &review.nonce,
        ear_attester_claims: &machine.facts,
        ear_verifier_claims: VerifierClaims {
            fetched_at: review.fetched_at,
            tls_spki_sha256: key.filter(|_| pinned),
            attested_tls_spki_sha256: key.filter(|_| !pinned),
            connection_spki_sha256: None,
            checks: &machine.checks,
        },
    }
}

fn der_tlv(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8])> {
    let [t, len, rest @ ..] = bytes else {
        bail!("signature DER is truncated");
    };
    let len = usize::from(*len);
    ensure!(
        *t == tag && len < 0x80 && rest.len() >= len,
        "signature is not DER ECDSA"
    );
    Ok(rest.split_at(len))
}

fn put_scalar(out: &mut [u8], int: &[u8]) -> Result<()> {
    let start = int.iter().position(|&b| b != 0).unwrap_or(int.len());
    let int = &int[start..];
    ensure!(
        int.len() <= out.len(),
        "signature scalar too long for P-256"
    );
    let start = out.len() - int.len();
    out[start..].copy_from_slice(int);
    Ok(())
}

/// ECDSA `SEQUENCE { INTEGER r, INTEGER s }` to JWS's fixed 32-byte `r ‖ s`.
fn der_to_fixed(der: &[u8]) -> Result<[u8; 64]> {
    let (body, rest) = der_tlv(der, 0x30)?;
    ensure!(rest.is_empty(), "bytes after the signature");
    let (r, rest) = der_tlv(body, 0x02)?;
    let (s, rest) = der_tlv(rest, 0x02)?;
    ensure!(rest.is_empty(), "bytes after s");
    let mut fixed = [0u8; 64];
    put_scalar(&mut fixed[..32], r)?;
    put_scalar(&mut fixed[32..], s)?;
    Ok(fixed)
}

/// The same signature with `s` replaced by `N - s` when `s > N / 2`; both verify.
fn low_s(mut fixed: [u8; 64]) -> [u8; 64] {
    if fixed[32..] <= HALF_N[..] {
        return fixed;
    }
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = i16::from(N[i]) - i16::from(fixed[32 + i]) - borrow;
        borrow = i16::from(d < 0);
        fixed[32 + i] = d.rem_euclid(256) as u8;
    }
    fixed
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;
    use crate::bundle::{Run, sample};
    use crate::review::Facts;
    use crate::verdict::{Check, Status};

    fn sample_workload() -> Workload {
        crate::launcher::workload(&[serde_json::json!({
            "action": "compose_up", "file": "glm.yaml", "file_sha256": "s1", "tag": "v1", "services": "['r1']"
        })])
    }

    /// A made-up review of a made-up machine; the feed signs whatever the review says.
    fn reviewed(bundle: Bundle) -> (Bundle, Review) {
        let review = Review {
            watcher: "sealed-review-watcher/test",
            host: bundle.host.clone(),
            fetched_at: bundle.fetched_at,
            tier: Tier::None,
            facts: Facts {
                app_id: "sample-app".into(),
                instance_id: "instance-1".into(),
                app_name: "sample".into(),
                image: None,
                os_image_hash: "00".repeat(32),
                compose_hash: "00".repeat(32),
                signing_key: "ecdsa:0x01".into(),
                tls_key: None,
                mrtd: None,
                rtmr: None,
                ohttp: None,
                kms: None,
                key_provider_id: None,
                workload: Some(sample_workload()),
            },
            profile: None,
            checks: vec![Check::new(
                2,
                "quote_signature",
                Status::Unknown,
                "no quote",
            )],
        };
        (bundle, review)
    }

    struct Signer {
        pair: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl Signer {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self { pair, rng }
        }

        fn key(&self) -> Key {
            let der = [SPKI_P256.as_slice(), self.pair.public_key().as_ref()].concat();
            let pem = format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(der)
            );
            Key::from_pem(&pem).unwrap()
        }

        /// What the YubiKey returns: a DER signature over SHA-256 of the draft.
        fn sign(&self, draft: &Path, out: &Path) {
            let input = std::fs::read(draft).unwrap();
            let sig = self.pair.sign(&self.rng, &input).unwrap();
            std::fs::write(out, sig.as_ref()).unwrap();
        }
    }

    struct Fixture {
        dir: PathBuf,
        /// Key A, then key B.
        signers: [Signer; 2],
        keys: Keys,
        sweep: Sweep,
        reviewed: Vec<(Bundle, Review)>,
        now: u64,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("sr-feed-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            let bundle = sample("instance-1", &"11".repeat(32), 1_800_000_000);
            let sweep = Sweep {
                host: bundle.host.clone(),
                runs: vec![Run {
                    at: bundle.fetched_at,
                    tries: 5,
                }],
                bundles: vec!["machine-1.json".into()],
            };
            let now = bundle.fetched_at + 60;
            let signers = [Signer::new(), Signer::new()];
            Self {
                dir,
                keys: Keys::new(signers.iter().map(Signer::key).collect()).unwrap(),
                signers,
                sweep,
                reviewed: vec![reviewed(bundle)],
                now,
            }
        }

        fn feed(&self) -> Result<Feed> {
            Feed::open(&self.dir, self.keys.clone())
        }

        fn signer(&self, kid: &str) -> &Signer {
            self.signers.iter().find(|s| s.key().kid == kid).unwrap()
        }

        fn kid(&self, i: usize) -> String {
            self.signers[i].key().kid
        }

        fn append(&self, claims: &Value) -> PathBuf {
            let feed = self.feed().unwrap();
            let drafted = feed.write_draft(claims).unwrap();
            let sig = drafted.path.with_extension("sig");
            self.signer(&drafted.kid).sign(&drafted.path, &sig);
            feed.seal(&drafted.path, &sig).unwrap()
        }

        fn verdict(&self) -> Value {
            self.feed()
                .unwrap()
                .verdict(&self.sweep, &self.reviewed, self.now)
                .unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn candidate(instance: &str, tls: Option<String>, fetched_at: u64) -> Review {
        let (_, mut review) = reviewed(sample(instance, "", fetched_at));
        review.facts.instance_id = instance.into();
        review.facts.tls_key = tls;
        review.facts.signing_key = format!("ed25519:{}", instance.len().to_string().repeat(64));
        review.tier = Tier::Warning;
        review.checks = ["signer_bound", "listed_repeatedly"]
            .map(|id| Check::new(5, id, Status::Pass, "test"))
            .into();
        review
    }

    fn gateway_review(fetched_at: u64) -> gateway::Review {
        let machine = |instance: &str, tls: Option<String>| candidate(instance, tls, fetched_at);
        let mut unmatched = machine("model-two", Some("dd".repeat(32)));
        unmatched.checks[1].status = Status::Warn;
        gateway::Review {
            watcher: "sealed-review-watcher/test",
            host: "cloud-api.near.ai".into(),
            model: "z-ai/glm-5.3-flash".into(),
            fetched_at,
            nonce: "00".repeat(32),
            peer_spki_sha256: "aa".repeat(32),
            tier: Tier::Warning,
            route: vec![Check::new(
                12,
                "forwarding_observable",
                Status::Warn,
                "not visible",
            )],
            earlier: vec![fetched_at - 3 * 3600],
            gateway: machine("gateway-1", Some("aa".repeat(32))),
            candidates: vec![machine("model-1", Some("cc".repeat(32))), unmatched],
        }
    }

    fn route_review(model: &str, fetched_at: u64) -> gateway::Review {
        gateway::Review {
            model: model.into(),
            ..gateway_review(fetched_at)
        }
    }

    /// Announces method 2 and returns when it applies.
    fn switched(f: &Fixture) -> u64 {
        let from = f.now + ANNOUNCE_SECS;
        let mut claims = f.verdict();
        Feed::announce(&mut claims, &method_2(from)).unwrap();
        f.append(&claims);
        from
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn route_sections_wait_for_method_2() {
        let f = Fixture::new("routes-early");
        let early = f
            .feed()
            .unwrap()
            .routes_verdict(&[gateway_review(f.now - 60)], f.now);
        assert!(error(early).contains("follows method 2, and method 1 applies"));
        let from = switched(&f);
        let late = f
            .feed()
            .unwrap()
            .gateway_verdict(&gateway_review(from), from + 60);
        assert!(error(late).contains("holds a section per route"));
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn a_routes_entry_has_a_section_per_route_and_nothing_older_builds_pin() {
        let f = Fixture::new("routes");
        let from = switched(&f);
        let mut deepseek = route_review("deepseek-ai/DeepSeek-V4.1-Flash-1017", from);
        deepseek.tier = Tier::Contraindicated;
        let reviews = [gateway_review(from), deepseek];
        let feed = f.feed().unwrap();
        let claims = feed.routes_verdict(&reviews, from + 60).unwrap();
        assert_eq!(claims["sr_method"], 2);
        assert_eq!(claims["sr_scope"]["host"], "cloud-api.near.ai");
        assert_eq!(claims["ear_status"], "contraindicated");
        let submods = claims["submods"].as_object().unwrap();
        assert_eq!(
            submods.len(),
            6,
            "per route its gateway machine and two candidates, the same machines in both"
        );
        assert_eq!(claims["sr_scope"]["machines"], 6);
        assert!(
            submods
                .values()
                .all(|m| m["ear_verifier_claims"].get("tls_spki_sha256").is_none()),
            "no key a build reading one host per entry would pin"
        );
        let routes = claims["sr_scope"]["routes"].as_object().unwrap();
        let glm = &routes["cloud-api.near.ai/z-ai/glm-5.3-flash"];
        assert_eq!(glm["ear_status"], "warning");
        let machines: Vec<&str> = glm["machines"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            machines[0],
            format!("gateway/gateway-1/{}/z-ai/glm-5.3-flash", "a".repeat(16))
        );
        assert_eq!(
            submods[machines[0]]["ear_verifier_claims"]["connection_spki_sha256"],
            "aa".repeat(32)
        );
        assert!(machines.iter().all(|m| submods.contains_key(*m)));
        assert_eq!(
            routes["cloud-api.near.ai/deepseek-ai/DeepSeek-V4.1-Flash-1017"]["ear_status"],
            "contraindicated"
        );
        f.append(&claims);
        let correction = f
            .feed()
            .unwrap()
            .correction(2, Tier::None, "test", from + 120)
            .unwrap();
        let restated = correction["sr_scope"]["routes"].as_object().unwrap();
        assert!(restated.values().all(|r| r["ear_status"] == "none"));
        let twice = [gateway_review(from), gateway_review(from)];
        let refused = f.feed().unwrap().routes_verdict(&twice, from + 60);
        assert!(error(refused).contains("reviewed twice"));
    }

    const GLM: &str = "cloud-api.near.ai/z-ai/glm-5.3-flash";
    const DEEPSEEK: &str = "deepseek-ai/DeepSeek-V4.1-Flash-1017";

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn each_route_reads_its_own_section() {
        let f = Fixture::new("sections");
        f.append(
            &f.feed()
                .unwrap()
                .gateway_verdict(&gateway_review(f.now - 60), f.now)
                .unwrap(),
        );
        let from = switched(&f);
        let mut deepseek = route_review(DEEPSEEK, from);
        deepseek.tier = Tier::Contraindicated;
        let reviews = [gateway_review(from), deepseek];
        f.append(
            &f.feed()
                .unwrap()
                .routes_verdict(&reviews, from + 60)
                .unwrap(),
        );
        let summary = f.feed().unwrap().summary(from + 60);
        let hosts: Vec<&str> = summary.current.iter().map(|c| c.host.as_str()).collect();
        let deepseek_route = format!("cloud-api.near.ai/{DEEPSEEK}");
        assert!(
            !hosts.contains(&"cloud-api.near.ai"),
            "the gateway itself has no verdict, its routes do: {hosts:?}"
        );
        let route = |name: &str| summary.current.iter().find(|c| c.host == name).unwrap();
        let glm = route(GLM);
        assert_eq!((glm.seq, glm.method, glm.status), (3, 2, Tier::Warning));
        assert_eq!(
            glm.tls_keys,
            ["aa".repeat(32)],
            "the gateway's connection key"
        );
        assert_eq!(
            glm.model_keys,
            [ModelKey {
                key: "7".repeat(64),
                status: Tier::Warning,
                instance_id: Some("model-1".into()),
            }]
        );
        assert_eq!(glm.machines.len(), 3);
        assert!(
            glm.machines
                .iter()
                .all(|m| m.scope.ends_with("/z-ai/glm-5.3-flash"))
        );
        assert!(
            glm.machines
                .iter()
                .any(|m| m.scope.starts_with("candidate/")
                    && m.instance_id.as_deref() == Some("model-1")
                    && m.boot.compose_hash.is_some()),
            "a route's candidates keep the instance and boot an instance's own key is checked against"
        );
        assert!(glm.open.iter().any(|o| o.scope == "route"));
        assert_eq!(route(&deepseek_route).status, Tier::Contraindicated);

        let later = from + 120;
        let only_glm = [gateway_review(later - 60)];
        f.append(&f.feed().unwrap().routes_verdict(&only_glm, later).unwrap());
        let summary = f.feed().unwrap().summary(later);
        let route = |name: &str| summary.current.iter().find(|c| c.host == name).unwrap();
        assert_eq!(route(GLM).seq, 4);
        let dropped = route(&deepseek_route);
        assert_eq!((dropped.seq, dropped.status), (4, Tier::None));
        assert_eq!(
            dropped.ended.as_ref().unwrap().reason,
            "entry 4 reviews the gateway without this route"
        );
        let correction = f
            .feed()
            .unwrap()
            .correction(4, Tier::Contraindicated, "test", later)
            .unwrap();
        f.append(&correction);
        let summary = f.feed().unwrap().summary(later);
        let glm = summary.current.iter().find(|c| c.host == GLM).unwrap();
        assert_eq!(
            (glm.status, glm.corrected_by),
            (Tier::Contraindicated, Some(5))
        );
    }

    fn beside(mut review: gateway::Review) -> gateway::Review {
        let path = crate::profile::Path {
            model: "z-ai/glm-5.3-flash".into(),
            file: "docker-compose.yml".into(),
            proxy: "vllm-proxy".into(),
            upstream: vec!["vllm".into()],
            outside: Vec::new(),
            services: vec!["vllm-proxy".into(), "vllm".into()],
        };
        let candidate = &mut review.candidates[0];
        candidate.profile = Some(crate::profile::Profile {
            models: vec![crate::profile::Served {
                path,
                releases: Vec::new(),
                logged: Vec::new(),
            }],
            ..Default::default()
        });
        let named = vec!["sidecar".into(), "vllm-proxy".into()];
        candidate
            .checks
            .push(Check::new(4, "quote_access", Status::Warn, "x").about(named));
        review
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn a_section_names_the_services_beside_its_route_that_a_finding_names() {
        let f = Fixture::new("neighbours");
        let from = switched(&f);
        let reviews = [
            beside(gateway_review(from)),
            beside(route_review(DEEPSEEK, from)),
        ];
        let claims = f
            .feed()
            .unwrap()
            .routes_verdict(&reviews, from + 60)
            .unwrap();
        let named = |route: &str| -> Vec<String> {
            claims["sr_scope"]["routes"][route]["neighbours"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n["service"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(
            named(GLM),
            ["sidecar"],
            "vllm-proxy is on the route's own path"
        );
        assert_eq!(
            named(&format!("cloud-api.near.ai/{DEEPSEEK}")),
            ["sidecar", "vllm-proxy"],
            "no path for the model: every service the finding names"
        );
        f.append(&claims);
        let summary = f.feed().unwrap().summary(from + 60);
        let glm = summary.current.iter().find(|c| c.host == GLM).unwrap();
        assert_eq!(
            glm.neighbours,
            [Neighbour {
                machine: format!("candidate/model-1/{}/z-ai/glm-5.3-flash", "c".repeat(16)),
                service: "sidecar".into(),
                check: "quote_access".into(),
                status: Status::Warn,
            }]
        );
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn the_gate_admits_a_route_by_its_section_alone() {
        let f = Fixture::new("sections-gate");
        let deepseek = route_review(DEEPSEEK, f.now - 60);
        f.append(&f.feed().unwrap().gateway_verdict(&deepseek, f.now).unwrap());
        let from = switched(&f);
        let glm_only = [gateway_review(from)];
        f.append(
            &f.feed()
                .unwrap()
                .routes_verdict(&glm_only, from + 60)
                .unwrap(),
        );
        let summary = f.feed().unwrap().summary(from + 60);
        let head = summary.head.as_ref().unwrap();
        let kids = f.keys.kids();
        let state = crate::mirror::State {
            code_hash: "code".into(),
            keys: 0,
            kids: crate::mirror::sorted(kids.clone()),
            checkpoint: None,
            head: Some(crate::mirror::Head {
                seq: head.seq,
                sha256: head.sha256.clone(),
            }),
        };
        let policy = crate::gate::Policy {
            accept_warning: true,
        };
        let decide = |host: &str| {
            let current = summary.current.iter().find(|c| c.host == host);
            crate::gate::decide(&state, &kids, Some(head), current, policy)
        };
        let pass = decide(GLM).unwrap();
        assert_eq!(pass.seq, 3);
        assert_eq!(pass.tls_keys, ["aa".repeat(32)]);
        assert_eq!(pass.model_keys, ["7".repeat(64)]);
        let bare = decide("cloud-api.near.ai").unwrap_err();
        assert!(
            bare.iter().any(|r| r.contains("no verdict for this host")),
            "{bare:?}"
        );
        let dropped = decide(&format!("cloud-api.near.ai/{DEEPSEEK}")).unwrap_err();
        assert!(
            dropped.iter().any(|r| r.contains(
                "entry 3 ended this host: entry 3 reviews the gateway without this route"
            )),
            "{dropped:?}"
        );
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn a_section_names_only_the_entrys_machines_and_each_machine_is_in_one() {
        let f = Fixture::new("sections-checked");
        let from = switched(&f);
        let feed = f.feed().unwrap();
        let claims = feed
            .routes_verdict(&[gateway_review(from)], from + 60)
            .unwrap();
        let refused = |claims: &Value| format!("{:#}", feed.write_draft(claims).err().unwrap());
        let mut stranger = claims.clone();
        stranger["sr_scope"]["routes"][GLM]["machines"][0] = "gateway/other/00/m".into();
        assert!(refused(&stranger).contains("which the entry does not review"));
        let mut unplaced = claims.clone();
        unplaced["sr_scope"]["routes"][GLM]["machines"]
            .as_array_mut()
            .unwrap()
            .pop();
        assert!(refused(&unplaced).contains("every machine"));
        let mut elsewhere = claims.clone();
        let section = elsewhere["sr_scope"]["routes"][GLM].take();
        elsewhere["sr_scope"]["routes"] = serde_json::json!({ "example.org/m": section });
        assert!(refused(&elsewhere).contains("is not a route through"));
        let mut early = claims.clone();
        early["sr_method"] = 1.into();
        early["iat"] = (from - 1).into();
        assert!(refused(&early).contains("route sections follow method 2"));
    }

    #[test]
    fn a_gateway_entry_pins_only_the_gateway() {
        let f = Fixture::new("gateway");
        let claims = f
            .feed()
            .unwrap()
            .gateway_verdict(&gateway_review(f.now - 60), f.now)
            .unwrap();
        assert_eq!(claims["sr_scope"]["connect"], "cloud-api.near.ai");
        assert_eq!(
            claims["sr_scope"]["earlier_answers"],
            serde_json::json!([f.now - 60 - 3 * 3600])
        );
        f.append(&claims);
        let summary = f.feed().unwrap().summary(f.now);
        let current = &summary.current[0];
        assert_eq!(current.host, "cloud-api.near.ai/z-ai/glm-5.3-flash");
        assert_eq!(current.status, Tier::Warning);
        assert_eq!(current.tls_keys, vec!["aa".repeat(32)]);
        assert_eq!(
            current.model_keys,
            [ModelKey {
                key: "7".repeat(64),
                status: Tier::Warning,
                instance_id: Some("model-1".into()),
            }],
            "only the candidate whose key is bound and listed repeatedly"
        );
        let open: Vec<(&str, &str, Status)> = current
            .open
            .iter()
            .map(|c| (c.scope.split('/').next().unwrap(), c.id.as_str(), c.status))
            .collect();
        assert_eq!(
            open,
            [
                ("candidate", "listed_repeatedly", Status::Warn),
                ("route", "forwarding_observable", Status::Warn),
            ],
            "every check that did not pass, the route's own included"
        );
        assert_eq!(current.open[1].detail, "not visible");
    }

    #[test]
    fn an_entry_reviewed_against_direct_sweeps_keeps_its_model_key() {
        let f = Fixture::new("gateway-direct");
        let mut review = gateway_review(f.now - 60);
        for candidate in &mut review.candidates {
            candidate.checks[1].id = "reached_directly";
        }
        let claims = f.feed().unwrap().gateway_verdict(&review, f.now).unwrap();
        f.append(&claims);
        let summary = f.feed().unwrap().summary(f.now);
        let keys: Vec<&str> = summary.current[0]
            .model_keys
            .iter()
            .map(|k| k.key.as_str())
            .collect();
        assert_eq!(keys, ["7".repeat(64)]);
    }

    #[test]
    fn an_old_gateway_answer_is_refused() {
        let f = Fixture::new("gateway-old");
        let feed = f.feed().unwrap();
        assert!(
            feed.gateway_verdict(&gateway_review(f.now - MAX_AGE_SECS), f.now)
                .is_err()
        );
    }

    #[test]
    fn a_machine_listed_twice_alike_is_drafted_once() {
        let f = Fixture::new("gateway-repeat");
        let at = f.now - 60;
        let listing = |instance: &str, tls: &str| candidate(instance, Some(tls.repeat(32)), at);
        let mut review = gateway_review(at);
        review.candidates = vec![listing("model-1", "cc"), listing("model-1", "cc")];
        assert!(
            f.feed().unwrap().gateway_verdict(&review, f.now).is_err(),
            "the draft itself still refuses a machine twice"
        );
        review.candidates = gateway::distinct(vec![
            listing("model-1", "cc"),
            listing("model-2", "dd"),
            listing("model-1", "cc"),
        ])
        .unwrap()
        .0;
        let instances: Vec<&str> = review
            .candidates
            .iter()
            .map(|c| c.facts.instance_id.as_str())
            .collect();
        assert_eq!(instances, ["model-1", "model-2"]);
        let claims = f.feed().unwrap().gateway_verdict(&review, f.now).unwrap();
        assert_eq!(claims["submods"].as_object().unwrap().len(), 3);
        assert_eq!(claims["sr_scope"]["machines"], 3);
    }

    #[test]
    fn a_repeat_with_other_results_keeps_the_worst_of_each_check() {
        let f = Fixture::new("gateway-disagree");
        let at = f.now - 60;
        let listing = |results: [Status; 3]| {
            let mut review = candidate("model-1", Some("cc".repeat(32)), at);
            review.checks.push(Check::new(6, "same", Status::Pass, ""));
            for (check, status) in review.checks.iter_mut().zip(results) {
                check.status = status;
                check.detail = status.name().into();
            }
            review
        };
        let (pass, warn) = (Status::Pass, Status::Warn);
        let listings = || {
            vec![
                listing([pass, Status::Unknown, pass]),
                listing([Status::Fail, warn, pass]),
                listing([pass, pass, pass]),
            ]
        };
        for turn in 0..3 {
            let mut listings = listings();
            listings.rotate_left(turn);
            let (kept, disagreeing) = gateway::distinct(listings).unwrap();
            assert_eq!(disagreeing, ["model-1"]);
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].tier, Tier::Contraindicated);
            let checks = &kept[0].checks;
            assert_eq!(
                [checks[0].status, checks[1].status, checks[2].status],
                [Status::Fail, Status::Unknown, pass]
            );
            assert_eq!(
                checks[0].detail,
                "fail; another listing of this machine in the same answer: pass, pass"
            );
            assert_eq!(checks[1].detail.matches("another listing").count(), 2);
            assert_eq!(checks[2].detail, "pass");
            let mut review = gateway_review(at);
            review.candidates = kept;
            let claims = f.feed().unwrap().gateway_verdict(&review, f.now).unwrap();
            assert_eq!(claims["sr_scope"]["machines"], 2);
        }
    }

    #[test]
    fn a_repeat_with_other_facts_is_refused() {
        let at = 1_800_000_000;
        let first = || candidate("model-1", Some("cc".repeat(32)), at);
        let changes: [fn(&mut crate::review::Review); 5] = [
            |r| r.facts.rtmr = Some(["00", "00", "00", "11"].map(|b| b.repeat(48))),
            |r| r.facts.compose_hash = "11".repeat(32),
            |r| r.facts.signing_key = format!("ed25519:{}", "11".repeat(32)),
            |r| r.fetched_at += 1,
            |r| {
                r.checks.pop();
            },
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut repeat = first();
            change(&mut repeat);
            let error = gateway::distinct(vec![first(), repeat]).unwrap_err();
            assert!(
                error.to_string().contains("different facts"),
                "{i}: {error}"
            );
        }
    }

    #[test]
    fn one_instance_under_two_keys_is_kept_twice() {
        let at = 1_800_000_000;
        let kept = gateway::distinct(vec![
            candidate("model-1", Some("cc".repeat(32)), at),
            candidate("model-1", Some("ee".repeat(32)), at),
        ])
        .unwrap()
        .0;
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn entries_chain_and_verify() {
        let f = Fixture::new("chain");
        let first = f.verdict();
        assert_eq!(first["submods"].as_object().unwrap().len(), 1);
        assert_eq!(first["sr_scope"]["tries"], 5);
        assert_eq!(first["sr_scope"]["sweeps"], 1);
        assert_eq!(first["exp"], f.reviewed[0].0.fetched_at + LIFETIME_SECS);
        let path = f.append(&first);
        let second = f.verdict();
        assert_eq!(second["sr_feed"]["seq"], 2);
        let jws = std::fs::read_to_string(path).unwrap();
        assert_eq!(second["sr_feed"]["prev"], sha256_hex(&jws));
        f.append(&second);

        let summary = f.feed().unwrap().summary(f.now);
        assert_eq!(summary.entries, 2);
        assert_eq!(summary.current.len(), 1);
        assert_eq!(summary.current[0].seq, 2);
        assert_eq!(summary.current[0].status, Tier::None);
        assert!(!summary.current[0].expired);
        assert_eq!(
            summary.current[0].tls_keys,
            [f.reviewed[0].0.peer_spki_sha256.clone()]
        );
        assert!(f.feed().unwrap().summary(f.now + LIFETIME_SECS).current[0].expired);

        let held: Vec<String> = (1..=2)
            .map(|seq| std::fs::read_to_string(entry_path(&f.dir, seq, "jwt")).unwrap())
            .collect();
        let mirrored = Feed::from_entries(held.clone(), f.keys.clone()).unwrap();
        assert_eq!(mirrored.hashes(), f.feed().unwrap().hashes());
        assert!(mirrored.entry_file(1).is_err());
        assert!(Feed::from_entries(held[1..].to_vec(), f.keys.clone()).is_err());
    }

    #[test]
    fn a_changed_entry_fails() {
        let f = Fixture::new("tamper");
        let path = f.append(&f.verdict());
        let jws = std::fs::read_to_string(&path).unwrap();
        let (header, payload, signature) = parts(&jws).unwrap();
        let mut claims: Value = decode(payload).unwrap();
        claims["ear_status"] = "affirming".into();
        let forged = format!(
            "{header}.{}.{}",
            b64_json(&claims).unwrap(),
            signature.unwrap()
        );
        std::fs::write(&path, forged).unwrap();
        assert!(f.feed().is_err());
    }

    #[test]
    fn a_removed_entry_breaks_the_chain() {
        let f = Fixture::new("gap");
        let first = f.append(&f.verdict());
        let second = f.append(&f.verdict());
        std::fs::remove_file(&first).unwrap();
        std::fs::rename(&second, &first).unwrap();
        let error = format!("{:#}", f.feed().err().unwrap());
        assert!(error.contains("does not follow"), "{error}");
    }

    #[test]
    fn another_key_is_refused() {
        let f = Fixture::new("key");
        let feed = f.feed().unwrap();
        let draft = feed.write_draft(&f.verdict()).unwrap().path;
        let sig = draft.with_extension("sig");
        Signer::new().sign(&draft, &sig);
        assert!(feed.seal(&draft, &sig).is_err());
        f.signers[1].sign(&draft, &sig);
        assert!(
            feed.seal(&draft, &sig).is_err(),
            "key B signed a draft that names key A"
        );
    }

    #[test]
    fn a_stale_draft_is_refused() {
        let f = Fixture::new("stale");
        let feed = f.feed().unwrap();
        let draft = feed.write_draft(&f.verdict()).unwrap().path;
        let sig = draft.with_extension("sig");
        f.signers[0].sign(&draft, &sig);
        let kept = std::fs::read(&draft).unwrap();
        feed.seal(&draft, &sig).unwrap();
        std::fs::write(&draft, kept).unwrap();
        assert!(f.feed().unwrap().seal(&draft, &sig).is_err());
    }

    #[test]
    fn old_evidence_is_refused() {
        let f = Fixture::new("old");
        let fetched = f.reviewed[0].0.fetched_at;
        let feed = f.feed().unwrap();
        assert!(
            feed.verdict(&f.sweep, &f.reviewed, fetched + MAX_AGE_SECS - 1)
                .is_ok()
        );
        assert!(
            feed.verdict(&f.sweep, &f.reviewed, fetched + MAX_AGE_SECS)
                .is_err()
        );
    }

    #[test]
    fn a_verdict_records_each_machines_workload() {
        let f = Fixture::new("workload");
        f.append(&f.verdict());
        let current = &f.feed().unwrap().summary(f.now).current[0];
        let machines: Vec<(Option<&str>, Option<&Workload>)> = current
            .machines
            .iter()
            .map(|m| (m.instance_id.as_deref(), m.workload.as_ref()))
            .collect();
        assert_eq!(machines, [(Some("instance-1"), Some(&sample_workload()))]);
    }

    #[test]
    fn a_correction_replaces_the_status() {
        let f = Fixture::new("correct");
        f.append(&f.verdict());
        let claims = f
            .feed()
            .unwrap()
            .correction(1, Tier::Contraindicated, "wrong image", f.now)
            .unwrap();
        assert_eq!(claims["sr_feed"]["corrects"]["seq"], 1);
        f.append(&claims);
        let current = &f.feed().unwrap().summary(f.now).current[0];
        assert_eq!(
            (current.seq, current.status, current.corrected_by),
            (1, Tier::Contraindicated, Some(2))
        );
    }

    #[test]
    fn a_restatement_keeps_each_status_and_the_expiry_and_gives_its_reason() {
        let f = Fixture::new("restate");
        let mut wrong = gateway_review(f.now - 60);
        wrong.candidates[0].checks[0].detail = "booted again".into();
        wrong.candidates[1].tier = Tier::Contraindicated;
        wrong.tier = Tier::Contraindicated;
        let original = f.feed().unwrap().gateway_verdict(&wrong, f.now).unwrap();
        f.append(&f.verdict());
        f.append(&f.feed().unwrap().gateway_verdict(&wrong, f.now).unwrap());
        let mut right = wrong;
        right.candidates[0].checks[0].detail = "kept its log".into();
        let feed = f.feed().unwrap();
        let (_, issued) = feed.correctable(2).unwrap();
        let mistake = Mistake {
            said: "booted again".into(),
            truth: "It did not.".into(),
            cause: "a test.".into(),
            changes_result: false,
        };
        let later = f.now + 2 * MAX_AGE_SECS;
        let redraft = feed.gateway_verdict(&right, issued).unwrap();
        let (claims, found) = feed.restatement(2, redraft, &mistake, later).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(
            (&claims["iat"], &claims["exp"]),
            (&later.into(), &original["exp"])
        );
        for (label, machine) in original["submods"].as_object().unwrap() {
            assert_eq!(
                claims["submods"][label]["ear_status"],
                machine["ear_status"]
            );
        }
        f.append(&claims);
        let feed = f.feed().unwrap();
        let summary = feed.summary(later);
        let glm = summary.current.iter().find(|c| c.host == GLM).unwrap();
        assert_eq!(
            (
                glm.seq,
                glm.status,
                glm.corrected_by,
                glm.correction.as_deref()
            ),
            (
                2,
                Tier::Contraindicated,
                Some(3),
                claims["sr_feed"]["corrects"]["reason"].as_str()
            )
        );
        assert!(error(feed.correctable(3)).contains("correct that one"));
        assert!(feed.followed(2, GLM, later).is_none());
        assert_eq!(feed.followed(3, GLM, later).unwrap().corrected_by, None);
    }

    /// A verdict restated as issued at `iat` and following `method`, as a later build would draft it.
    fn issued(claims: &Value, iat: u64, method: u32) -> Value {
        let mut claims = claims.clone();
        claims["iat"] = iat.into();
        claims["exp"] = (iat + LIFETIME_SECS).into();
        claims["sr_method"] = method.into();
        claims
    }

    fn method_2(from: u64) -> MethodNext {
        MethodNext {
            version: 2,
            from,
            page: "https://example.org/METHOD.md".into(),
        }
    }

    fn refusal(f: &Fixture, claims: &Value) -> String {
        format!("{:#}", f.feed().unwrap().write_draft(claims).err().unwrap())
    }

    #[test]
    fn every_entry_names_its_method_and_older_ones_read_as_method_1() {
        let f = Fixture::new("method");
        let claims = f.verdict();
        assert_eq!(claims["sr_method"], 1, "a new feed starts with method 1");
        f.append(&claims);
        let mut older = f.verdict();
        older.as_object_mut().unwrap().remove("sr_method");
        f.append(&older);
        let summary = f.feed().unwrap().summary(f.now);
        assert_eq!((summary.method, summary.method_next), (1, None));
        assert_eq!(summary.current[0].method, 1);
    }

    #[test]
    fn a_method_is_announced_at_least_seven_days_ahead() {
        let f = Fixture::new("announce");
        let mut early = f.verdict();
        Feed::announce(&mut early, &method_2(f.now + ANNOUNCE_SECS - 1)).unwrap();
        assert!(refusal(&f, &early).contains("less than 7 days ahead"));
        let mut same = f.verdict();
        Feed::announce(
            &mut same,
            &MethodNext {
                version: 1,
                ..method_2(f.now + ANNOUNCE_SECS)
            },
        )
        .unwrap();
        assert!(refusal(&f, &same).contains("not later than method 1"));
        let mut claims = f.verdict();
        Feed::announce(&mut claims, &method_2(f.now + ANNOUNCE_SECS)).unwrap();
        f.append(&claims);
        let summary = f.feed().unwrap().summary(f.now);
        assert_eq!(summary.method_next, Some(method_2(f.now + ANNOUNCE_SECS)));
    }

    #[test]
    #[ignore = "this release drafts by method 1"]
    fn from_the_announced_time_every_entry_follows_the_new_method() {
        let f = Fixture::new("switch");
        let from = f.now + ANNOUNCE_SECS;
        let mut claims = f.verdict();
        Feed::announce(&mut claims, &method_2(from)).unwrap();
        f.append(&claims);
        assert!(
            refusal(&f, &issued(&f.verdict(), from - 1, 2))
                .contains("follows method 2, but method 1 applies")
        );
        assert!(
            refusal(&f, &issued(&f.verdict(), from, 1))
                .contains("follows method 1, but method 2 applies")
        );
        f.append(&issued(&f.verdict(), from, 2));
        let summary = f.feed().unwrap().summary(from);
        assert_eq!((summary.method, summary.method_next), (2, None));
        assert_eq!(summary.current[0].method, 2);
        assert_eq!(
            f.verdict()["sr_method"],
            2,
            "a draft follows the method in force"
        );
        let later = from + ANNOUNCE_SECS;
        let mut next = issued(&f.verdict(), from, 2);
        let unknown = MethodNext {
            version: METHOD + 1,
            ..method_2(later)
        };
        Feed::announce(&mut next, &unknown).unwrap();
        f.append(&next);
        let refused = f.feed().unwrap().retirement(&f.kid(1), "test", later);
        assert!(
            format!("{:#}", refused.err().unwrap()).contains(&format!(
                "method {} applies, and this build drafts by methods up to {METHOD}",
                METHOD + 1
            )),
            "a build drafts nothing once a method it does not know applies"
        );
    }

    #[test]
    fn a_correction_does_not_repeat_an_announcement() {
        let f = Fixture::new("announced-correction");
        let mut claims = f.verdict();
        Feed::announce(&mut claims, &method_2(f.now + ANNOUNCE_SECS)).unwrap();
        f.append(&claims);
        let correction = f
            .feed()
            .unwrap()
            .correction(
                1,
                Tier::Contraindicated,
                "wrong image",
                f.now + ANNOUNCE_SECS - 1,
            )
            .unwrap();
        assert!(correction["sr_scope"].get("method_next").is_none());
        f.append(&correction);
    }

    fn ended(successor: Option<&str>) -> Ended {
        Ended {
            reason: "the provider stopped serving the model directly".into(),
            successor: successor.map(Into::into),
        }
    }

    #[test]
    fn an_ended_host_keeps_a_signed_last_entry() {
        let f = Fixture::new("end");
        f.append(&f.verdict());
        let route = "cloud-api.near.ai/z-ai/glm-5.3-flash";
        let end = ended(Some(route));
        let claims = f.feed().unwrap().end(&f.sweep.host, &end, f.now).unwrap();
        assert_eq!(claims["sr_scope"]["ended"]["successor"], route);
        f.append(&claims);
        let current = &f.feed().unwrap().summary(f.now).current[0];
        assert_eq!((current.seq, current.status), (2, Tier::None));
        assert_eq!(current.ended.as_ref(), Some(&end));
        assert!(current.tls_keys.is_empty() && current.machines.is_empty());
        f.append(&f.verdict());
        let current = &f.feed().unwrap().summary(f.now).current[0];
        assert_eq!(
            (current.seq, current.ended.as_ref()),
            (3, None),
            "a new verdict replaces the end"
        );
    }

    #[test]
    fn an_end_needs_a_verdict_to_end_and_stays_as_signed() {
        let f = Fixture::new("end-refused");
        let host = f.sweep.host.clone();
        let refused =
            |feed: &Feed, claims: &Value| format!("{:#}", feed.write_draft(claims).err().unwrap());
        assert!(f.feed().unwrap().end(&host, &ended(None), f.now).is_err());
        f.append(&f.verdict());
        let feed = f.feed().unwrap();
        let blank = Ended {
            reason: " ".into(),
            successor: None,
        };
        assert!(feed.end(&host, &blank, f.now).is_err());
        assert!(feed.end(&host, &ended(Some(&host)), f.now).is_err());
        let mut rated = feed.end(&host, &ended(None), f.now).unwrap();
        rated["ear_status"] = "warning".into();
        assert!(refused(&feed, &rated).contains("status none"));

        f.append(&feed.end(&host, &ended(None), f.now).unwrap());
        let feed = f.feed().unwrap();
        let again = format!("{:#}", feed.end(&host, &ended(None), f.now).unwrap_err());
        assert!(again.contains("already ended"), "{again}");
        let mut correction = feed.correction(2, Tier::Warning, "resumed", f.now).unwrap();
        assert!(refused(&feed, &correction).contains("corrects nothing"));
        correction["sr_scope"]
            .as_object_mut()
            .unwrap()
            .remove("ended");
        assert!(refused(&feed, &correction).contains("is not corrected"));
    }

    #[test]
    fn either_key_signs_until_one_is_retired() {
        let f = Fixture::new("retire");
        let (a, b) = (f.kid(0), f.kid(1));
        f.append(&f.verdict());
        let feed = f.feed().unwrap();
        assert_eq!(
            feed.write_draft(&f.verdict()).unwrap().kid,
            a,
            "key A signs first"
        );
        let claims = feed.retirement(&a, "YubiKey A lost", f.now).unwrap();
        assert_eq!(
            feed.write_draft(&claims).unwrap().kid,
            b,
            "the other key retires A"
        );
        f.append(&claims);
        f.append(&f.verdict());

        let feed = f.feed().unwrap();
        let summary = feed.summary(f.now);
        assert_eq!(summary.entries, 3);
        assert_eq!(summary.current[0].seq, 3);
        let retired: Vec<_> = summary.keys.iter().map(|k| k.retired_by).collect();
        assert_eq!(retired, [Some(2), None]);
        let last = feed.retirement(&b, "last key", f.now).unwrap();
        let error = format!("{:#}", feed.write_draft(&last).err().unwrap());
        assert!(error.contains("no feed key left"), "{error}");
        assert!(
            feed.correction(2, Tier::None, "not a verdict", f.now)
                .is_err()
        );
    }

    #[test]
    fn a_retired_key_is_refused() {
        let f = Fixture::new("retired");
        let a = f.kid(0);
        let feed = f.feed().unwrap();
        let early = feed.write_draft(&f.verdict()).unwrap();
        assert_eq!(early.kid, a);
        f.append(&feed.retirement(&a, "rotated", f.now).unwrap());

        let feed = f.feed().unwrap();
        let claims = f.verdict();
        let header = b64_json(&Header {
            alg: ALG.into(),
            typ: "JWT".into(),
            kid: a.clone(),
            sr_sigs: Vec::new(),
        })
        .unwrap();
        let draft = f.dir.join("by-a.draft");
        std::fs::write(&draft, format!("{header}.{}", b64_json(&claims).unwrap())).unwrap();
        let sig = draft.with_extension("sig");
        f.signers[0].sign(&draft, &sig);
        let error = format!("{:#}", feed.seal(&draft, &sig).err().unwrap());
        assert!(error.contains("retired by entry 1"), "{error}");
    }

    #[test]
    fn a_key_cannot_retire_itself_or_a_stranger() {
        let f = Fixture::new("retire-self");
        let a = f.kid(0);
        let feed = f.feed().unwrap();
        let mut claims = feed.retirement(&a, "self", f.now).unwrap();
        let header = |kid: &str| {
            b64_json(&Header {
                alg: ALG.into(),
                typ: "JWT".into(),
                kid: kid.into(),
                sr_sigs: Vec::new(),
            })
            .unwrap()
        };
        let payload = b64_json(&claims).unwrap();
        let error = format!(
            "{:#}",
            feed.check_next(&header(&a), &payload, true).err().unwrap()
        );
        assert!(error.contains("cannot retire itself"), "{error}");
        claims["sr_feed"]["retires"]["kid"] = "stranger".into();
        let error = format!("{:#}", feed.write_draft(&claims).err().unwrap());
        assert!(error.contains("not one of the feed's keys"), "{error}");
        claims["sr_feed"]["retires"]["kid"] = f.kid(1).into();
        claims["ear_status"] = "affirming".into();
        let error = format!("{:#}", feed.write_draft(&claims).err().unwrap());
        assert!(error.contains("carries no verdict"), "{error}");
    }

    #[test]
    fn keys_are_distinct() {
        let key = Signer::new().key();
        assert!(Keys::new(vec![key.clone(), key]).is_err());
        assert!(Keys::new(Vec::new()).is_err());
    }

    #[test]
    fn signatures_are_low_s() {
        let f = Fixture::new("low-s");
        let path = f.append(&f.verdict());
        let jws = std::fs::read_to_string(&path).unwrap();
        let (header, payload, signature) = parts(&jws).unwrap();
        let sealed: [u8; 64] = URL_SAFE_NO_PAD
            .decode(signature.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(sealed[32..] <= HALF_N[..]);
        let mut twin = sealed;
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(N[i]) - i16::from(sealed[32 + i]) - borrow;
            borrow = i16::from(d < 0);
            twin[32 + i] = d.rem_euclid(256) as u8;
        }
        assert_eq!(low_s(twin), sealed);
        f.signers[0]
            .key()
            .verify(format!("{header}.{payload}").as_bytes(), &twin)
            .unwrap();
        let high = format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(twin));
        std::fs::write(&path, high).unwrap();
        let error = format!("{:#}", f.feed().err().unwrap());
        assert!(error.contains("low-S"), "{error}");
    }

    #[test]
    fn der_signatures_convert() {
        let mut der = vec![0x30, 0x45, 0x02, 0x21, 0x00];
        der.extend([0xaa; 32]);
        der.extend([0x02, 0x20]);
        der.extend([0x00; 1]);
        der.extend([0x01; 31]);
        let fixed = der_to_fixed(&der).unwrap();
        assert_eq!(fixed[..32], [0xaa; 32]);
        assert_eq!(fixed[32], 0);
        assert_eq!(fixed[33..], [0x01; 31]);
        assert!(der_to_fixed(&der[..10]).is_err());
        der.push(0);
        assert!(der_to_fixed(&der).is_err());
    }

    /// The fixture's P-256 keys and the given ML-DSA-65 keys, after a checkpoint on entry `seq`.
    fn quantum_keys(f: &Fixture, secrets: &[&pq::Secret], seq: u64) -> Keys {
        let sha256 = f
            .feed()
            .unwrap()
            .hashes()
            .get(seq as usize - 1)
            .cloned()
            .unwrap_or_else(|| "00".repeat(32));
        let publics = secrets.iter().map(|s| s.public().clone()).collect();
        Keys::with_pq(
            f.keys.p256.clone(),
            publics,
            Some(Checkpoint { seq, sha256 }),
        )
        .unwrap()
    }

    /// Drafts `claims`, signs the draft with each ML-DSA-65 key, then with the YubiKey, and seals it.
    fn append_signed(
        f: &Fixture,
        keys: &Keys,
        claims: &Value,
        secrets: &[&pq::Secret],
    ) -> Result<PathBuf> {
        let feed = Feed::open(&f.dir, keys.clone())?;
        let drafted = feed.write_draft(claims)?;
        for secret in secrets {
            cosign(&drafted.path, secret)?;
        }
        let sig = drafted.path.with_extension("sig");
        f.signer(&drafted.kid).sign(&drafted.path, &sig);
        feed.seal(&drafted.path, &sig)
    }

    fn error<T>(result: Result<T>) -> String {
        format!("{:#}", result.err().unwrap())
    }

    #[test]
    fn after_the_checkpoint_an_entry_needs_both_signatures() {
        let f = Fixture::new("pq-both");
        f.append(&f.verdict());
        let (one, two) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let keys = quantum_keys(&f, &[&one, &two], 1);
        let drafted = Feed::open(&f.dir, keys.clone())
            .unwrap()
            .write_draft(&f.verdict())
            .unwrap();
        assert_eq!(
            drafted.cosigners,
            [(
                pq::Alg::MlDsa,
                vec![one.public().kid.clone(), two.public().kid.clone()]
            )]
        );
        let unsigned = error(append_signed(&f, &keys, &f.verdict(), &[]));
        assert!(
            unsigned.contains("needs an ML-DSA-65 signature"),
            "{unsigned}"
        );
        append_signed(&f, &keys, &f.verdict(), &[&two]).unwrap();

        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let algs: Vec<_> = feed.summary(f.now).keys.iter().map(|k| k.alg).collect();
        assert_eq!(
            algs,
            [ALG, ALG, pq::Alg::MlDsa.name(), pq::Alg::MlDsa.name()]
        );
        assert_eq!(
            f.feed().unwrap().hashes(),
            feed.hashes(),
            "P-256 alone still reads it"
        );
        let mirrored = Feed::from_entries(
            (1..=2)
                .map(|seq| std::fs::read_to_string(feed.entry_file(seq).unwrap()).unwrap())
                .collect(),
            keys,
        );
        assert!(mirrored.is_ok());
    }

    #[test]
    fn an_unknown_or_wrong_ml_dsa_signature_is_refused() {
        let f = Fixture::new("pq-wrong");
        f.append(&f.verdict());
        let (one, stranger) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let keys = quantum_keys(&f, &[&one], 1);
        let unknown = error(append_signed(&f, &keys, &f.verdict(), &[&stranger]));
        assert!(unknown.contains("not one of the feed's keys"), "{unknown}");

        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let drafted = feed.write_draft(&f.verdict()).unwrap();
        cosign(&drafted.path, &one).unwrap();
        let signed = std::fs::read_to_string(&drafted.path).unwrap();
        let mut other = f.verdict();
        other["ear_status"] = "warning".into();
        let payload = b64_json(&other).unwrap();
        let header = signed.split('.').next().unwrap();
        std::fs::write(&drafted.path, format!("{header}.{payload}")).unwrap();
        let sig = drafted.path.with_extension("sig");
        f.signer(&drafted.kid).sign(&drafted.path, &sig);
        let moved = error(feed.seal(&drafted.path, &sig));
        assert!(moved.contains("does not verify"), "{moved}");
    }

    #[test]
    fn the_checkpoint_pins_its_entry() {
        let f = Fixture::new("pq-checkpoint");
        f.append(&f.verdict());
        let one = pq::Secret::generate(pq::Alg::MlDsa).unwrap();
        let mut keys = quantum_keys(&f, &[&one], 1);
        assert!(Feed::open(&f.dir, keys.clone()).is_ok());
        keys.checkpoint.as_mut().unwrap().sha256 = "ab".repeat(32);
        let error = format!("{:#}", Feed::open(&f.dir, keys).err().unwrap());
        assert!(error.contains("is not the checkpoint"), "{error}");
    }

    #[test]
    fn up_to_the_checkpoint_an_entry_carries_no_ml_dsa_signature() {
        let f = Fixture::new("pq-before");
        f.append(&f.verdict());
        let one = pq::Secret::generate(pq::Alg::MlDsa).unwrap();
        let keys = quantum_keys(&f, &[&one], 2);
        let signed = error(append_signed(&f, &keys, &f.verdict(), &[&one]));
        assert!(
            signed.contains("carries no post-quantum signature"),
            "{signed}"
        );
        let mut claims = f.verdict();
        Feed::drop_key(&mut claims, &one.public().kid, "early").unwrap();
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let dropped = format!("{:#}", feed.write_draft(&claims).err().unwrap());
        assert!(dropped.contains("drops no key"), "{dropped}");
    }

    #[test]
    fn the_feed_names_the_keys_it_was_given() {
        let f = Fixture::new("pq-kids");
        f.append(&f.verdict());
        let (one, yubikey) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let keys = quantum_keys(&f, &[&one], 1);
        let mut claims = f.verdict();
        Feed::add_key(&mut claims, yubikey.public(), "YubiKey C").unwrap();
        append_signed(&f, &keys, &claims, &[&one, &yubikey]).unwrap();
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let mut given = f.keys.kids();
        given.push(one.public().kid.clone());
        assert_eq!(feed.kids(), given);
        assert_eq!(feed.checkpoint().map(|c| c.seq), Some(1));
    }

    #[test]
    fn ml_dsa_keys_and_the_checkpoint_come_together() {
        let f = Fixture::new("pq-args");
        let one = pq::Secret::generate(pq::Alg::MlDsa).unwrap();
        let checkpoint: Checkpoint = format!("44:{}", "AB".repeat(32)).parse().unwrap();
        assert_eq!(
            (checkpoint.seq, checkpoint.sha256.as_str()),
            (44, "ab".repeat(32).as_str())
        );
        assert!("44:abc".parse::<Checkpoint>().is_err());
        assert!("abc".parse::<Checkpoint>().is_err());
        let p256 = f.keys.p256.clone();
        assert!(Keys::with_pq(p256.clone(), vec![one.public().clone()], None).is_err());
        assert!(Keys::with_pq(p256.clone(), Vec::new(), Some(checkpoint.clone())).is_err());
        let twice = vec![one.public().clone(), one.public().clone()];
        assert!(Keys::with_pq(p256, twice, Some(checkpoint)).is_err());
    }

    #[test]
    fn a_verdict_drops_an_ml_dsa_key_the_other_signs() {
        let f = Fixture::new("pq-drop");
        f.append(&f.verdict());
        let (one, two) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let keys = quantum_keys(&f, &[&one, &two], 1);
        let kid = one.public().kid.clone();
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let retirement = feed.retirement(&kid, "key file lost", f.now).unwrap();
        let entry = format!("{:#}", feed.write_draft(&retirement).err().unwrap());
        assert!(entry.contains("a verdict entry drops it"), "{entry}");

        let mut claims = f.verdict();
        Feed::drop_key(&mut claims, &kid, "key file lost").unwrap();
        let drafted = feed.write_draft(&claims).unwrap();
        assert_eq!(
            drafted.cosigners,
            [(pq::Alg::MlDsa, vec![two.public().kid.clone()])]
        );
        let offline = error(append_signed(&f, &keys, &claims, &[&one]));
        assert!(
            offline.contains("another of the feed's ML-DSA-65 keys signs it"),
            "{offline}"
        );
        cosign(&drafted.path, &two).unwrap();
        let (payload, mut header, _) = read_draft(&drafted.path).unwrap();
        header.sr_sigs.push(Cosignature {
            alg: pq::Alg::MlDsa.name().into(),
            kid: kid.clone(),
            sig: URL_SAFE_NO_PAD.encode(one.sign(&payload).unwrap()),
        });
        let planted = format!("{}.{payload}", b64_json(&header).unwrap());
        std::fs::write(&drafted.path, planted).unwrap();
        let sig = drafted.path.with_extension("sig");
        f.signer(&drafted.kid).sign(&drafted.path, &sig);
        let itself = format!("{:#}", feed.seal(&drafted.path, &sig).err().unwrap());
        assert!(itself.contains("cannot retire itself"), "{itself}");
        append_signed(&f, &keys, &claims, &[&two]).unwrap();

        let retired = error(append_signed(&f, &keys, &f.verdict(), &[&one]));
        assert!(retired.contains("retired by entry 2"), "{retired}");
        append_signed(&f, &keys, &f.verdict(), &[&two]).unwrap();
        assert_eq!(
            f.feed().unwrap().hashes().len(),
            3,
            "P-256 alone still reads it"
        );
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let mut last = f.verdict();
        Feed::drop_key(&mut last, &two.public().kid, "last key").unwrap();
        let error = format!("{:#}", feed.write_draft(&last).err().unwrap());
        assert!(error.contains("would leave no ML-DSA-65 key"), "{error}");
        let mut p256 = f.verdict();
        Feed::drop_key(&mut p256, &f.kid(1), "wrong way").unwrap();
        let error = format!("{:#}", feed.write_draft(&p256).err().unwrap());
        assert!(error.contains("its own entry retires it"), "{error}");
    }

    #[test]
    fn a_key_joins_by_an_entry_both_types_sign() {
        let f = Fixture::new("pq-add");
        f.append(&f.verdict());
        let (one, two) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let yubikey = pq::Secret::generate(pq::Alg::MlDsa).unwrap();
        let keys = quantum_keys(&f, &[&one, &two], 1);
        let mut claims = f.verdict();
        Feed::add_key(
            &mut claims,
            yubikey.public(),
            "YubiKey C replaces key file 1",
        )
        .unwrap();
        let drafted = Feed::open(&f.dir, keys.clone())
            .unwrap()
            .write_draft(&claims)
            .unwrap();
        assert_eq!(
            drafted.adding.as_deref(),
            Some(yubikey.public().kid.as_str())
        );

        let new_only = error(append_signed(&f, &keys, &claims, &[&yubikey]));
        assert!(new_only.contains("by one of the feed's keys"), "{new_only}");
        let old_only = error(append_signed(&f, &keys, &claims, &[&one]));
        assert!(old_only.contains("must sign it too"), "{old_only}");
        append_signed(&f, &keys, &claims, &[&one, &yubikey]).unwrap();

        append_signed(&f, &keys, &f.verdict(), &[&yubikey]).unwrap();
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let added: Vec<_> = feed
            .summary(f.now)
            .keys
            .iter()
            .map(|k| k.added_by)
            .collect();
        assert_eq!(added, [None, None, None, None, Some(2)]);
        let mut swap = f.verdict();
        let replacement = pq::Secret::generate(pq::Alg::MlDsa).unwrap();
        Feed::add_key(&mut swap, replacement.public(), "replaces key file 2").unwrap();
        Feed::drop_key(&mut swap, &two.public().kid, "replaced").unwrap();
        append_signed(&f, &keys, &swap, &[&yubikey, &replacement]).unwrap();
        assert_eq!(
            f.feed().unwrap().hashes().len(),
            4,
            "P-256 alone still reads it"
        );
        let dropped = error(append_signed(&f, &keys, &f.verdict(), &[&two]));
        assert!(dropped.contains("retired by entry 4"), "{dropped}");

        let mut again = f.verdict();
        Feed::add_key(&mut again, yubikey.public(), "twice").unwrap();
        let twice = error(append_signed(&f, &keys, &again, &[&yubikey]));
        assert!(twice.contains("already one of the feed's keys"), "{twice}");
    }

    #[test]
    fn no_key_is_added_at_or_before_the_checkpoint() {
        let f = Fixture::new("pq-add-early");
        f.append(&f.verdict());
        let (one, early) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let keys = quantum_keys(&f, &[&one], 2);
        let mut claims = f.verdict();
        Feed::add_key(&mut claims, early.public(), "too early").unwrap();
        let refused = error(append_signed(&f, &keys, &claims, &[&one, &early]));
        assert!(refused.contains("at or before the checkpoint"), "{refused}");
        let retirement = Feed::open(&f.dir, keys.clone())
            .unwrap()
            .retirement(&f.kid(1), "no verdict", f.now)
            .unwrap();
        let mut both = retirement.clone();
        both["sr_feed"]["adds"] = claims["sr_feed"]["adds"].clone();
        let feed = Feed::open(&f.dir, keys).unwrap();
        let error = format!("{:#}", feed.write_draft(&both).err().unwrap());
        assert!(error.contains("adds or drops no key"), "{error}");
    }

    /// A feed after checkpoint entry 1 with ML-DSA-65 keys `one` and `two`, and SLH-DSA key
    /// `hash` joined by entry 2.
    fn with_hash(name: &str) -> (Fixture, Keys, [pq::Secret; 3]) {
        let f = Fixture::new(name);
        f.append(&f.verdict());
        let (one, two) = (
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
            pq::Secret::generate(pq::Alg::MlDsa).unwrap(),
        );
        let hash = pq::Secret::generate(pq::Alg::SlhDsa).unwrap();
        let keys = quantum_keys(&f, &[&one, &two], 1);
        let mut claims = f.verdict();
        Feed::add_key(&mut claims, hash.public(), "hash-based signatures").unwrap();
        let unsigned = error(append_signed(&f, &keys, &claims, &[&one]));
        assert!(unsigned.contains("must sign it too"), "{unsigned}");
        append_signed(&f, &keys, &claims, &[&one, &hash]).unwrap();
        (f, keys, [one, two, hash])
    }

    #[test]
    fn an_slh_dsa_key_joins_and_is_then_required() {
        let (f, keys, [one, two, hash]) = with_hash("slh-join");
        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let drafted = feed.write_draft(&f.verdict()).unwrap();
        assert_eq!(
            drafted.cosigners,
            [
                (
                    pq::Alg::MlDsa,
                    vec![one.public().kid.clone(), two.public().kid.clone()]
                ),
                (pq::Alg::SlhDsa, vec![hash.public().kid.clone()]),
            ]
        );
        let lattice_only = error(append_signed(&f, &keys, &f.verdict(), &[&one]));
        assert!(
            lattice_only.contains("needs an SLH-DSA-SHA2-128s signature"),
            "{lattice_only}"
        );
        let hash_only = error(append_signed(&f, &keys, &f.verdict(), &[&hash]));
        assert!(
            hash_only.contains("needs an ML-DSA-65 signature"),
            "{hash_only}"
        );
        append_signed(&f, &keys, &f.verdict(), &[&two, &hash]).unwrap();

        let feed = Feed::open(&f.dir, keys.clone()).unwrap();
        let summary = feed.summary(f.now);
        let last = summary.keys.last().unwrap();
        assert_eq!(
            (last.alg, &last.kid, last.added_by),
            ("SLH-DSA-SHA2-128s", &hash.public().kid, Some(2))
        );
        let mut alone = f.verdict();
        Feed::drop_key(&mut alone, &hash.public().kid, "the only one").unwrap();
        let error = format!("{:#}", feed.write_draft(&alone).err().unwrap());
        assert!(
            error.contains("would leave no SLH-DSA-SHA2-128s key"),
            "{error}"
        );
        assert_eq!(
            f.feed().unwrap().hashes().len(),
            3,
            "P-256 alone still reads it"
        );
    }

    #[test]
    fn a_second_slh_dsa_key_drops_the_first() {
        let (f, keys, [one, _, hash]) = with_hash("slh-drop");
        let spare = pq::Secret::generate(pq::Alg::SlhDsa).unwrap();
        let mut claims = f.verdict();
        Feed::add_key(&mut claims, spare.public(), "a second hash-based key").unwrap();
        append_signed(&f, &keys, &claims, &[&one, &hash, &spare]).unwrap();
        let mut claims = f.verdict();
        Feed::drop_key(&mut claims, &hash.public().kid, "replaced").unwrap();
        let itself = error(append_signed(&f, &keys, &claims, &[&one, &hash]));
        assert!(
            itself.contains("another of the feed's SLH-DSA-SHA2-128s keys"),
            "{itself}"
        );
        append_signed(&f, &keys, &claims, &[&one, &spare]).unwrap();
        let dropped = error(append_signed(&f, &keys, &f.verdict(), &[&one, &hash]));
        assert!(dropped.contains("retired by entry 4"), "{dropped}");
        append_signed(&f, &keys, &f.verdict(), &[&one, &spare]).unwrap();
        assert_eq!(
            f.feed().unwrap().hashes().len(),
            5,
            "P-256 alone still reads it"
        );
    }

    #[test]
    fn a_signature_names_its_keys_type() {
        let (f, keys, [one, _, hash]) = with_hash("slh-type");
        let feed = Feed::open(&f.dir, keys).unwrap();
        let drafted = feed.write_draft(&f.verdict()).unwrap();
        cosign(&drafted.path, &one).unwrap();
        let (payload, mut header, _) = read_draft(&drafted.path).unwrap();
        header.sr_sigs.push(Cosignature {
            alg: pq::Alg::MlDsa.name().into(),
            kid: hash.public().kid.clone(),
            sig: URL_SAFE_NO_PAD.encode(one.sign(&payload).unwrap()),
        });
        let planted = format!("{}.{payload}", b64_json(&header).unwrap());
        std::fs::write(&drafted.path, planted).unwrap();
        let sig = drafted.path.with_extension("sig");
        f.signer(&drafted.kid).sign(&drafted.path, &sig);
        let error = format!("{:#}", feed.seal(&drafted.path, &sig).err().unwrap());
        assert!(
            error.contains("is an SLH-DSA-SHA2-128s key, but its signature says ML-DSA-65"),
            "{error}"
        );
    }

    #[test]
    fn an_slh_dsa_key_joins_by_an_entry_only() {
        let f = Fixture::new("slh-given");
        let hash = pq::Secret::generate(pq::Alg::SlhDsa).unwrap();
        let checkpoint = Checkpoint {
            seq: 1,
            sha256: "00".repeat(32),
        };
        let given = Keys::with_pq(
            f.keys.p256.clone(),
            vec![hash.public().clone()],
            Some(checkpoint),
        );
        let error = format!("{:#}", given.err().unwrap());
        assert!(error.contains("join through its entries"), "{error}");
    }
}
