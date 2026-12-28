//! The signed feed's second mirror on NEAR, which also requires a post-quantum signature.
//!
//! It holds the same chain as the first mirror. Up to a checkpoint, the last entry signed by P-256
//! alone and pinned by its SHA-256, an entry needs one feed key's ES256 signature (low-S) from a key
//! not retired. Every later entry also needs, in its header's `sr_sigs`, an ML-DSA-65 signature by
//! one of the feed's ML-DSA-65 keys not dropped, over a fixed prefix and the payload, and once the
//! feed holds an SLH-DSA-SHA2-128s key, an SLH-DSA signature too. A verdict may add a post-quantum
//! key, which signs it too, or drop one, which does not; a retirement entry retires a P-256 key.
//! Each entry's sequence number is the head's plus one and its `prev` the SHA-256 of the head's
//! compact JWS. The contract account's keys are deleted after initialisation, so these rules cannot
//! change.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use near_sdk::serde::Deserialize;
use near_sdk::serde::de::DeserializeOwned;
use near_sdk::serde_json::{self, Value, json};
use near_sdk::store::{IterableMap, LookupMap, Vector};
use near_sdk::{BorshStorageKey, PanicOnDefault, Promise, env, near, require};
use slh_dsa::Sha2_128s;

const PROFILE: &str = "tag:ietf.org,2026:rats/ear#04";
const ALG: &str = "ES256";
const MLDSA: &str = "ML-DSA-65";
const SLHDSA: &str = "SLH-DSA-SHA2-128s";
/// Separates this use of an ML-DSA-65 key from any other: `ml_dsa_verify` takes no context string.
const MLDSA_PREFIX: &[u8] = b"sealed-review/feed/ML-DSA-65\n";
const SLHDSA_PREFIX: &[u8] = b"sealed-review/feed/SLH-DSA-SHA2-128s\n";
const TIERS: [&str; 4] = ["affirming", "warning", "none", "contraindicated"];
const PAGE: u64 = 20;
const EVENT_STANDARD: &str = "sealed-review-mirror";
const EVENT_VERSION: &str = "2.0.0";
/// Feed keys of each type the contract may be created with.
const MAX_KEYS: usize = 4;
/// Post-quantum keys of each type the feed may ever hold, given and added.
const MAX_PQ: usize = 8;
/// DER SubjectPublicKeyInfo prefix of an uncompressed P-256 public key.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// DER SubjectPublicKeyInfo prefix of an ML-DSA-65 public key (OID id-ml-dsa-65, FIPS 204).
const SPKI_MLDSA: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// DER SubjectPublicKeyInfo prefix of an SLH-DSA-SHA2-128s public key (OID id-slh-dsa-sha2-128s, FIPS 205).
const SPKI_SLHDSA: [u8; 18] = [
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03,
    0x21, 0x00,
];
const MLDSA_PUBLIC: usize = 1952;
const MLDSA_SIGNATURE: usize = 3309;

#[near(serializers = [borsh])]
#[derive(BorshStorageKey)]
enum Prefix {
    Entries,
    Hosts,
    PqKeys,
}

/// A post-quantum signature type: ML-DSA-65, required after the checkpoint, and SLH-DSA-SHA2-128s,
/// required once the feed holds a key of it.
#[near(serializers = [borsh])]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alg {
    MlDsa,
    SlhDsa,
}

impl Alg {
    fn of(name: &str) -> Option<Self> {
        match name {
            MLDSA => Some(Self::MlDsa),
            SLHDSA => Some(Self::SlhDsa),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::MlDsa => MLDSA,
            Self::SlhDsa => SLHDSA,
        }
    }

    fn spki(self) -> &'static [u8] {
        match self {
            Self::MlDsa => &SPKI_MLDSA,
            Self::SlhDsa => &SPKI_SLHDSA,
        }
    }

    fn public_len(self) -> usize {
        match self {
            Self::MlDsa => MLDSA_PUBLIC,
            Self::SlhDsa => 32,
        }
    }

    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa => MLDSA_SIGNATURE,
            Self::SlhDsa => 7856,
        }
    }

    /// Whether `signature` by `key` verifies over the type's prefix and `payload`.
    fn verify(self, signature: &[u8], payload: &str, key: &[u8]) -> bool {
        match self {
            Self::MlDsa => {
                let message = [MLDSA_PREFIX, payload.as_bytes()].concat();
                match (signature.try_into(), key.try_into()) {
                    (Ok(signature), Ok(key)) => env::ml_dsa_verify(signature, &message, key),
                    _ => false,
                }
            }
            Self::SlhDsa => {
                let message = [SLHDSA_PREFIX, payload.as_bytes()].concat();
                match (
                    slh_dsa::VerifyingKey::<Sha2_128s>::try_from(key),
                    slh_dsa::Signature::<Sha2_128s>::try_from(signature),
                ) {
                    (Ok(key), Ok(signature)) => key
                        .try_verify_with_context(&message, &[], &signature)
                        .is_ok(),
                    _ => false,
                }
            }
        }
    }
}

/// A host's latest verdict, as the feed's own summary computes it.
#[near(serializers = [borsh, json])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Latest {
    pub seq: u64,
    pub status: String,
    pub exp: u64,
    pub corrected_by: Option<u64>,
}

#[near(serializers = [json])]
#[derive(Debug, PartialEq, Eq)]
pub struct Current {
    pub host: String,
    pub latest: Latest,
}

/// An entry by its sequence number and the SHA-256 (hex) of its compact JWS: the head, or the
/// checkpoint.
#[near(serializers = [borsh, json])]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub seq: u64,
    pub sha256: String,
}

#[near(serializers = [json])]
#[derive(Debug, PartialEq, Eq)]
pub struct FeedKey {
    pub alg: String,
    pub kid: String,
    /// Hex: the compressed SEC1 point of a P-256 key, the raw public key of a post-quantum one.
    pub public_key: String,
    pub added_by: Option<u64>,
    pub retired_by: Option<u64>,
}

#[near(serializers = [borsh])]
struct Pinned {
    key: [u8; 33],
    kid: String,
    retired_by: Option<u64>,
}

/// A post-quantum key's state; its public key is kept apart and read only to verify.
#[near(serializers = [borsh])]
struct PqKey {
    alg: Alg,
    kid: String,
    added_by: Option<u64>,
    retired_by: Option<u64>,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Header {
    alg: String,
    kid: String,
    #[serde(default)]
    sr_sigs: Vec<Cosignature>,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Cosignature {
    alg: String,
    kid: String,
    sig: String,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Claims {
    eat_profile: String,
    iat: u64,
    exp: Option<u64>,
    ear_status: Option<String>,
    #[serde(default)]
    submods: serde_json::Map<String, Value>,
    sr_feed: Link,
    sr_scope: Option<Scope>,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Link {
    seq: u64,
    prev: Option<String>,
    corrects: Option<Correction>,
    retires: Option<Retirement>,
    adds: Option<Addition>,
    drops: Option<Retirement>,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Retirement {
    kid: String,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Addition {
    alg: String,
    kid: String,
    /// The DER SubjectPublicKeyInfo, base64url.
    key: String,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Correction {
    seq: u64,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct Scope {
    host: String,
}

#[derive(Deserialize)]
#[serde(crate = "near_sdk::serde")]
struct HostOnly {
    sr_scope: Scope,
}

/// A post-quantum key given or added: its type, raw public key and key id.
struct Added {
    alg: Alg,
    raw: Vec<u8>,
    kid: String,
}

#[near(contract_state)]
#[derive(PanicOnDefault)]
pub struct Mirror {
    keys: Vec<Pinned>,
    pq: Vec<PqKey>,
    pq_keys: LookupMap<String, Vec<u8>>,
    checkpoint: Head,
    head: Option<String>,
    entries: Vector<String>,
    hosts: IterableMap<String, Latest>,
}

fn fail(message: &str) -> ! {
    env::panic_str(message)
}

fn decode<T: DeserializeOwned>(part: &str, what: &str) -> T {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .unwrap_or_else(|_| fail(&format!("{what} is not base64url")));
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| fail(&format!("{what} is not the expected JSON")))
}

fn der(pem: &str) -> Vec<u8> {
    require!(
        pem.contains("-----BEGIN PUBLIC KEY-----"),
        "not a PEM public key"
    );
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----"))
        .collect();
    STANDARD
        .decode(body)
        .unwrap_or_else(|_| fail("PEM body is not base64"))
}

/// The compressed point and RFC 7638 thumbprint of a PEM P-256 public key, as the watcher names it.
fn parse_key(pem: &str) -> ([u8; 33], String) {
    let der = der(pem);
    let point = der
        .strip_prefix(SPKI_P256.as_slice())
        .filter(|p| p.len() == 65 && p[0] == 0x04)
        .unwrap_or_else(|| fail("not an uncompressed P-256 public key"));
    let (x, y) = point[1..].split_at(32);
    let jwk = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        URL_SAFE_NO_PAD.encode(x),
        URL_SAFE_NO_PAD.encode(y)
    );
    let mut key = [0u8; 33];
    key[0] = 0x02 | (y[31] & 1);
    key[1..].copy_from_slice(x);
    (
        key,
        URL_SAFE_NO_PAD.encode(env::sha256_array(jwk.as_bytes())),
    )
}

/// A post-quantum key of type `alg` from its DER SubjectPublicKeyInfo, named by that DER's SHA-256
/// as the watcher names it.
fn parse_pq(alg: Alg, der: &[u8]) -> Added {
    let raw = der
        .strip_prefix(alg.spki())
        .filter(|raw| raw.len() == alg.public_len())
        .unwrap_or_else(|| fail(&format!("not an {} public key", alg.name())));
    Added {
        alg,
        raw: raw.to_vec(),
        kid: URL_SAFE_NO_PAD.encode(env::sha256_array(der)),
    }
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn payload(jws: &str) -> &str {
    jws.split('.')
        .nth(1)
        .unwrap_or_else(|| fail("not a compact JWS"))
}

#[near]
impl Mirror {
    /// Called once, by the contract account itself, in the deployment transaction.
    #[init]
    #[private]
    pub fn new(public_keys: Vec<String>, mldsa_keys: Vec<String>, checkpoint: Head) -> Self {
        require!(
            (1..=MAX_KEYS).contains(&public_keys.len()),
            format!("give one to {MAX_KEYS} P-256 feed keys")
        );
        require!(
            (1..=MAX_KEYS).contains(&mldsa_keys.len()),
            format!("give one to {MAX_KEYS} ML-DSA-65 feed keys")
        );
        require!(
            checkpoint.seq > 0 && is_sha256_hex(&checkpoint.sha256),
            "the checkpoint is a sequence number and a SHA-256 in lowercase hex"
        );
        let keys: Vec<Pinned> = public_keys
            .iter()
            .map(|pem| {
                let (key, kid) = parse_key(pem);
                Pinned {
                    key,
                    kid,
                    retired_by: None,
                }
            })
            .collect();
        let given: Vec<Added> = mldsa_keys
            .iter()
            .map(|pem| parse_pq(Alg::MlDsa, &der(pem)))
            .collect();
        let kids: Vec<&str> = keys
            .iter()
            .map(|k| k.kid.as_str())
            .chain(given.iter().map(|k| k.kid.as_str()))
            .collect();
        let distinct = kids.iter().enumerate().all(|(i, k)| !kids[..i].contains(k));
        require!(distinct, "a feed key is given twice");
        let pq = given
            .iter()
            .map(|k| PqKey {
                alg: k.alg,
                kid: k.kid.clone(),
                added_by: None,
                retired_by: None,
            })
            .collect();
        let mut stored = LookupMap::new(Prefix::PqKeys);
        for Added { raw, kid, .. } in given {
            stored.insert(kid, raw);
        }
        Self {
            keys,
            pq,
            pq_keys: stored,
            checkpoint,
            head: None,
            entries: Vector::new(Prefix::Entries),
            hosts: IterableMap::new(Prefix::Hosts),
        }
    }

    /// Keeps the next entry; the attached deposit pays for its storage and the rest is refunded.
    #[payable]
    pub fn append(&mut self, jws: String) -> u64 {
        let before = env::storage_usage();
        let seq = self.accept(&jws);
        self.entries.flush();
        self.hosts.flush();
        self.pq_keys.flush();
        env::state_write(self);
        let used = env::storage_usage().saturating_sub(before);
        let cost = env::storage_byte_cost().saturating_mul(u128::from(used));
        let attached = env::attached_deposit();
        require!(
            attached >= cost,
            format!(
                "attach at least {} yoctoNEAR for storage",
                cost.as_yoctonear()
            )
        );
        let refund = attached.saturating_sub(cost);
        if !refund.is_zero() {
            Promise::new(env::predecessor_account_id())
                .transfer(refund)
                .detach();
        }
        seq
    }

    pub fn head(&self) -> Option<Head> {
        self.head.as_ref().map(|sha256| Head {
            seq: u64::from(self.entries.len()),
            sha256: sha256.clone(),
        })
    }

    /// The last entry signed by P-256 alone, which anyone can compare with the first mirror.
    pub fn checkpoint(&self) -> Head {
        self.checkpoint.clone()
    }

    pub fn entry(&self, seq: u64) -> Option<String> {
        let index = u32::try_from(seq.checked_sub(1)?).ok()?;
        self.entries.get(index).cloned()
    }

    /// Up to 20 entries from sequence number `from`.
    pub fn entries(&self, from: u64, limit: u64) -> Vec<String> {
        let skip = usize::try_from(from.saturating_sub(1)).unwrap_or(usize::MAX);
        let take = usize::try_from(limit.min(PAGE)).unwrap_or(0);
        self.entries.iter().skip(skip).take(take).cloned().collect()
    }

    pub fn latest(&self, host: String) -> Option<Latest> {
        self.hosts.get(&host).cloned()
    }

    pub fn hosts(&self) -> Vec<Current> {
        self.hosts
            .iter()
            .map(|(host, latest)| Current {
                host: host.clone(),
                latest: latest.clone(),
            })
            .collect()
    }

    /// The P-256 keys, then the post-quantum keys in the order they joined.
    pub fn feed_keys(&self) -> Vec<FeedKey> {
        let p256 = self.keys.iter().map(|k| FeedKey {
            alg: ALG.into(),
            kid: k.kid.clone(),
            public_key: hex::encode(k.key),
            added_by: None,
            retired_by: k.retired_by,
        });
        let pq = self.pq.iter().map(|k| FeedKey {
            alg: k.alg.name().into(),
            kid: k.kid.clone(),
            public_key: self
                .pq_keys
                .get(&k.kid)
                .map(hex::encode)
                .unwrap_or_default(),
            added_by: k.added_by,
            retired_by: k.retired_by,
        });
        p256.chain(pq).collect()
    }
}

impl Mirror {
    fn accept(&mut self, jws: &str) -> u64 {
        let (input, signature) = jws
            .rsplit_once('.')
            .unwrap_or_else(|| fail("not a compact JWS"));
        let (header, payload) = input
            .split_once('.')
            .filter(|(_, p)| !p.contains('.'))
            .unwrap_or_else(|| fail("not a compact JWS"));
        let header: Header = decode(header, "header");
        require!(header.alg == ALG, "algorithm is not ES256");
        let signer = self
            .keys
            .iter()
            .position(|k| k.kid == header.kid)
            .unwrap_or_else(|| fail("signed by another key"));
        require!(
            self.keys[signer].retired_by.is_none(),
            "signed by a retired key"
        );
        let signature: [u8; 64] = URL_SAFE_NO_PAD
            .decode(signature)
            .ok()
            .and_then(|s| s.try_into().ok())
            .unwrap_or_else(|| fail("signature is not 64 bytes of base64url"));
        require!(
            env::p256_signature_is_low_s(&signature),
            "signature is not low-S"
        );
        require!(
            env::p256_verify(
                &signature,
                &env::sha256_array(input.as_bytes()),
                &self.keys[signer].key
            ),
            "signature does not verify"
        );

        let mut claims: Claims = decode(payload, "claims");
        require!(claims.eat_profile == PROFILE, "unknown profile");
        let seq = u64::from(self.entries.len()) + 1;
        require!(
            claims.sr_feed.seq == seq && claims.sr_feed.prev == self.head,
            "entry does not follow the head"
        );
        let sha256 = hex::encode(env::sha256_array(jws.as_bytes()));
        let (added, dropped) = if seq <= self.checkpoint.seq {
            require!(
                header.sr_sigs.is_empty()
                    && claims.sr_feed.adds.is_none()
                    && claims.sr_feed.drops.is_none(),
                "an entry up to the checkpoint carries no post-quantum signature and adds or drops no key"
            );
            require!(
                seq < self.checkpoint.seq || sha256 == self.checkpoint.sha256,
                "entry is not the checkpoint"
            );
            (None, None)
        } else {
            self.cosigned(&header.sr_sigs, payload, &mut claims.sr_feed)
        };
        let (name, mut data) = match claims.sr_feed.retires.take() {
            Some(r) => {
                require!(
                    added.is_none() && dropped.is_none(),
                    "a retirement carries no verdict and adds or drops no key"
                );
                self.retire(&claims, &r.kid, signer, seq, &sha256)
            }
            None => self.record(claims, seq, &sha256),
        };
        if let Some(index) = dropped {
            self.pq[index].retired_by = Some(seq);
            data["drops"] = self.pq[index].kid.clone().into();
        }
        if let Some(Added { alg, raw, kid }) = added {
            data["adds"] = kid.clone().into();
            self.pq_keys.insert(kid.clone(), raw);
            self.pq.push(PqKey {
                alg,
                kid,
                added_by: Some(seq),
                retired_by: None,
            });
        }
        env::log_str(&format!(
            "EVENT_JSON:{}",
            json!({
                "standard": EVENT_STANDARD,
                "version": EVENT_VERSION,
                "event": name,
                "data": [data],
            })
        ));
        self.entries.push(jws.to_owned());
        self.head = Some(sha256);
        seq
    }

    /// After the checkpoint: checks the entry's post-quantum signatures, and returns the key it adds
    /// and the index of the key it drops.
    fn cosigned(
        &self,
        sigs: &[Cosignature],
        payload: &str,
        link: &mut Link,
    ) -> (Option<Added>, Option<usize>) {
        let added = link.adds.take().map(|a| self.addition(&a));
        let cosigners = self.cosigners(sigs, payload, added.as_ref());
        let dropped = link
            .drops
            .take()
            .map(|d| self.droppable(&d.kid, &cosigners));
        (added, dropped)
    }

    /// A post-quantum key not yet the feed's, named by its own key id.
    fn addition(&self, adds: &Addition) -> Added {
        let alg = Alg::of(&adds.alg)
            .unwrap_or_else(|| fail("only ML-DSA-65 and SLH-DSA-SHA2-128s keys are added"));
        require!(
            self.pq.iter().filter(|k| k.alg == alg).count() < MAX_PQ,
            format!("the feed has held {MAX_PQ} {} keys", alg.name())
        );
        let der = URL_SAFE_NO_PAD
            .decode(&adds.key)
            .unwrap_or_else(|_| fail("the added key is not base64url"));
        let added = parse_pq(alg, &der);
        require!(
            added.kid == adds.kid,
            "the added key is not the key id it names"
        );
        let known = self.keys.iter().any(|k| k.kid == added.kid)
            || self.pq.iter().any(|k| k.kid == added.kid);
        require!(!known, "the added key is already one of the feed's keys");
        added
    }

    /// Whether the feed holds a key of `alg` not dropped, so every entry needs its signature.
    fn requires(&self, alg: Alg) -> bool {
        alg == Alg::MlDsa
            || self
                .pq
                .iter()
                .any(|k| k.alg == alg && k.retired_by.is_none())
    }

    /// The feed's post-quantum keys that signed the entry, at least one of each type required; a key
    /// the entry adds signs it too, and does not count.
    fn cosigners(
        &self,
        sigs: &[Cosignature],
        payload: &str,
        adding: Option<&Added>,
    ) -> Vec<String> {
        let mut kids: Vec<String> = Vec::with_capacity(sigs.len());
        let mut signed = [false; 2];
        let mut by_added = false;
        for cosig in sigs {
            let alg = Alg::of(&cosig.alg).unwrap_or_else(|| {
                fail("a header signature is neither ML-DSA-65 nor SLH-DSA-SHA2-128s")
            });
            let signature = URL_SAFE_NO_PAD
                .decode(&cosig.sig)
                .ok()
                .filter(|s| s.len() == alg.signature_len())
                .unwrap_or_else(|| {
                    fail(&format!(
                        "an {} signature is not {} bytes of base64url",
                        alg.name(),
                        alg.signature_len()
                    ))
                });
            let key = match adding.filter(|a| a.kid == cosig.kid) {
                Some(added) => {
                    require!(!by_added, "a key signs twice");
                    require!(added.alg == alg, "the added key signs with its own type");
                    by_added = true;
                    &added.raw
                }
                None => {
                    let state = self
                        .pq
                        .iter()
                        .find(|k| k.kid == cosig.kid && k.alg == alg)
                        .unwrap_or_else(|| {
                            fail(&format!("{} signature by another key", alg.name()))
                        });
                    require!(
                        state.retired_by.is_none(),
                        format!("{} signature by a dropped key", alg.name())
                    );
                    require!(!kids.contains(&cosig.kid), "a key signs twice");
                    kids.push(cosig.kid.clone());
                    signed[alg as usize] = true;
                    self.pq_keys
                        .get(&cosig.kid)
                        .unwrap_or_else(|| fail("a post-quantum key is missing"))
                }
            };
            require!(
                alg.verify(&signature, payload, key),
                format!("{} signature does not verify", alg.name())
            );
        }
        for alg in [Alg::MlDsa, Alg::SlhDsa] {
            require!(
                signed[alg as usize] || !self.requires(alg),
                format!(
                    "an entry after the checkpoint needs an {} signature by one of the feed's keys",
                    alg.name()
                )
            );
        }
        require!(
            adding.is_none() || by_added,
            "the key an entry adds signs it too"
        );
        kids
    }

    /// The index of the post-quantum key a verdict drops: one not dropped yet that did not sign the
    /// entry, so a key that did remains.
    fn droppable(&self, kid: &str, cosigners: &[String]) -> usize {
        require!(
            !self.keys.iter().any(|k| k.kid == kid),
            "a P-256 key is retired by its own entry, not dropped"
        );
        let index = self
            .pq
            .iter()
            .position(|k| k.kid == kid)
            .unwrap_or_else(|| fail("drops a key the feed does not have"));
        require!(
            !cosigners.iter().any(|c| c == kid),
            "a key cannot drop itself"
        );
        require!(
            self.pq[index].retired_by.is_none(),
            "the key is already dropped"
        );
        index
    }

    /// A verdict, or a correction of an earlier one.
    fn record(&mut self, claims: Claims, seq: u64, sha256: &str) -> (&'static str, Value) {
        let (Some(status), Some(exp), Some(scope)) =
            (claims.ear_status, claims.exp, claims.sr_scope)
        else {
            fail("a verdict needs exp, ear_status and sr_scope")
        };
        require!(TIERS.contains(&status.as_str()), "unknown status");
        let host = scope.host;
        match &claims.sr_feed.corrects {
            Some(c) => self.correct(c.seq, seq, &host, &status),
            None => {
                require!(claims.iat <= exp, "entry expires before it is issued");
                self.hosts.insert(
                    host.clone(),
                    Latest {
                        seq,
                        status: status.clone(),
                        exp,
                        corrected_by: None,
                    },
                );
            }
        }
        let data = json!({
            "seq": seq,
            "sha256": sha256,
            "host": host,
            "status": status,
            "corrects": claims.sr_feed.corrects.map(|c| c.seq),
        });
        ("append", data)
    }

    /// Another P-256 feed key, not yet retired, signs the entry that retires `kid`; so one key always remains.
    fn retire(
        &mut self,
        claims: &Claims,
        kid: &str,
        signer: usize,
        seq: u64,
        sha256: &str,
    ) -> (&'static str, Value) {
        require!(
            claims.exp.is_none()
                && claims.ear_status.is_none()
                && claims.sr_scope.is_none()
                && claims.submods.is_empty()
                && claims.sr_feed.corrects.is_none(),
            "a retirement carries no verdict and adds or drops no key"
        );
        require!(
            !self.pq.iter().any(|k| k.kid == kid),
            "a post-quantum key is dropped by a verdict entry, not retired"
        );
        let target = self
            .keys
            .iter()
            .position(|k| k.kid == kid)
            .unwrap_or_else(|| fail("retires a key the feed does not have"));
        require!(target != signer, "a key cannot retire itself");
        require!(
            self.keys[target].retired_by.is_none(),
            "the key is already retired"
        );
        self.keys[target].retired_by = Some(seq);
        let data = json!({ "seq": seq, "sha256": sha256, "kid": kid });
        ("retire", data)
    }

    /// A correction restates an earlier entry of the same host; it changes the host's verdict only
    /// if that entry is still the host's latest.
    fn correct(&mut self, target: u64, seq: u64, host: &str, status: &str) {
        require!(target < seq, "a correction must name an earlier entry");
        let stored = self
            .entry(target)
            .unwrap_or_else(|| fail("corrected entry is missing"));
        let original: HostOnly = decode(payload(&stored), "corrected entry");
        require!(
            original.sr_scope.host == host,
            "a correction must name an entry of the same host"
        );
        if let Some(latest) = self.hosts.get_mut(host)
            && latest.seq == target
        {
            latest.status = status.to_owned();
            latest.corrected_by = Some(seq);
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
    use near_sdk::test_utils::{VMContextBuilder, get_logs};
    use near_sdk::{AccountId, NearToken, testing_env};
    use ring::rand::{SecureRandom, SystemRandom};
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    use super::*;

    const HOST: &str = "model.example";
    /// Order of the P-256 group.
    const N: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63,
        0x25, 0x51,
    ];

    fn account(id: &str) -> AccountId {
        id.parse().unwrap()
    }

    fn call_from(predecessor: &str, deposit: NearToken) {
        testing_env!(
            VMContextBuilder::new()
                .current_account_id(account("mirror.testnet"))
                .predecessor_account_id(account(predecessor))
                .attached_deposit(deposit)
                .build()
        );
    }

    fn negate(s: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(N[i]) - i16::from(s[i]) - borrow;
            borrow = i16::from(d < 0);
            out[i] = d.rem_euclid(256) as u8;
        }
        out
    }

    fn pem(der: &[u8]) -> String {
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(der)
        )
    }

    fn encode(value: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).unwrap())
    }

    fn sha256_hex(text: &str) -> String {
        hex::encode(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()))
    }

    struct Signer {
        pair: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl Signer {
        fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self { pair, rng }
        }

        fn pem(&self) -> String {
            pem(&[SPKI_P256.as_slice(), self.pair.public_key().as_ref()].concat())
        }

        fn kid(&self) -> String {
            parse_key(&self.pem()).1
        }

        /// A compact JWS as `watcher seal` writes it, after `watcher pq sign` by each of `by`.
        fn jws(&self, claims: &Value, by: &[Cosigner]) -> String {
            let payload = encode(claims);
            let sigs: Vec<Value> = by
                .iter()
                .map(|c| json!({ "alg": c.alg.name(), "kid": c.kid(), "sig": c.sign(&payload) }))
                .collect();
            let mut header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid() });
            if !sigs.is_empty() {
                header["sr_sigs"] = sigs.into();
            }
            self.seal(&header, &payload, false)
        }

        /// Signs a header and payload, with `s` low or high as asked.
        fn seal(&self, header: &Value, payload: &str, high_s: bool) -> String {
            let input = format!("{}.{payload}", encode(header));
            let mut sig: [u8; 64] = self
                .pair
                .sign(&self.rng, input.as_bytes())
                .unwrap()
                .as_ref()
                .try_into()
                .unwrap();
            if env::p256_signature_is_low_s(&sig) == high_s {
                let s = negate(&sig[32..]);
                sig[32..].copy_from_slice(&s);
            }
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }

    /// A post-quantum key as `watcher pq keygen` makes it, from its seed: ML-DSA-65 takes the first
    /// 32 bytes, SLH-DSA-SHA2-128s all 48.
    #[derive(Clone, Copy)]
    struct Cosigner {
        alg: Alg,
        seed: [u8; 48],
    }

    impl Cosigner {
        fn with(alg: Alg) -> Self {
            let mut seed = [0u8; 48];
            SystemRandom::new().fill(&mut seed).unwrap();
            Self { alg, seed }
        }

        fn lattice() -> Self {
            Self::with(Alg::MlDsa)
        }

        fn hash() -> Self {
            Self::with(Alg::SlhDsa)
        }

        fn pair(&self) -> PqdsaKeyPair {
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.seed[..32]).unwrap()
        }

        fn slh(&self) -> slh_dsa::SigningKey<Sha2_128s> {
            let (sk_seed, rest) = self.seed.split_at(16);
            let (sk_prf, pk_seed) = rest.split_at(16);
            slh_dsa::SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed)
        }

        fn der(&self) -> Vec<u8> {
            let raw = match self.alg {
                Alg::MlDsa => self.pair().public_key().as_ref().to_vec(),
                Alg::SlhDsa => {
                    let slh = self.slh();
                    let key: &slh_dsa::VerifyingKey<Sha2_128s> = slh.as_ref();
                    key.to_vec()
                }
            };
            [self.alg.spki(), &raw].concat()
        }

        fn kid(&self) -> String {
            URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, &self.der()))
        }

        fn sign(&self, payload: &str) -> String {
            let sig = match self.alg {
                Alg::MlDsa => {
                    let mut sig = vec![0u8; MLDSA_SIGNATURE];
                    let message = [MLDSA_PREFIX, payload.as_bytes()].concat();
                    let len = self.pair().sign(&message, &mut sig).unwrap();
                    sig.truncate(len);
                    sig
                }
                Alg::SlhDsa => {
                    let message = [SLHDSA_PREFIX, payload.as_bytes()].concat();
                    self.slh()
                        .try_sign_with_context(&message, &[], None)
                        .unwrap()
                        .to_vec()
                }
            };
            URL_SAFE_NO_PAD.encode(sig)
        }
    }

    fn claims(seq: u64, prev: Option<&str>, host: &str, status: &str) -> Value {
        let mut link = json!({ "seq": seq });
        if let Some(prev) = prev {
            link["prev"] = prev.into();
        }
        json!({
            "eat_profile": PROFILE,
            "iat": 100,
            "exp": 200,
            "ear_status": status,
            "submods": {},
            "sr_feed": link,
            "sr_scope": { "host": host, "tries": 5, "machines": 1 },
        })
    }

    /// `count` verdicts signed by `signer` alone, chained from entry 1.
    fn chain(signer: &Signer, count: u64) -> Vec<String> {
        let mut prev: Option<String> = None;
        (1..=count)
            .map(|seq| {
                let jws = signer.jws(&claims(seq, prev.as_deref(), HOST, "warning"), &[]);
                prev = Some(sha256_hex(&jws));
                jws
            })
            .collect()
    }

    /// P-256 keys A, which signs, and B, kept offline; ML-DSA-65 keys one and two; and entry 1,
    /// the checkpoint, appended.
    struct Fixture {
        signer: Signer,
        backup: Signer,
        one: Cosigner,
        two: Cosigner,
        mirror: Mirror,
    }

    impl Fixture {
        fn new() -> Self {
            call_from("mirror.testnet", NearToken::from_near(0));
            let (signer, backup) = (Signer::new(), Signer::new());
            let (one, two) = (Cosigner::lattice(), Cosigner::lattice());
            let first = chain(&signer, 1).remove(0);
            let checkpoint = Head {
                seq: 1,
                sha256: sha256_hex(&first),
            };
            let mut mirror = Mirror::new(
                vec![signer.pem(), backup.pem()],
                vec![pem(&one.der()), pem(&two.der())],
                checkpoint,
            );
            call_from("relay.testnet", NearToken::from_near(1));
            assert_eq!(mirror.append(first), 1);
            Self {
                signer,
                backup,
                one,
                two,
                mirror,
            }
        }

        fn next(&self, host: &str, status: &str) -> Value {
            let head = self.mirror.head();
            let seq = head.as_ref().map_or(1, |h| h.seq + 1);
            claims(seq, head.as_ref().map(|h| h.sha256.as_str()), host, status)
        }

        /// An entry retiring `kid`, next after the head.
        fn retirement(&self, kid: &str) -> Value {
            let mut claims = self.next(HOST, "none");
            for field in ["exp", "ear_status", "submods", "sr_scope"] {
                claims.as_object_mut().unwrap().remove(field);
            }
            claims["sr_feed"]["retires"] = json!({ "kid": kid, "reason": "YubiKey lost" });
            claims
        }

        /// The next verdict, adding `key` or dropping `kid`.
        fn change(&self, adds: Option<&Cosigner>, drops: Option<&str>) -> Value {
            let mut claims = self.next(HOST, "affirming");
            if let Some(key) = adds {
                claims["sr_feed"]["adds"] = json!({
                    "alg": key.alg.name(),
                    "kid": key.kid(),
                    "key": URL_SAFE_NO_PAD.encode(key.der()),
                    "reason": "YubiKey C",
                });
            }
            if let Some(kid) = drops {
                claims["sr_feed"]["drops"] = json!({ "kid": kid, "reason": "replaced" });
            }
            claims
        }

        fn submit(&mut self, jws: String) -> u64 {
            call_from("relay.testnet", NearToken::from_near(1));
            self.mirror.append(jws)
        }

        /// Signed by key A and by each of `by`.
        fn append(&mut self, claims: &Value, by: &[Cosigner]) -> u64 {
            let jws = self.signer.jws(claims, by);
            self.submit(jws)
        }
    }

    #[test]
    fn entries_chain_after_the_checkpoint() {
        let mut f = Fixture::new();
        assert_eq!(f.mirror.checkpoint().seq, 1);
        let next = f.next("other.example", "affirming");
        assert_eq!(f.append(&next, &[f.one]), 2);
        let next = f.next(HOST, "none");
        assert_eq!(f.append(&next, &[f.two, f.one]), 3);
        let third = f.mirror.entry(3).unwrap();
        assert_eq!(f.mirror.head().unwrap().sha256, sha256_hex(&third));
        assert_eq!(f.mirror.entries(2, 50).len(), 2);
        assert_eq!(
            f.mirror.latest(HOST.into()),
            Some(Latest {
                seq: 3,
                status: "none".into(),
                exp: 200,
                corrected_by: None
            })
        );
        assert_eq!(f.mirror.hosts().len(), 2);
        assert!(get_logs()[0].contains(r#""version":"2.0.0""#));
    }

    #[test]
    #[should_panic(expected = "needs an ML-DSA-65 signature by one of the feed's keys")]
    fn after_the_checkpoint_es256_alone_is_refused() {
        let mut f = Fixture::new();
        f.append(&f.next(HOST, "affirming"), &[]);
    }

    #[test]
    fn up_to_the_checkpoint_es256_alone_suffices() {
        call_from("mirror.testnet", NearToken::from_near(0));
        let (signer, one) = (Signer::new(), Cosigner::lattice());
        let history = chain(&signer, 3);
        let checkpoint = Head {
            seq: 3,
            sha256: sha256_hex(&history[2]),
        };
        let mut mirror = Mirror::new(vec![signer.pem()], vec![pem(&one.der())], checkpoint);
        for (i, jws) in history.into_iter().enumerate() {
            call_from("relay.testnet", NearToken::from_near(1));
            assert_eq!(mirror.append(jws), i as u64 + 1);
        }
        let head = mirror.head().unwrap();
        let next = claims(4, Some(&head.sha256), HOST, "affirming");
        call_from("relay.testnet", NearToken::from_near(1));
        assert_eq!(mirror.append(signer.jws(&next, &[one])), 4);
    }

    #[test]
    #[should_panic(expected = "entry is not the checkpoint")]
    fn another_entry_at_the_checkpoint_is_refused() {
        call_from("mirror.testnet", NearToken::from_near(0));
        let (signer, one) = (Signer::new(), Cosigner::lattice());
        let history = chain(&signer, 2);
        let checkpoint = Head {
            seq: 2,
            sha256: sha256_hex(&history[1]),
        };
        let mut mirror = Mirror::new(vec![signer.pem()], vec![pem(&one.der())], checkpoint);
        call_from("relay.testnet", NearToken::from_near(1));
        mirror.append(history[0].clone());
        let other = claims(2, Some(&sha256_hex(&history[0])), HOST, "affirming");
        call_from("relay.testnet", NearToken::from_near(1));
        mirror.append(signer.jws(&other, &[]));
    }

    #[test]
    #[should_panic(expected = "an entry up to the checkpoint carries no post-quantum signature")]
    fn an_entry_up_to_the_checkpoint_carries_no_ml_dsa_signature() {
        call_from("mirror.testnet", NearToken::from_near(0));
        let (signer, one) = (Signer::new(), Cosigner::lattice());
        let mirror_key = pem(&one.der());
        let mut mirror = Mirror::new(
            vec![signer.pem()],
            vec![mirror_key],
            Head {
                seq: 2,
                sha256: "0".repeat(64),
            },
        );
        call_from("relay.testnet", NearToken::from_near(1));
        mirror.append(signer.jws(&claims(1, None, HOST, "warning"), &[one]));
    }

    #[test]
    #[should_panic(expected = "ML-DSA-65 signature by another key")]
    fn a_stranger_ml_dsa_key_is_refused() {
        let mut f = Fixture::new();
        f.append(&f.next(HOST, "affirming"), &[Cosigner::lattice()]);
    }

    #[test]
    #[should_panic(expected = "ML-DSA-65 signature does not verify")]
    fn an_ml_dsa_signature_over_another_payload_is_refused() {
        let mut f = Fixture::new();
        let payload = encode(&f.next(HOST, "affirming"));
        let other = encode(&f.next(HOST, "contraindicated"));
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": f.signer.kid(),
            "sr_sigs": [{ "alg": MLDSA, "kid": f.one.kid(), "sig": f.one.sign(&other) }],
        });
        let jws = f.signer.seal(&header, &payload, false);
        f.submit(jws);
    }

    #[test]
    #[should_panic(expected = "a key signs twice")]
    fn a_key_signs_once() {
        let mut f = Fixture::new();
        f.append(&f.next(HOST, "affirming"), &[f.one, f.one]);
    }

    #[test]
    fn a_key_joins_by_a_verdict_it_and_a_feed_key_sign() {
        let mut f = Fixture::new();
        let yubikey = Cosigner::lattice();
        let change = f.change(Some(&yubikey), None);
        assert_eq!(f.append(&change, &[yubikey, f.one]), 2);
        assert!(get_logs()[0].contains(&format!(r#""adds":"{}""#, yubikey.kid())));
        assert_eq!(f.append(&f.next(HOST, "warning"), &[yubikey]), 3);
        let keys = f.mirror.feed_keys();
        assert_eq!(keys.len(), 5);
        assert_eq!(
            (keys[4].alg.as_str(), keys[4].kid.clone(), keys[4].added_by),
            (MLDSA, yubikey.kid(), Some(2))
        );
        assert_eq!(keys[4].public_key.len(), 2 * MLDSA_PUBLIC);
    }

    #[test]
    #[should_panic(expected = "the key an entry adds signs it too")]
    fn the_added_key_signs_too() {
        let mut f = Fixture::new();
        let change = f.change(Some(&Cosigner::lattice()), None);
        f.append(&change, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "needs an ML-DSA-65 signature by one of the feed's keys")]
    fn the_added_key_alone_does_not_suffice() {
        let mut f = Fixture::new();
        let yubikey = Cosigner::lattice();
        let change = f.change(Some(&yubikey), None);
        f.append(&change, &[yubikey]);
    }

    #[test]
    #[should_panic(expected = "the added key is already one of the feed's keys")]
    fn a_feed_key_is_not_added_again() {
        let mut f = Fixture::new();
        let change = f.change(Some(&f.two), None);
        f.append(&change, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "the added key is not the key id it names")]
    fn an_added_key_is_named_by_its_own_id() {
        let mut f = Fixture::new();
        let yubikey = Cosigner::lattice();
        let mut change = f.change(Some(&yubikey), None);
        change["sr_feed"]["adds"]["kid"] = f.one.kid().into();
        f.append(&change, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "only ML-DSA-65 and SLH-DSA-SHA2-128s keys are added")]
    fn a_p256_key_is_not_added() {
        let mut f = Fixture::new();
        let mut change = f.change(Some(&Cosigner::lattice()), None);
        change["sr_feed"]["adds"]["alg"] = "ES256".into();
        f.append(&change, &[f.one]);
    }

    #[test]
    fn a_verdict_drops_a_key_another_signs() {
        let mut f = Fixture::new();
        let change = f.change(None, Some(&f.one.kid()));
        assert_eq!(f.append(&change, &[f.two]), 2);
        assert!(get_logs()[0].contains(&format!(r#""drops":"{}""#, f.one.kid())));
        assert_eq!(f.mirror.feed_keys()[2].retired_by, Some(2));
        assert_eq!(f.append(&f.next(HOST, "warning"), &[f.two]), 3);
    }

    #[test]
    #[should_panic(expected = "ML-DSA-65 signature by a dropped key")]
    fn a_dropped_key_is_refused() {
        let mut f = Fixture::new();
        let change = f.change(None, Some(&f.one.kid()));
        f.append(&change, &[f.two]);
        f.append(&f.next(HOST, "warning"), &[f.one]);
    }

    #[test]
    #[should_panic(expected = "a key cannot drop itself")]
    fn a_key_cannot_drop_itself() {
        let mut f = Fixture::new();
        let change = f.change(None, Some(&f.one.kid()));
        f.append(&change, &[f.one, f.two]);
    }

    #[test]
    fn a_key_replaces_another_in_one_verdict() {
        let mut f = Fixture::new();
        let yubikey = Cosigner::lattice();
        let change = f.change(Some(&yubikey), Some(&f.two.kid()));
        assert_eq!(f.append(&change, &[f.one, yubikey]), 2);
        let change = f.change(None, Some(&f.one.kid()));
        assert_eq!(f.append(&change, &[yubikey]), 3);
        let alive: Vec<String> = f
            .mirror
            .feed_keys()
            .into_iter()
            .filter(|k| k.alg == MLDSA && k.retired_by.is_none())
            .map(|k| k.kid)
            .collect();
        assert_eq!(alive, [yubikey.kid()]);
    }

    #[test]
    #[should_panic(expected = "a P-256 key is retired by its own entry, not dropped")]
    fn a_p256_key_is_not_dropped() {
        let mut f = Fixture::new();
        let change = f.change(None, Some(&f.backup.kid()));
        f.append(&change, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "a post-quantum key is dropped by a verdict entry, not retired")]
    fn an_ml_dsa_key_is_not_retired() {
        let mut f = Fixture::new();
        let retirement = f.retirement(&f.one.kid());
        f.append(&retirement, &[f.two]);
    }

    #[test]
    #[should_panic(expected = "a retirement carries no verdict and adds or drops no key")]
    fn a_retirement_adds_no_key() {
        let mut f = Fixture::new();
        let mut retirement = f.retirement(&f.backup.kid());
        retirement["sr_feed"]["drops"] = json!({ "kid": f.two.kid(), "reason": "replaced" });
        f.append(&retirement, &[f.one]);
    }

    #[test]
    fn the_key_ids_are_the_watchers() {
        let f = Fixture::new();
        let der = STANDARD
            .decode(
                f.signer
                    .pem()
                    .lines()
                    .filter(|l| !l.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap();
        let point = &der[SPKI_P256.len()..];
        let jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            URL_SAFE_NO_PAD.encode(&point[1..33]),
            URL_SAFE_NO_PAD.encode(&point[33..])
        );
        let keys = f.mirror.feed_keys();
        assert_eq!(
            keys[0].kid,
            URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, jwk.as_bytes()))
        );
        assert_eq!(
            (keys[2].alg.as_str(), keys[2].kid.clone()),
            (MLDSA, f.one.kid())
        );
    }

    #[test]
    fn a_p256_key_is_retired_by_the_other_and_an_ml_dsa_key() {
        let mut f = Fixture::new();
        let retirement = f.retirement(&f.signer.kid());
        let jws = f.backup.jws(&retirement, &[f.one]);
        assert_eq!(f.submit(jws), 2);
        assert!(get_logs()[0].contains(r#""event":"retire""#));
        let keys = f.mirror.feed_keys();
        assert_eq!((keys[0].retired_by, keys[1].retired_by), (Some(2), None));
        let next = f.next(HOST, "none");
        let jws = f.backup.jws(&next, &[f.two]);
        assert_eq!(f.submit(jws), 3);
    }

    #[test]
    #[should_panic(expected = "signed by a retired key")]
    fn a_retired_key_is_refused() {
        let mut f = Fixture::new();
        let retirement = f.retirement(&f.signer.kid());
        let jws = f.backup.jws(&retirement, &[f.one]);
        f.submit(jws);
        f.append(&f.next(HOST, "affirming"), &[f.one]);
    }

    #[test]
    #[should_panic(expected = "a key cannot retire itself")]
    fn a_key_cannot_retire_itself() {
        let mut f = Fixture::new();
        let retirement = f.retirement(&f.signer.kid());
        f.append(&retirement, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "retires a key the feed does not have")]
    fn a_stranger_cannot_be_retired() {
        let mut f = Fixture::new();
        f.append(&f.retirement("stranger"), &[f.one]);
    }

    #[test]
    #[should_panic(expected = "a feed key is given twice")]
    fn keys_are_distinct() {
        call_from("mirror.testnet", NearToken::from_near(0));
        let one = Cosigner::lattice();
        Mirror::new(
            vec![Signer::new().pem()],
            vec![pem(&one.der()), pem(&one.der())],
            Head {
                seq: 1,
                sha256: "0".repeat(64),
            },
        );
    }

    #[test]
    #[should_panic(expected = "the checkpoint is a sequence number and a SHA-256 in lowercase hex")]
    fn the_checkpoint_is_a_hash() {
        call_from("mirror.testnet", NearToken::from_near(0));
        Mirror::new(
            vec![Signer::new().pem()],
            vec![pem(&Cosigner::lattice().der())],
            Head {
                seq: 1,
                sha256: "F".repeat(64),
            },
        );
    }

    #[test]
    #[should_panic(expected = "signature does not verify")]
    fn another_key_is_refused() {
        let mut f = Fixture::new();
        let next = f.next(HOST, "affirming");
        let payload = encode(&next);
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": f.signer.kid() });
        let forged = Signer::new().seal(&header, &payload, false);
        f.submit(forged);
    }

    #[test]
    #[should_panic(expected = "signature does not verify")]
    fn a_changed_entry_is_refused() {
        let mut f = Fixture::new();
        let jws = f.signer.jws(&f.next(HOST, "warning"), &[f.one]);
        let mut parts: Vec<&str> = jws.split('.').collect();
        let changed = encode(&f.next(HOST, "affirming"));
        parts[1] = &changed;
        f.submit(parts.join("."));
    }

    #[test]
    #[should_panic(expected = "signature is not low-S")]
    fn a_high_s_signature_is_refused() {
        let mut f = Fixture::new();
        let payload = encode(&f.next(HOST, "warning"));
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": f.signer.kid() });
        let jws = f.signer.seal(&header, &payload, true);
        f.submit(jws);
    }

    #[test]
    #[should_panic(expected = "entry does not follow the head")]
    fn a_gap_is_refused() {
        let mut f = Fixture::new();
        f.append(&claims(3, None, HOST, "warning"), &[f.one]);
    }

    #[test]
    #[should_panic(expected = "entry does not follow the head")]
    fn a_replayed_entry_is_refused() {
        let mut f = Fixture::new();
        let first = f.mirror.entry(1).unwrap();
        f.submit(first);
    }

    #[test]
    fn a_correction_replaces_the_status() {
        let mut f = Fixture::new();
        f.append(&f.next(HOST, "affirming"), &[f.one]);
        let mut correction = f.next(HOST, "contraindicated");
        correction["sr_feed"]["corrects"] = json!({ "seq": 2, "reason": "wrong image" });
        assert_eq!(f.append(&correction, &[f.one]), 3);
        let latest = f.mirror.latest(HOST.into()).unwrap();
        assert_eq!(
            (latest.seq, latest.status.as_str(), latest.corrected_by),
            (2, "contraindicated", Some(3))
        );
    }

    #[test]
    #[should_panic(expected = "a correction must name an entry of the same host")]
    fn a_correction_of_another_host_is_refused() {
        let mut f = Fixture::new();
        let mut correction = f.next("other.example", "contraindicated");
        correction["sr_feed"]["corrects"] = json!({ "seq": 1, "reason": "wrong host" });
        f.append(&correction, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "for storage")]
    fn storage_must_be_paid() {
        let mut f = Fixture::new();
        let jws = f.signer.jws(&f.next(HOST, "warning"), &[f.one]);
        call_from("relay.testnet", NearToken::from_yoctonear(1));
        f.mirror.append(jws);
    }

    /// The feed with SLH-DSA key `hash` joined by entry 2.
    fn with_hash() -> (Fixture, Cosigner) {
        let mut f = Fixture::new();
        let hash = Cosigner::hash();
        let change = f.change(Some(&hash), None);
        assert_eq!(f.append(&change, &[f.one, hash]), 2);
        (f, hash)
    }

    #[test]
    fn an_slh_dsa_key_joins_and_is_then_required() {
        let (mut f, hash) = with_hash();
        assert!(get_logs()[0].contains(&format!(r#""adds":"{}""#, hash.kid())));
        let keys = f.mirror.feed_keys();
        assert_eq!(
            (keys[4].alg.as_str(), keys[4].kid.clone(), keys[4].added_by),
            (SLHDSA, hash.kid(), Some(2))
        );
        assert_eq!(f.append(&f.next(HOST, "warning"), &[f.one, hash]), 3);
    }

    #[test]
    #[should_panic(expected = "needs an SLH-DSA-SHA2-128s signature by one of the feed's keys")]
    fn once_an_slh_dsa_key_joins_ml_dsa_alone_is_refused() {
        let (mut f, _) = with_hash();
        f.append(&f.next(HOST, "warning"), &[f.one]);
    }

    #[test]
    #[should_panic(expected = "needs an ML-DSA-65 signature by one of the feed's keys")]
    fn slh_dsa_alone_is_refused() {
        let (mut f, hash) = with_hash();
        f.append(&f.next(HOST, "warning"), &[hash]);
    }

    #[test]
    #[should_panic(expected = "the key an entry adds signs it too")]
    fn the_added_slh_dsa_key_signs_too() {
        let mut f = Fixture::new();
        let change = f.change(Some(&Cosigner::hash()), None);
        f.append(&change, &[f.one]);
    }

    #[test]
    #[should_panic(expected = "SLH-DSA-SHA2-128s signature by another key")]
    fn a_stranger_slh_dsa_key_is_refused() {
        let mut f = Fixture::new();
        f.append(&f.next(HOST, "warning"), &[f.one, Cosigner::hash()]);
    }

    #[test]
    #[should_panic(expected = "SLH-DSA-SHA2-128s signature does not verify")]
    fn an_slh_dsa_signature_over_another_payload_is_refused() {
        let (mut f, hash) = with_hash();
        let payload = encode(&f.next(HOST, "affirming"));
        let other = encode(&f.next(HOST, "contraindicated"));
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": f.signer.kid(),
            "sr_sigs": [
                { "alg": MLDSA, "kid": f.one.kid(), "sig": f.one.sign(&payload) },
                { "alg": SLHDSA, "kid": hash.kid(), "sig": hash.sign(&other) },
            ],
        });
        let jws = f.signer.seal(&header, &payload, false);
        f.submit(jws);
    }

    #[test]
    #[should_panic(expected = "the added key signs with its own type")]
    fn an_added_key_signs_with_its_own_type() {
        let mut f = Fixture::new();
        let hash = Cosigner::hash();
        let payload = encode(&f.change(Some(&hash), None));
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": f.signer.kid(),
            "sr_sigs": [
                { "alg": MLDSA, "kid": f.one.kid(), "sig": f.one.sign(&payload) },
                { "alg": MLDSA, "kid": hash.kid(), "sig": f.two.sign(&payload) },
            ],
        });
        let jws = f.signer.seal(&header, &payload, false);
        f.submit(jws);
    }

    #[test]
    fn a_second_slh_dsa_key_drops_the_first() {
        let (mut f, hash) = with_hash();
        let spare = Cosigner::hash();
        let change = f.change(Some(&spare), None);
        assert_eq!(f.append(&change, &[f.one, hash, spare]), 3);
        let change = f.change(None, Some(&hash.kid()));
        assert_eq!(f.append(&change, &[f.one, spare]), 4);
        assert_eq!(f.mirror.feed_keys()[4].retired_by, Some(4));
        assert_eq!(f.append(&f.next(HOST, "warning"), &[f.one, spare]), 5);
    }

    #[test]
    #[should_panic(expected = "a key cannot drop itself")]
    fn the_only_slh_dsa_key_cannot_be_dropped() {
        let (mut f, hash) = with_hash();
        let change = f.change(None, Some(&hash.kid()));
        f.append(&change, &[f.one, hash]);
    }

    #[test]
    #[should_panic(expected = "not an ML-DSA-65 public key")]
    fn an_slh_dsa_key_is_added_not_given() {
        call_from("mirror.testnet", NearToken::from_near(0));
        Mirror::new(
            vec![Signer::new().pem()],
            vec![pem(&Cosigner::hash().der())],
            Head {
                seq: 1,
                sha256: "0".repeat(64),
            },
        );
    }

    #[test]
    fn the_slh_dsa_key_is_the_der_the_crate_writes() {
        use pkcs8::EncodePublicKey;
        let hash = Cosigner::hash();
        let slh = hash.slh();
        let key: &slh_dsa::VerifyingKey<Sha2_128s> = slh.as_ref();
        assert_eq!(key.to_public_key_der().unwrap().as_bytes(), hash.der());
    }

    /// Entries sealed by the watcher: `MIRROR_FEED=<dir with 000001.jwt…> MIRROR_KEY=<pem>[,<pem>]
    /// MIRROR_MLDSA=<pem>[,<pem>] MIRROR_CHECKPOINT=<seq>:<sha256> cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn watcher_entries_are_accepted() {
        let pems = |name: &str| -> Vec<String> {
            std::env::var(name)
                .unwrap()
                .split(',')
                .map(|path| std::fs::read_to_string(path).unwrap())
                .collect()
        };
        let checkpoint = std::env::var("MIRROR_CHECKPOINT").unwrap();
        let (seq, sha256) = checkpoint.split_once(':').unwrap();
        let checkpoint = Head {
            seq: seq.parse().unwrap(),
            sha256: sha256.to_owned(),
        };
        call_from("mirror.testnet", NearToken::from_near(0));
        let mut mirror = Mirror::new(pems("MIRROR_KEY"), pems("MIRROR_MLDSA"), checkpoint);
        let dir = std::env::var("MIRROR_FEED").unwrap();
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jwt"))
            .collect();
        names.sort();
        assert!(!names.is_empty());
        for (i, path) in names.iter().enumerate() {
            call_from("relay.testnet", NearToken::from_near(1));
            let jws = std::fs::read_to_string(path).unwrap().trim().to_owned();
            assert_eq!(mirror.append(jws), i as u64 + 1);
        }
    }
}
