//! The feed's post-quantum keys: each entry after the checkpoint also carries an ML-DSA-65
//! signature in its header, over a fixed prefix and the entry's payload, and an SLH-DSA-SHA2-128s
//! one too once the feed holds an SLH-DSA key. The secret key is a seed in a file sealed under a
//! passphrase (PBKDF2-HMAC-SHA256, AES-256-GCM), kept off the YubiKeys, which hold neither.

use std::io::{BufRead, IsTerminal, Write};
use std::num::NonZeroU32;
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use aws_lc_rs::{pbkdf2, rand};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use slh_dsa::Sha2_128s;

/// DER SubjectPublicKeyInfo prefix of an ML-DSA-65 public key (OID id-ml-dsa-65, FIPS 204).
const SPKI_MLDSA: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// DER SubjectPublicKeyInfo prefix of an SLH-DSA-SHA2-128s public key (OID
/// id-slh-dsa-sha2-128s, FIPS 205).
const SPKI_SLHDSA: [u8; 18] = [
    0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03,
    0x21, 0x00,
];
const SALT_LEN: usize = 16;
const KDF: &str = "PBKDF2-HMAC-SHA256";
const CIPHER: &str = "AES-256-GCM";
/// About a second on a laptop; the count is kept in each file, so a later build can raise it.
pub const ITERATIONS: u32 = 1_000_000;
/// Six random words or more; PBKDF2 costs little memory, so a short passphrase falls to GPUs.
const MIN_PASSPHRASE: usize = 20;

/// A post-quantum signature type: ML-DSA-65 signs every entry after the checkpoint,
/// SLH-DSA-SHA2-128s every entry once the feed holds one of its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Alg {
    #[value(name = "ml-dsa-65")]
    MlDsa,
    #[value(name = "slh-dsa-sha2-128s")]
    SlhDsa,
}

impl Alg {
    pub const ALL: [Self; 2] = [Self::MlDsa, Self::SlhDsa];

    pub fn of(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa => "ML-DSA-65",
            Self::SlhDsa => "SLH-DSA-SHA2-128s",
        }
    }

    /// Separates this use of the key from any other: NEAR's `ml_dsa_verify` takes no context
    /// string, and the SLH-DSA prefix keeps both alike.
    fn prefix(self) -> &'static str {
        match self {
            Self::MlDsa => "sealed-review/feed/ML-DSA-65\n",
            Self::SlhDsa => "sealed-review/feed/SLH-DSA-SHA2-128s\n",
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
            Self::MlDsa => 1952,
            Self::SlhDsa => 32,
        }
    }

    fn signature_len(self) -> usize {
        match self {
            Self::MlDsa => 3309,
            Self::SlhDsa => 7856,
        }
    }

    /// ML-DSA-65's seed ξ; SLH-DSA's SK.seed, SK.prf and PK.seed.
    fn seed_len(self) -> usize {
        match self {
            Self::MlDsa => 32,
            Self::SlhDsa => 48,
        }
    }

    fn format(self) -> &'static str {
        match self {
            Self::MlDsa => "sealed-review/ml-dsa-65-key/1",
            Self::SlhDsa => "sealed-review/slh-dsa-sha2-128s-key/1",
        }
    }
}

/// A post-quantum public key, named by the SHA-256 of its DER SubjectPublicKeyInfo.
#[derive(Clone)]
pub struct Public {
    pub alg: Alg,
    raw: Vec<u8>,
    pub kid: String,
}

impl Public {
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
        Self::from_der(&STANDARD.decode(body).context("PEM body is not base64")?)
    }

    pub fn from_der(der: &[u8]) -> Result<Self> {
        Alg::ALL
            .into_iter()
            .find_map(|alg| {
                der.strip_prefix(alg.spki())
                    .filter(|raw| raw.len() == alg.public_len())
                    .map(|raw| Self::from_raw(alg, raw))
            })
            .context("neither an ML-DSA-65 nor an SLH-DSA-SHA2-128s public key")
    }

    pub fn der(&self) -> Vec<u8> {
        [self.alg.spki(), &self.raw].concat()
    }

    fn from_raw(alg: Alg, raw: &[u8]) -> Self {
        Self {
            alg,
            raw: raw.to_vec(),
            kid: URL_SAFE_NO_PAD.encode(Sha256::digest([alg.spki(), raw].concat())),
        }
    }

    pub fn pem(&self) -> String {
        let body = STANDARD.encode(self.der());
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).expect("base64 is ASCII"))
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            lines.join("\n")
        )
    }

    /// Verifies a signature over the prefix and `payload`, the entry's claims as base64url.
    pub fn verify(&self, payload: &str, signature: &[u8]) -> Result<()> {
        let alg = self.alg;
        ensure!(
            signature.len() == alg.signature_len(),
            "an {} signature is {} bytes, not {}",
            alg.name(),
            alg.signature_len(),
            signature.len()
        );
        let message = message(alg, payload);
        let verified = match alg {
            Alg::MlDsa => UnparsedPublicKey::new(&ML_DSA_65, &self.raw)
                .verify(&message, signature)
                .is_ok(),
            Alg::SlhDsa => {
                let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(self.raw.as_slice());
                let sig = slh_dsa::Signature::<Sha2_128s>::try_from(signature);
                matches!((key, sig), (Ok(key), Ok(sig)) if key.try_verify_with_context(&message, &[], &sig).is_ok())
            }
        };
        ensure!(
            verified,
            "{} signature does not verify with key {}",
            alg.name(),
            self.kid
        );
        Ok(())
    }
}

fn message(alg: Alg, payload: &str) -> Vec<u8> {
    [alg.prefix().as_bytes(), payload.as_bytes()].concat()
}

/// A key file: the seed sealed under a passphrase, with the public key it must yield. The format
/// names the key's type.
#[derive(Serialize, Deserialize)]
struct File {
    format: String,
    kid: String,
    public: String,
    kdf: String,
    iterations: u32,
    salt: String,
    cipher: String,
    nonce: String,
    sealed: String,
}

impl File {
    /// Binds every field but the ciphertext, so an edited file does not open.
    fn aad(&self) -> String {
        [
            &self.format,
            &self.kid,
            &self.public,
            &self.kdf,
            &self.iterations.to_string(),
            &self.salt,
            &self.cipher,
            &self.nonce,
        ]
        .map(String::as_str)
        .join("\n")
    }
}

fn file_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<LessSafeKey> {
    let iterations = NonZeroU32::new(iterations).context("zero iterations")?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    let unbound = UnboundKey::new(&AES_256_GCM, &key).map_err(|_| anyhow!("AES key"))?;
    Ok(LessSafeKey::new(unbound))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    rand::fill(&mut out).map_err(|_| anyhow!("no randomness"))?;
    Ok(out)
}

enum Pair {
    MlDsa(PqdsaKeyPair),
    SlhDsa(Box<slh_dsa::SigningKey<Sha2_128s>>),
}

/// A post-quantum key pair, from its seed.
pub struct Secret {
    seed: Vec<u8>,
    pair: Pair,
    public: Public,
}

impl Secret {
    pub fn generate(alg: Alg) -> Result<Self> {
        let seed = random::<48>()?;
        Self::from_seed(alg, &seed[..alg.seed_len()])
    }

    fn from_seed(alg: Alg, seed: &[u8]) -> Result<Self> {
        ensure!(
            seed.len() == alg.seed_len(),
            "an {} seed is {} bytes, not {}",
            alg.name(),
            alg.seed_len(),
            seed.len()
        );
        let (pair, raw) = match alg {
            Alg::MlDsa => {
                let pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
                    .map_err(|e| anyhow!("ML-DSA-65 key from seed: {e}"))?;
                let raw = pair.public_key().as_ref().to_vec();
                (Pair::MlDsa(pair), raw)
            }
            Alg::SlhDsa => {
                let (sk_seed, rest) = seed.split_at(16);
                let (sk_prf, pk_seed) = rest.split_at(16);
                let key =
                    slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let public: &slh_dsa::VerifyingKey<Sha2_128s> = key.as_ref();
                let raw = public.to_vec();
                (Pair::SlhDsa(Box::new(key)), raw)
            }
        };
        Ok(Self {
            seed: seed.to_vec(),
            pair,
            public: Public::from_raw(alg, &raw),
        })
    }

    pub fn public(&self) -> &Public {
        &self.public
    }

    /// The key file's text: the seed sealed under `passphrase` with `iterations` rounds of PBKDF2.
    pub fn seal(&self, passphrase: &str, iterations: u32) -> Result<String> {
        ensure!(
            passphrase.chars().count() >= MIN_PASSPHRASE,
            "the passphrase needs at least {MIN_PASSPHRASE} characters, such as six random words"
        );
        let (salt, nonce) = (random::<SALT_LEN>()?, random::<NONCE_LEN>()?);
        let mut file = File {
            format: self.public.alg.format().into(),
            kid: self.public.kid.clone(),
            public: URL_SAFE_NO_PAD.encode(&self.public.raw),
            kdf: KDF.into(),
            iterations,
            salt: URL_SAFE_NO_PAD.encode(salt),
            cipher: CIPHER.into(),
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            sealed: String::new(),
        };
        let mut sealed = self.seed.clone();
        file_key(passphrase, &salt, iterations)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(file.aad()),
                &mut sealed,
            )
            .map_err(|_| anyhow!("sealing the key"))?;
        file.sealed = URL_SAFE_NO_PAD.encode(sealed);
        Ok(serde_json::to_string_pretty(&file)? + "\n")
    }

    /// Opens a key file; a wrong passphrase or an edited field fails.
    pub fn open(text: &str, passphrase: &str) -> Result<Self> {
        let file: File = serde_json::from_str(text).context("not a post-quantum key file")?;
        let alg = Alg::ALL.into_iter().find(|alg| alg.format() == file.format);
        let formats = Alg::ALL.map(Alg::format).join(" or ");
        let alg = alg
            .filter(|_| (file.kdf.as_str(), file.cipher.as_str()) == (KDF, CIPHER))
            .with_context(|| {
                format!(
                    "key file format {}, {}, {} is not {formats}, {KDF}, {CIPHER}",
                    file.format, file.kdf, file.cipher
                )
            })?;
        let salt = URL_SAFE_NO_PAD.decode(&file.salt).context("salt")?;
        let nonce: [u8; NONCE_LEN] = URL_SAFE_NO_PAD
            .decode(&file.nonce)
            .context("nonce")?
            .try_into()
            .map_err(|_| anyhow!("the nonce is not {NONCE_LEN} bytes"))?;
        let mut sealed = URL_SAFE_NO_PAD
            .decode(&file.sealed)
            .context("sealed seed")?;
        let seed = file_key(passphrase, &salt, file.iterations)?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(file.aad()),
                &mut sealed,
            )
            .map_err(|_| anyhow!("wrong passphrase, or the key file was changed"))?;
        let secret = Self::from_seed(alg, seed)?;
        ensure!(
            secret.public.kid == file.kid,
            "the key file names key {}, but its seed yields {}",
            file.kid,
            secret.public.kid
        );
        Ok(secret)
    }

    pub fn read(path: &Path, passphrase: &str) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::open(&text, passphrase).with_context(|| format!("opening {}", path.display()))
    }

    /// Signs the prefix and `payload`, the entry's claims as base64url. SLH-DSA signs hedged,
    /// with fresh randomness, as FIPS 205 recommends.
    pub fn sign(&self, payload: &str) -> Result<Vec<u8>> {
        let alg = self.public.alg;
        let message = message(alg, payload);
        match &self.pair {
            Pair::MlDsa(pair) => {
                let mut signature = vec![0u8; alg.signature_len()];
                let len = pair
                    .sign(&message, &mut signature)
                    .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
                signature.truncate(len);
                Ok(signature)
            }
            Pair::SlhDsa(key) => {
                let rand = random::<16>()?;
                let signature = key
                    .try_sign_with_context(&message, &[], Some(&rand))
                    .map_err(|_| anyhow!("SLH-DSA-SHA2-128s signing failed"))?;
                Ok(signature.to_vec())
            }
        }
    }
}

/// Reads a passphrase from the terminal without echoing it, or a line from piped input.
pub fn passphrase(prompt: &str) -> Result<String> {
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    eprint!("{prompt}: ");
    std::io::stderr().flush()?;
    if terminal {
        stty("-echo")?;
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if terminal {
        stty("echo")?;
        eprintln!();
    }
    read.context("reading the passphrase")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

fn stty(setting: &str) -> Result<()> {
    let status = std::process::Command::new("stty")
        .arg(setting)
        .stdin(std::process::Stdio::inherit())
        .status()
        .context("running stty to hide the passphrase")?;
    ensure!(status.success(), "stty {setting} failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::encoding::AsDer;
    use pkcs8::EncodePublicKey;

    use super::*;

    const PASSPHRASE: &str = "correct horse battery staple again";
    const FAST: u32 = 1000;

    #[test]
    fn a_signature_verifies_over_its_payload_only() {
        for alg in Alg::ALL {
            let secret = Secret::generate(alg).unwrap();
            let signature = secret.sign("eyJzZXEiOjF9").unwrap();
            assert_eq!(signature.len(), alg.signature_len());
            let public = Public::from_pem(&secret.public().pem()).unwrap();
            assert_eq!((public.alg, &public.kid), (alg, &secret.public().kid));
            public.verify("eyJzZXEiOjF9", &signature).unwrap();
            assert!(public.verify("eyJzZXEiOjJ9", &signature).is_err());
            let other = Secret::generate(alg).unwrap();
            assert!(other.public().verify("eyJzZXEiOjF9", &signature).is_err());
        }
    }

    #[test]
    fn the_signature_covers_the_prefix() {
        let secret = Secret::generate(Alg::MlDsa).unwrap();
        let Pair::MlDsa(pair) = &secret.pair else {
            unreachable!()
        };
        let mut bare = vec![0u8; Alg::MlDsa.signature_len()];
        pair.sign(b"eyJzZXEiOjF9", &mut bare).unwrap();
        assert!(secret.public().verify("eyJzZXEiOjF9", &bare).is_err());
        let secret = Secret::generate(Alg::SlhDsa).unwrap();
        let Pair::SlhDsa(key) = &secret.pair else {
            unreachable!()
        };
        let bare = key
            .try_sign_with_context(b"eyJzZXEiOjF9", &[], None)
            .unwrap();
        assert!(
            secret
                .public()
                .verify("eyJzZXEiOjF9", &bare.to_vec())
                .is_err()
        );
    }

    #[test]
    fn the_pem_is_the_der_the_libraries_write() {
        let secret = Secret::generate(Alg::MlDsa).unwrap();
        let Pair::MlDsa(pair) = &secret.pair else {
            unreachable!()
        };
        let der = pair.public_key().as_der().unwrap();
        assert_eq!(der.as_ref(), secret.public().der());
        assert_eq!(
            secret.public().kid,
            URL_SAFE_NO_PAD.encode(Sha256::digest(der.as_ref()))
        );
        let secret = Secret::generate(Alg::SlhDsa).unwrap();
        let Pair::SlhDsa(key) = &secret.pair else {
            unreachable!()
        };
        let public: &slh_dsa::VerifyingKey<Sha2_128s> = (**key).as_ref();
        let der = public.to_public_key_der().unwrap();
        assert_eq!(der.as_bytes(), secret.public().der());
    }

    #[test]
    fn slh_dsa_signs_hedged() {
        let secret = Secret::generate(Alg::SlhDsa).unwrap();
        let (one, two) = (secret.sign("eyJ9").unwrap(), secret.sign("eyJ9").unwrap());
        assert_ne!(one, two);
        secret.public().verify("eyJ9", &one).unwrap();
        secret.public().verify("eyJ9", &two).unwrap();
    }

    #[test]
    fn a_key_file_opens_with_its_passphrase_only() {
        for alg in Alg::ALL {
            let secret = Secret::generate(alg).unwrap();
            let text = secret.seal(PASSPHRASE, FAST).unwrap();
            assert!(text.contains(alg.format()));
            let opened = Secret::open(&text, PASSPHRASE).unwrap();
            assert_eq!(opened.public().kid, secret.public().kid);
            let signature = opened.sign("eyJ9").unwrap();
            secret.public().verify("eyJ9", &signature).unwrap();
            let wrong = Secret::open(&text, "correct horse battery staple wrong").err();
            assert!(format!("{:#}", wrong.unwrap()).contains("wrong passphrase"));
        }
    }

    #[test]
    fn an_edited_key_file_does_not_open() {
        let secret = Secret::generate(Alg::MlDsa).unwrap();
        let other = Secret::generate(Alg::MlDsa).unwrap();
        let text = secret.seal(PASSPHRASE, FAST).unwrap();
        let file: File = serde_json::from_str(&text).unwrap();
        let edits: [fn(&mut File, &Public); 4] = [
            |f, o| f.public = URL_SAFE_NO_PAD.encode(&o.raw),
            |f, o| f.kid = o.kid.clone(),
            |f, _| f.iterations += 1,
            |f, _| f.format = Alg::SlhDsa.format().into(),
        ];
        for edit in edits {
            let mut edited: File = serde_json::from_str(&text).unwrap();
            edit(&mut edited, other.public());
            let text = serde_json::to_string(&edited).unwrap();
            assert!(Secret::open(&text, PASSPHRASE).is_err());
        }
        assert_eq!(file.iterations, FAST);
    }

    #[test]
    fn a_short_passphrase_is_refused() {
        let secret = Secret::generate(Alg::MlDsa).unwrap();
        let error = secret.seal("tooshort", FAST).unwrap_err().to_string();
        assert!(error.contains("at least 20"), "{error}");
    }

    #[test]
    fn a_p256_key_is_not_a_post_quantum_key() {
        let p256 = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----\n";
        assert!(Public::from_pem(p256).is_err());
    }

    #[test]
    fn a_signature_of_the_other_type_is_refused() {
        let lattice = Secret::generate(Alg::MlDsa).unwrap();
        let hash = Secret::generate(Alg::SlhDsa).unwrap();
        let signature = lattice.sign("eyJ9").unwrap();
        let error = hash.public().verify("eyJ9", &signature).unwrap_err();
        assert!(error.to_string().contains("7856 bytes"), "{error}");
    }
}
