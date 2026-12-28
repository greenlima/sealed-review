//! NEAR's end-to-end encryption, version 4, on the Ed25519 suite (`0x02`): the whole request in
//! one padded frame sealed to the model key (X25519, HKDF-SHA256, XChaCha20-Poly1305), and each
//! reply frame sealed with a key derived from the same exchange and a fresh salt, bound to the
//! request's nonce, the frame's kind and its place in the stream.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::Sha256;

pub const VERSION: &str = "4";
/// The endpoint every `ask` request goes to, bound into each frame.
pub const PATH: &str = "/v1/chat/completions";
const SUITE: u8 = 0x02;
const INFO: &[u8] = b"ed25519_encryption";
const REQUEST_DOMAIN: &[u8] = b"nearai-e2ee-request-v4";
const RESPONSE_DOMAIN: &[u8] = b"nearai-e2ee-response-v4";
const RESPONSE_KEY_DOMAIN: &[u8] = b"nearai-e2ee-response-key-v4";
const FRAME_VERSION: u8 = 4;
const REQUEST_HEADER: usize = 1 + 8 + 16 + 4;
const REQUEST_BLOCK: usize = 256;
const RESPONSE_BLOCK: usize = 64;
const NONCE: usize = 24;
const SALT: usize = 16;
const TAG: usize = 16;

/// What a reply frame carries, bound into its AAD.
#[derive(Clone, Copy)]
enum Frame {
    Response = 1,
    Event = 2,
    End = 3,
    Abort = 4,
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no randomness: {e}"))?;
    Ok(bytes)
}

/// The Padme bucket for `len` bytes: the length's top bits only, so padding stays under 12%.
fn padme(len: usize) -> usize {
    if len <= 1 {
        return len;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - e.leading_zeros()) as usize;
    let mask = (1usize << e.saturating_sub(s)) - 1;
    (len + mask) & !mask
}

fn padded(len: usize, block: usize) -> usize {
    padme(len).max(block).next_multiple_of(block)
}

/// An Ed25519 public key as the X25519 key it encrypts to; low-order points are refused.
fn montgomery(ed25519_hex: &str) -> Result<MontgomeryPoint> {
    let bytes: [u8; 32] = hex::decode(ed25519_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .context("the model key is not 32 bytes of hex")?;
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .context("the model key is not a curve point")?;
    ensure!(
        !point.is_small_order(),
        "the model key is a low-order point"
    );
    Ok(point.to_montgomery())
}

fn shared_secret(secret: &[u8; 32], peer: &MontgomeryPoint) -> Result<[u8; 32]> {
    let shared = peer.mul_clamped(*secret).to_bytes();
    ensure!(shared != [0u8; 32], "the key exchange gave no secret");
    Ok(shared)
}

fn cipher(key: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(key.into())
}

fn request_key(shared: &[u8; 32]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared)
        .expand(INFO, &mut key)
        .map_err(|_| anyhow!("key derivation failed"))?;
    Ok(key)
}

fn request_aad(reply_key: &[u8; 32], model: &str, stream: bool) -> Vec<u8> {
    [
        REQUEST_DOMAIN,
        &[SUITE],
        reply_key,
        &[0],
        PATH.as_bytes(),
        &[0],
        model.as_bytes(),
        &[0, u8::from(stream)],
    ]
    .concat()
}

fn request_frame(inner: &[u8], unix_secs: u64, request_nonce: &[u8; 16]) -> Result<Vec<u8>> {
    let len = u32::try_from(inner.len()).context("the request is too large")?;
    let mut frame = [
        &[FRAME_VERSION],
        unix_secs.to_be_bytes().as_slice(),
        request_nonce,
        &len.to_be_bytes(),
        inner,
    ]
    .concat();
    frame.resize(padded(REQUEST_HEADER + inner.len(), REQUEST_BLOCK), 0);
    Ok(frame)
}

/// A reply frame's JSON, after checking its padding is canonical and zero.
fn unpad(frame: &[u8]) -> Result<&[u8]> {
    ensure!(frame.len() >= 4, "a reply frame is too short");
    let len = u32::from_be_bytes(frame[..4].try_into()?) as usize;
    let end = len
        .checked_add(4)
        .context("a reply frame's length overflows")?;
    ensure!(
        frame.len() == padded(end, RESPONSE_BLOCK),
        "a reply frame's padding is not canonical"
    );
    ensure!(
        frame[end..].iter().all(|&b| b == 0),
        "a reply frame's padding is not zero"
    );
    Ok(&frame[4..end])
}

/// The client's side of one request: a fresh reply key, bound into every frame.
pub struct Client {
    secret: [u8; 32],
    model: MontgomeryPoint,
    model_key: String,
    /// The model key is one instance's own, so the gateway routes to that instance only.
    ephemeral: bool,
}

impl Client {
    /// For the model's Ed25519 key, in hex, as its attested report gives it.
    pub fn new(model_key: &str) -> Result<Self> {
        Ok(Self {
            secret: random()?,
            model: montgomery(model_key)?,
            model_key: model_key.to_ascii_lowercase(),
            ephemeral: false,
        })
    }

    /// For one instance's own key in NEAR's ephemeral mode, which the request then names.
    pub fn ephemeral(self) -> Self {
        Self {
            ephemeral: true,
            ..self
        }
    }

    fn reply_key(&self) -> [u8; 32] {
        EdwardsPoint::mul_base_clamped(self.secret)
            .compress()
            .to_bytes()
    }

    /// The client's Ed25519 public key, in hex, for `X-Client-Pub-Key`.
    pub fn public_key(&self) -> String {
        hex::encode(self.reply_key())
    }

    pub fn model_key(&self) -> &str {
        &self.model_key
    }

    /// The headers NEAR's gateway needs to route a request to a machine holding the model key.
    pub fn headers(&self) -> Vec<(&'static str, String)> {
        let mode = self
            .ephemeral
            .then(|| ("X-Key-Mode", crate::instance::MODE.to_owned()));
        [
            ("X-Signing-Algo", "ed25519".into()),
            ("X-Client-Pub-Key", self.public_key()),
            ("X-Model-Pub-Key", self.model_key.clone()),
            ("X-Encryption-Version", VERSION.into()),
            ("x-no-aliasing", "true".into()),
        ]
        .into_iter()
        .chain(mode)
        .collect()
    }

    /// Seals a chat request, which names its `model` and may set `stream`, into the only outer
    /// body version 4 allows (`model`, `encrypted_request`, `stream`), with what opens its reply.
    pub fn seal(&self, request: &Value) -> Result<(Value, Opener)> {
        let unix_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.seal_with(request, unix_secs, random()?, &random()?, &random()?)
    }

    fn seal_with(
        &self,
        request: &Value,
        unix_secs: u64,
        request_nonce: [u8; 16],
        ephemeral: &[u8; 32],
        nonce: &[u8; NONCE],
    ) -> Result<(Value, Opener)> {
        let model = request["model"]
            .as_str()
            .context("the request names no model")?;
        let stream = match request.get("stream") {
            None => false,
            Some(Value::Bool(stream)) => *stream,
            Some(_) => bail!("the request's stream is neither true nor false"),
        };
        let shared = shared_secret(ephemeral, &self.model)?;
        let reply_key = self.reply_key();
        let frame = request_frame(&serde_json::to_vec(request)?, unix_secs, &request_nonce)?;
        let aad = request_aad(&reply_key, model, stream);
        let sealed = cipher(&request_key(&shared)?)
            .encrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: &frame,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("encryption failed"))?;
        let public = MontgomeryPoint::mul_base_clamped(*ephemeral);
        let body = json!({
            "model": model,
            "encrypted_request": hex::encode([public.as_bytes(), nonce.as_slice(), &sealed].concat()),
            "stream": stream,
        });
        Ok((
            body,
            Opener {
                shared,
                reply_key,
                request_nonce,
                stream,
            },
        ))
    }
}

/// What opens the reply to one sealed request; the exchange's secret serves this request only.
pub struct Opener {
    shared: [u8; 32],
    reply_key: [u8; 32],
    request_nonce: [u8; 16],
    stream: bool,
}

impl Opener {
    fn response_key(&self, salt: &[u8; SALT]) -> Result<[u8; 32]> {
        let info = [
            RESPONSE_KEY_DOMAIN,
            &[SUITE],
            &self.reply_key,
            &[0],
            &self.request_nonce,
        ]
        .concat();
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(salt), &self.shared)
            .expand(&info, &mut key)
            .map_err(|_| anyhow!("key derivation failed"))?;
        Ok(key)
    }

    fn response_aad(&self, salt: &[u8; SALT], frame: Frame, seq: u64, is_final: bool) -> Vec<u8> {
        [
            RESPONSE_DOMAIN,
            &[SUITE],
            &self.reply_key,
            &[0],
            &self.request_nonce,
            &[0],
            salt,
            &[0],
            PATH.as_bytes(),
            &[0, u8::from(self.stream), 0, frame as u8, 0],
            &seq.to_be_bytes(),
            &[u8::from(is_final)],
        ]
        .concat()
    }

    /// One frame's JSON and the salt it came with; with `pinned`, a different salt is refused.
    fn open(
        &self,
        sealed: &str,
        frame: Frame,
        seq: u64,
        is_final: bool,
        pinned: Option<&[u8; SALT]>,
    ) -> Result<(Value, [u8; SALT])> {
        let bytes = hex::decode(sealed).context("an encrypted frame is not hex")?;
        ensure!(
            bytes.len() >= SALT + NONCE + TAG,
            "an encrypted frame is too short"
        );
        let (salt, rest) = bytes.split_at(SALT);
        let salt: [u8; SALT] = salt.try_into()?;
        if let Some(pinned) = pinned {
            ensure!(&salt == pinned, "the reply's salt changed mid-stream");
        }
        let (nonce, sealed) = rest.split_at(NONCE);
        let aad = self.response_aad(&salt, frame, seq, is_final);
        let plain = cipher(&self.response_key(&salt)?)
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("a reply frame does not decrypt for this request"))?;
        let value = serde_json::from_slice(unpad(&plain)?).context("a reply frame is not JSON")?;
        Ok((value, salt))
    }

    /// Opens a non-streamed answer from its `encrypted_response` alone, ignoring the outer
    /// fields; an answer without one is refused, so a plaintext answer never passes.
    pub fn open_answer(&self, answer: &Value) -> Result<Value> {
        ensure!(!self.stream, "the request was streamed");
        let sealed = answer["encrypted_response"]
            .as_str()
            .context("the answer is not encrypted: no encrypted_response")?;
        Ok(self.open(sealed, Frame::Response, 0, true, None)?.0)
    }

    /// Opens a streamed answer's events in order, each the JSON of one SSE `data:` line before
    /// `[DONE]`: the salt pinned from the first, the stream accepted only once its authenticated
    /// end counts every event; an abort, a plaintext event or a missing end is refused.
    pub fn open_stream<'a>(
        &self,
        events: impl IntoIterator<Item = &'a Value>,
    ) -> Result<Vec<Value>> {
        ensure!(self.stream, "the request was not streamed");
        let mut opened = Vec::new();
        let mut salt = None;
        let mut events = events.into_iter();
        while let Some(event) = events.next() {
            let seq = opened.len() as u64;
            if let Some(sealed) = event["encrypted_event"].as_str() {
                let (chunk, got) = self.open(sealed, Frame::Event, seq, false, salt.as_ref())?;
                salt = Some(got);
                opened.push(chunk);
                continue;
            }
            if let Some(sealed) = event["encrypted_end"].as_str() {
                let (end, _) = self.open(sealed, Frame::End, seq, true, salt.as_ref())?;
                ensure!(
                    end["chunk_count"].as_u64() == Some(seq),
                    "the stream's end counts {} events, {seq} arrived",
                    end["chunk_count"]
                );
                ensure!(events.next().is_none(), "events followed the stream's end");
                return Ok(opened);
            }
            if let Some(sealed) = event["encrypted_abort"].as_str() {
                let (abort, _) = self.open(sealed, Frame::Abort, seq, true, salt.as_ref())?;
                bail!(
                    "the model stopped the stream after {seq} events: {}",
                    abort["error"]
                );
            }
            bail!("a stream event is not encrypted");
        }
        bail!("the stream ended without its authenticated end")
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha512};

    use super::*;

    /// NEAR's shared version 4 vectors (MIT, `e2ee-v4.LICENSE` beside them).
    const VECTORS: &str = include_str!("../tests/fixtures/e2ee-v4.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn suite() -> Value {
        vectors()["suites"]["ed25519"].clone()
    }

    fn bytes<const N: usize>(value: &Value) -> [u8; N] {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    /// The X25519 scalar of an Ed25519 seed, as NEAR's model side derives it.
    fn scalar(seed: &Value) -> [u8; 32] {
        Sha512::digest(bytes::<32>(seed))[..32].try_into().unwrap()
    }

    /// The model's side of a request: the exchange's secret and the inner request, after the
    /// frame's version, padding and length are checked as NEAR's proxy checks them.
    fn model_open(sealed: &str, aad: &[u8]) -> ([u8; 32], u64, [u8; 16], Value) {
        let blob = hex::decode(sealed).unwrap();
        let (public, rest) = blob.split_at(32);
        let (nonce, sealed) = rest.split_at(NONCE);
        let peer = MontgomeryPoint(public.try_into().unwrap());
        let shared = shared_secret(&scalar(&suite()["model_private_key_hex"]), &peer).unwrap();
        let frame = cipher(&request_key(&shared).unwrap())
            .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad })
            .unwrap();
        assert_eq!(frame[0], FRAME_VERSION);
        let len = u32::from_be_bytes(frame[25..29].try_into().unwrap()) as usize;
        assert_eq!(frame.len(), padded(REQUEST_HEADER + len, REQUEST_BLOCK));
        assert!(frame[REQUEST_HEADER + len..].iter().all(|&b| b == 0));
        (
            shared,
            u64::from_be_bytes(frame[1..9].try_into().unwrap()),
            frame[9..25].try_into().unwrap(),
            serde_json::from_slice(&frame[REQUEST_HEADER..REQUEST_HEADER + len]).unwrap(),
        )
    }

    fn client() -> Client {
        let suite = suite();
        Client {
            secret: scalar(&suite["client_private_key_hex"]),
            model: montgomery(suite["model_public_key_hex"].as_str().unwrap()).unwrap(),
            model_key: suite["model_public_key_hex"].as_str().unwrap().into(),
            ephemeral: false,
        }
    }

    fn opener(request: &str, stream: bool) -> Opener {
        let suite = suite();
        Opener {
            shared: bytes(&suite[request]["shared_secret_hex"]),
            reply_key: bytes(&suite["canonical_reply_public_key_hex"]),
            request_nonce: bytes(&suite["request_nonce_hex"]),
            stream,
        }
    }

    fn sealed(field: &str, entry: &Value) -> Value {
        json!({ field: entry["ciphertext_hex"] })
    }

    #[test]
    fn padding_matches_the_vectors() {
        for case in vectors()["padme_cases"].as_array().unwrap() {
            let input = case["input"].as_u64().unwrap() as usize;
            assert_eq!(padme(input) as u64, case["padme"].as_u64().unwrap());
            let request = padded(input, REQUEST_BLOCK) as u64;
            assert_eq!(request, case["req_padded"].as_u64().unwrap());
            let response = padded(input, RESPONSE_BLOCK) as u64;
            assert_eq!(response, case["resp_padded"].as_u64().unwrap());
        }
    }

    #[test]
    fn near_requests_open_with_our_framing() {
        let suite = suite();
        let client = client();
        assert_eq!(
            client.public_key(),
            suite["canonical_reply_public_key_hex"].as_str().unwrap()
        );
        let model = suite["model"].as_str().unwrap();
        for (name, stream) in [("request", false), ("stream_request", true)] {
            let request = &suite[name];
            let aad = request_aad(&client.reply_key(), model, stream);
            assert_eq!(hex::encode(&aad), request["aad_hex"].as_str().unwrap());
            let (shared, unix_secs, nonce, inner) =
                model_open(request["ciphertext_hex"].as_str().unwrap(), &aad);
            assert_eq!(shared, bytes::<32>(&request["shared_secret_hex"]));
            assert_eq!(unix_secs, suite["unix_secs"].as_u64().unwrap());
            assert_eq!(nonce, bytes::<16>(&suite["request_nonce_hex"]));
            assert_eq!(inner, request["inner_json"]);
        }
    }

    #[test]
    fn our_requests_open_on_the_model_side() {
        let suite = suite();
        let client = client();
        let request = &suite["request"]["inner_json"];
        let unix_secs = suite["unix_secs"].as_u64().unwrap();
        let nonce = bytes::<16>(&suite["request_nonce_hex"]);
        let (body, opener) = client
            .seal_with(request, unix_secs, nonce, &[0x66; 32], &[0x77; NONCE])
            .unwrap();
        let keys: std::collections::BTreeSet<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, ["encrypted_request", "model", "stream"].into());
        assert_eq!(body["model"], request["model"]);
        assert_eq!(body["stream"], false);
        let aad = request_aad(&client.reply_key(), body["model"].as_str().unwrap(), false);
        let (shared, opened_secs, opened_nonce, inner) =
            model_open(body["encrypted_request"].as_str().unwrap(), &aad);
        assert_eq!(shared, opener.shared);
        assert_eq!((opened_secs, opened_nonce), (unix_secs, nonce));
        assert_eq!(&inner, request);
    }

    #[test]
    fn near_answers_open() {
        let suite = suite();
        let answer = &suite["json_response"];
        let opened = opener("request", false)
            .open_answer(&sealed("encrypted_response", answer))
            .unwrap();
        assert_eq!(opened, answer["plaintext"]);
        let sse = &suite["sse"];
        let events = sse["events"].as_array().unwrap();
        let stream = [
            sealed("encrypted_event", &events[0]),
            sealed("encrypted_event", &events[1]),
            sealed("encrypted_end", &sse["end"]),
        ];
        let chunks = opener("stream_request", true).open_stream(&stream).unwrap();
        assert_eq!(
            chunks,
            [
                events[0]["plaintext"].clone(),
                events[1]["plaintext"].clone()
            ]
        );
    }

    #[test]
    fn unauthenticated_or_incomplete_answers_are_refused() {
        let suite = suite();
        let plain = json!({ "choices": [{ "message": { "content": "Paris" } }] });
        assert!(opener("request", false).open_answer(&plain).is_err());
        let mut tampered = suite["json_response"]["ciphertext_hex"]
            .as_str()
            .unwrap()
            .to_string();
        tampered.replace_range(tampered.len() - 2.., "00");
        let tampered = json!({ "encrypted_response": tampered });
        assert!(opener("request", false).open_answer(&tampered).is_err());

        let sse = &suite["sse"];
        let events = sse["events"].as_array().unwrap();
        let first = sealed("encrypted_event", &events[0]);
        let second = sealed("encrypted_event", &events[1]);
        let end = sealed("encrypted_end", &sse["end"]);
        let abort = sealed("encrypted_abort", &sse["abort"]);
        let streamed = opener("stream_request", true);
        let refusals = [
            vec![first.clone(), second.clone()],
            vec![second.clone(), first.clone(), end.clone()],
            vec![first.clone(), end.clone()],
            vec![first.clone(), json!({ "choices": [] }), end.clone()],
            vec![first.clone(), second.clone(), end.clone(), first.clone()],
        ];
        for stream in &refusals {
            assert!(streamed.open_stream(stream).is_err());
        }
        let aborted = streamed.open_stream(&[first, abort]).unwrap_err();
        assert!(aborted.to_string().contains("upstream_error"));
    }

    #[test]
    fn every_request_says_version_4() {
        let client = client();
        let headers = client.headers();
        assert!(headers.contains(&("X-Encryption-Version", "4".to_string())));
        assert!(headers.contains(&("X-Model-Pub-Key", client.model_key.clone())));
        assert!(!headers.iter().any(|(name, _)| *name == "X-Key-Mode"));
        let request = json!({ "model": "m", "messages": [], "stream": "yes" });
        assert!(client.seal(&request).is_err());
    }

    #[test]
    fn an_instance_s_own_key_is_named_as_ephemeral() {
        let headers = client().ephemeral().headers();
        assert!(headers.contains(&("X-Key-Mode", "ephemeral".to_string())));
        assert!(headers.contains(&("X-Encryption-Version", "4".to_string())));
    }

    #[test]
    fn bad_keys_are_refused() {
        assert!(montgomery("00").is_err());
        let identity = format!("01{}", "00".repeat(31));
        assert!(montgomery(&identity).is_err());
        let zero = MontgomeryPoint(bytes(&vectors()["non_contributory_x25519_pub_hex"]));
        assert!(shared_secret(&[0x55; 32], &zero).is_err());
    }
}
