use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use reqwest::StatusCode;
use reqwest::header::CONTENT_TYPE;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::feed::Checkpoint;
use crate::fetch::{USER_AGENT, capped};

/// Read and compared, so one provider cannot show a different mirror; `--rpc` replaces them.
pub const RPCS: [&str; 3] = [
    "test.rpc.fastnear.com",
    "testnet-rpc.intea.rs",
    "api.zan.top/near-testnet",
];
/// The fewest providers that must answer, every answer alike, for the mirror to be read.
pub const QUORUM: usize = 2;
/// The contract returns at most this many entries per call.
const PAGE: u64 = 20;
/// A provider that answers 429 is asked again this many times, after this long, before it counts as silent.
const RETRIES: u32 = 2;
const RETRY_AFTER: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub seq: u64,
    pub sha256: String,
}

/// What one provider says about the contract at the shared block height.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct State {
    pub code_hash: String,
    /// Access keys on the contract account; none means nobody can change its code.
    pub keys: usize,
    /// The feed keys the contract was created with, sorted.
    pub kids: Vec<String>,
    /// The second mirror's last entry signed by P-256 alone, read when the feed has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Head>,
    pub head: Option<Head>,
}

#[derive(Deserialize)]
struct FeedKey {
    kid: String,
    /// Set by the second mirror for an ML-DSA-65 key an entry added.
    #[serde(default)]
    added_by: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct Provider {
    pub rpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip)]
    entries: Vec<String>,
}

#[cfg(test)]
impl Provider {
    pub fn answered(rpc: &str, state: Option<State>, error: Option<&str>) -> Self {
        Self {
            rpc: rpc.to_owned(),
            state,
            error: error.map(str::to_owned),
            entries: Vec::new(),
        }
    }
}

/// The providers' answers at one block height, and the contract's state and entries if at least
/// [`QUORUM`] answered and every answer agrees.
pub struct Observation {
    pub height: u64,
    pub providers: Vec<Provider>,
    pub agreed: Option<(State, Vec<String>)>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Standing {
    InSync,
    /// The mirror lacks these entries of the feed; anyone may append them.
    Behind {
        missing: Vec<u64>,
    },
    /// The mirror holds entries this feed lacks: the feed shown here is old or cut short.
    Ahead {
        mirror: u64,
        feed: u64,
    },
    /// The mirror's head differs from the feed's entry with the same sequence number.
    Forked {
        seq: u64,
    },
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub contract: String,
    pub height: u64,
    pub providers: Vec<Provider>,
    pub agree: bool,
    pub locked: bool,
    pub same_keys: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_checkpoint: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standing: Option<Standing>,
    pub ok: bool,
}

/// Where the feed stands against the mirror's head. Each entry names the hash of the one before,
/// so equal hashes at the head's sequence number mean equal histories up to it.
pub fn compare(mirror: Option<&Head>, local: &[String]) -> Standing {
    let feed = local.len() as u64;
    let Some(head) = mirror else {
        return match feed {
            0 => Standing::InSync,
            _ => Standing::Behind {
                missing: (1..=feed).collect(),
            },
        };
    };
    if head.seq > feed {
        return Standing::Ahead {
            mirror: head.seq,
            feed,
        };
    }
    let matches = head
        .seq
        .checked_sub(1)
        .and_then(|i| local.get(i as usize))
        .is_some_and(|h| *h == head.sha256);
    match (matches, head.seq == feed) {
        (false, _) => Standing::Forked { seq: head.seq },
        (true, true) => Standing::InSync,
        (true, false) => Standing::Behind {
            missing: (head.seq + 1..=feed).collect(),
        },
    }
}

pub fn valid_account(id: &str) -> bool {
    (2..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// `host` or `host/path`, reached over HTTPS: no scheme, port, query or `..`.
fn valid_rpc(rpc: &str) -> bool {
    let (host, path) = rpc.split_once('/').unwrap_or((rpc, ""));
    host.contains('.')
        && !host.starts_with(['.', '-'])
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b))
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

/// The providers to read: the built-in ones, or those given, each valid and at least [`QUORUM`] distinct.
pub fn providers(given: &[String]) -> Result<Vec<String>> {
    if given.is_empty() {
        return Ok(RPCS.map(str::to_owned).to_vec());
    }
    if let Some(bad) = given.iter().find(|rpc| !valid_rpc(rpc)) {
        bail!("--rpc {bad}: give a host or host/path, without https://");
    }
    let distinct: std::collections::BTreeSet<&String> = given.iter().collect();
    ensure!(
        distinct.len() >= QUORUM,
        "--rpc names {} distinct provider(s); at least {QUORUM} are compared",
        distinct.len()
    );
    Ok(given.to_vec())
}

/// The contract's state and entries if at least [`QUORUM`] providers answered and every answer is the same.
fn agreeing(providers: &[Provider]) -> Option<(State, Vec<String>)> {
    let mut answers = providers.iter().filter(|p| p.state.is_some());
    let first = answers.next()?;
    let mut count = 1;
    for p in answers {
        if p.state != first.state || p.entries != first.entries {
            return None;
        }
        count += 1;
    }
    let state = first.state.clone()?;
    (count >= QUORUM).then(|| (state, first.entries.clone()))
}

async fn call(client: &reqwest::Client, rpc: &str, method: &str, params: Value) -> Result<Value> {
    let body =
        json!({ "jsonrpc": "2.0", "id": "sealed-review", "method": method, "params": params });
    let body = serde_json::to_vec(&body)?;
    let mut retries = 0;
    let response = loop {
        let response = client
            .post(format!("https://{rpc}/"))
            .header(CONTENT_TYPE, "application/json")
            .body(body.clone())
            .send()
            .await?;
        if response.status() != StatusCode::TOO_MANY_REQUESTS || retries == RETRIES {
            break response.error_for_status()?;
        }
        retries += 1;
        tokio::time::sleep(RETRY_AFTER).await;
    };
    let mut answer: Value = serde_json::from_str(&capped(response).await?)?;
    if let Some(error) = answer.get("error") {
        bail!("{error}");
    }
    let result = answer["result"].take();
    if let Some(error) = result.get("error") {
        bail!("{error}");
    }
    Ok(result)
}

async fn final_height(client: &reqwest::Client, rpc: &str) -> Result<u64> {
    let block = call(client, rpc, "block", json!({ "finality": "final" }))
        .await
        .with_context(|| format!("{rpc}: latest final block"))?;
    block["header"]["height"]
        .as_u64()
        .with_context(|| format!("{rpc}: block: no height"))
}

struct At<'a> {
    client: &'a reqwest::Client,
    rpc: &'a str,
    contract: &'a str,
    height: u64,
    /// Read the second mirror's checkpoint; the first has none.
    checkpointed: bool,
}

impl At<'_> {
    async fn query(&self, request: &str) -> Result<Value> {
        let params = json!({ "request_type": request, "block_id": self.height, "account_id": self.contract });
        call(self.client, self.rpc, "query", params).await
    }

    async fn view<T: DeserializeOwned>(&self, method: &str, args: Value) -> Result<T> {
        let params = json!({
            "request_type": "call_function",
            "block_id": self.height,
            "account_id": self.contract,
            "method_name": method,
            "args_base64": STANDARD.encode(serde_json::to_vec(&args)?),
        });
        let result = call(self.client, self.rpc, "query", params).await?;
        let bytes: Vec<u8> = serde_json::from_value(result["result"].clone())
            .with_context(|| format!("{method}: no result bytes"))?;
        serde_json::from_slice(&bytes).with_context(|| format!("{method}: unexpected answer"))
    }

    /// At most three requests at once: a public provider may refuse a larger burst from one client.
    async fn read(&self) -> Result<(State, Vec<String>)> {
        let (account, keys, feed_keys) = tokio::try_join!(
            self.query("view_account"),
            self.query("view_access_key_list"),
            self.view::<Vec<FeedKey>>("feed_keys", json!({})),
        )?;
        let (head, mut entries) = tokio::try_join!(
            self.view::<Option<Head>>("head", json!({})),
            self.view::<Vec<String>>("entries", json!({ "from": 1, "limit": PAGE })),
        )?;
        let count = head.as_ref().map_or(0, |h| h.seq);
        for from in (1 + PAGE..=count).step_by(PAGE as usize) {
            let page: Vec<String> = self
                .view("entries", json!({ "from": from, "limit": PAGE }))
                .await?;
            entries.extend(page);
        }
        ensure!(
            entries.len() as u64 == count,
            "{count} entries announced, {} returned",
            entries.len()
        );
        let checkpoint = match self.checkpointed {
            true => Some(self.view::<Head>("checkpoint", json!({})).await?),
            false => None,
        };
        let created = feed_keys.into_iter().filter(|k| k.added_by.is_none());
        let state = State {
            code_hash: account["code_hash"]
                .as_str()
                .context("view_account: no code_hash")?
                .to_owned(),
            keys: keys["keys"]
                .as_array()
                .context("view_access_key_list: no keys")?
                .len(),
            kids: sorted(created.map(|k| k.kid).collect()),
            checkpoint,
            head,
        };
        Ok((state, entries))
    }
}

fn silent(rpc: &str, error: &anyhow::Error) -> Provider {
    Provider {
        rpc: rpc.to_owned(),
        state: None,
        error: Some(format!("{error:#}")),
        entries: Vec::new(),
    }
}

async fn provider(
    client: &reqwest::Client,
    rpc: &str,
    contract: &str,
    height: u64,
    checkpointed: bool,
) -> Provider {
    let at = At {
        client,
        rpc,
        contract,
        height,
        checkpointed,
    };
    match at.read().await {
        Ok((state, entries)) => Provider {
            rpc: rpc.to_owned(),
            state: Some(state),
            error: None,
            entries,
        },
        Err(e) => silent(rpc, &e),
    }
}

async fn concurrently<T: Send + 'static>(
    tasks: impl IntoIterator<Item = impl Future<Output = T> + Send + 'static>,
) -> Result<Vec<T>> {
    let handles: Vec<_> = tasks.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        out.push(handle.await?);
    }
    Ok(out)
}

/// Reads the contract and all its entries from every provider at once, at the lowest final height
/// among those that answer; and the second mirror's checkpoint if `checkpointed`.
pub async fn observe(contract: &str, checkpointed: bool, rpcs: &[String]) -> Result<Observation> {
    ensure!(
        valid_account(contract),
        "{contract} is not a NEAR account id"
    );
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .user_agent(USER_AGENT)
        .build()?;
    let heights = concurrently(rpcs.iter().map(|rpc| {
        let (client, rpc) = (client.clone(), rpc.clone());
        async move { final_height(&client, &rpc).await }
    }))
    .await?;
    let reached = heights.iter().filter(|h| h.is_ok()).count();
    if reached < QUORUM {
        let errors: Vec<String> = heights
            .iter()
            .filter_map(|h| h.as_ref().err().map(|e| format!("{e:#}")))
            .collect();
        bail!(
            "{reached} of {} providers reached, {QUORUM} needed: {}",
            rpcs.len(),
            errors.join("; ")
        );
    }
    let height = heights
        .iter()
        .filter_map(|h| h.as_ref().ok().copied())
        .min()
        .context("no height")?;
    let providers = concurrently(rpcs.iter().zip(heights).map(|(rpc, h)| {
        let (client, rpc, contract) = (client.clone(), rpc.clone(), contract.to_owned());
        async move {
            match h {
                Ok(_) => provider(&client, &rpc, &contract, height, checkpointed).await,
                Err(e) => silent(&rpc, &e),
            }
        }
    }))
    .await?;
    let agreed = agreeing(&providers);
    Ok(Observation {
        height,
        providers,
        agreed,
    })
}

pub fn sorted(mut kids: Vec<String>) -> Vec<String> {
    kids.sort();
    kids
}

/// Whether the mirror holds the feed's checkpoint; always, for a feed without one.
pub fn same_checkpoint(state: &State, checkpoint: Option<&Checkpoint>) -> bool {
    checkpoint.is_none_or(|c| {
        state
            .checkpoint
            .as_ref()
            .is_some_and(|h| (h.seq, h.sha256.as_str()) == (c.seq, c.sha256.as_str()))
    })
}

/// The mirror against a local feed's keys, checkpoint and entry hashes.
pub async fn check(
    contract: &str,
    kids: Vec<String>,
    checkpoint: Option<&Checkpoint>,
    local: &[String],
    rpcs: &[String],
) -> Result<Report> {
    let kids = sorted(kids);
    let Observation {
        height,
        providers,
        agreed,
    } = observe(contract, checkpoint.is_some(), rpcs).await?;
    let state = agreed.map(|(s, _)| s);
    let locked = state.as_ref().is_some_and(|s| s.keys == 0);
    let same_keys = state.as_ref().is_some_and(|s| s.kids == kids);
    let same_checkpoint = checkpoint.map(|_| {
        state
            .as_ref()
            .is_some_and(|s| same_checkpoint(s, checkpoint))
    });
    let standing = state.as_ref().map(|s| compare(s.head.as_ref(), local));
    let ok =
        locked && same_keys && same_checkpoint != Some(false) && standing == Some(Standing::InSync);
    Ok(Report {
        contract: contract.to_owned(),
        height,
        providers,
        agree: state.is_some(),
        locked,
        same_keys,
        same_checkpoint,
        standing,
        ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(n: usize) -> Vec<String> {
        (1..=n).map(|i| format!("{i:064x}")).collect()
    }

    fn head(seq: u64, sha256: String) -> Head {
        Head { seq, sha256 }
    }

    #[test]
    fn feed_against_mirror() {
        let feed = local(3);
        assert_eq!(compare(None, &[]), Standing::InSync);
        assert_eq!(
            compare(None, &feed),
            Standing::Behind {
                missing: vec![1, 2, 3]
            }
        );
        assert_eq!(
            compare(Some(&head(3, feed[2].clone())), &feed),
            Standing::InSync
        );
        assert_eq!(
            compare(Some(&head(1, feed[0].clone())), &feed),
            Standing::Behind {
                missing: vec![2, 3]
            }
        );
        assert_eq!(
            compare(Some(&head(4, "ff".into())), &feed),
            Standing::Ahead { mirror: 4, feed: 3 }
        );
        assert_eq!(
            compare(Some(&head(2, feed[0].clone())), &feed),
            Standing::Forked { seq: 2 }
        );
        assert_eq!(
            compare(Some(&head(0, String::new())), &feed),
            Standing::Forked { seq: 0 }
        );
    }

    #[test]
    fn the_second_mirrors_keys_and_checkpoint() {
        let first: Vec<FeedKey> =
            serde_json::from_str(r#"[{"kid":"a","public_key":"02","retired_by":null}]"#).unwrap();
        assert_eq!(first[0].added_by, None);
        let second: Vec<FeedKey> = serde_json::from_str(
            r#"[{"alg":"ES256","kid":"a","public_key":"02","added_by":null,"retired_by":null},
                {"alg":"ML-DSA-65","kid":"c","public_key":"00","added_by":7,"retired_by":null}]"#,
        )
        .unwrap();
        let created: Vec<&str> = second
            .iter()
            .filter(|k| k.added_by.is_none())
            .map(|k| k.kid.as_str())
            .collect();
        assert_eq!(created, ["a"]);

        let checkpoint: Checkpoint = format!("44:{}", "ab".repeat(32)).parse().unwrap();
        let mut state = State {
            code_hash: "code".into(),
            keys: 0,
            kids: Vec::new(),
            checkpoint: None,
            head: None,
        };
        assert!(same_checkpoint(&state, None));
        assert!(!same_checkpoint(&state, Some(&checkpoint)));
        state.checkpoint = Some(head(44, "ab".repeat(32)));
        assert!(same_checkpoint(&state, Some(&checkpoint)));
        state.checkpoint = Some(head(43, "ab".repeat(32)));
        assert!(!same_checkpoint(&state, Some(&checkpoint)));
    }

    fn state(head: u64) -> State {
        State {
            code_hash: "code".into(),
            keys: 0,
            kids: vec!["a".into()],
            checkpoint: None,
            head: Some(Head {
                seq: head,
                sha256: "ab".repeat(32),
            }),
        }
    }

    #[test]
    fn two_answers_alike_are_needed_and_none_may_differ() {
        let up = |rpc, head| Provider::answered(rpc, Some(state(head)), None);
        let down = |rpc| Provider::answered(rpc, None, Some("429"));
        let all = agreeing(&[up("a", 46), up("b", 46), up("c", 46)]);
        assert_eq!(all.map(|(s, _)| s), Some(state(46)));
        assert!(agreeing(&[up("a", 46), down("b"), up("c", 46)]).is_some());
        assert!(agreeing(&[down("a"), up("b", 46), up("c", 46)]).is_some());
        assert!(agreeing(&[up("a", 46), down("b"), down("c")]).is_none());
        assert!(agreeing(&[up("a", 46), up("b", 46), up("c", 45)]).is_none());
        assert!(agreeing(&[up("a", 45), down("b"), up("c", 46)]).is_none());
        assert!(agreeing(&[down("a"), down("b")]).is_none());
        assert!(agreeing(&[]).is_none());
    }

    #[test]
    fn rpc_replaces_the_providers() {
        let built_in = providers(&[]).unwrap();
        assert_eq!(built_in.len(), 3);
        assert!(
            !built_in
                .iter()
                .any(|r| r.contains("archival-rpc.testnet.near.org"))
        );
        let given = [
            "rpc.testnet.fastnear.com".to_owned(),
            "api.zan.top/near-testnet".to_owned(),
        ];
        assert_eq!(providers(&given).unwrap(), given);
        let one = ["a.example".to_owned(), "a.example".to_owned()];
        assert!(format!("{:#}", providers(&one).unwrap_err()).contains("1 distinct"));
        for bad in [
            "https://a.example",
            "a.example:8443",
            "a.example/x?y=1",
            "a.example/../b",
            "localhost",
            "A.example",
            ".a.example",
        ] {
            assert!(
                providers(&[bad.to_owned(), "b.example".to_owned()]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn account_ids() {
        assert!(valid_account("feed-mirror.testnet"));
        assert!(!valid_account("Feed.testnet"));
        assert!(!valid_account("a\"b.testnet"));
        assert!(!valid_account("x"));
    }
}
