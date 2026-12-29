use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::Value;

mod attributes;
mod binding;
mod bundle;
mod compose;
mod correction;
mod deploy;
mod diff;
mod drift;
mod e2ee;
mod envelope;
mod events;
mod feed;
mod fetch;
mod gate;
mod gateway;
mod gpu;
mod history;
mod image;
mod instance;
mod kms;
mod launcher;
mod measure;
mod mirror;
mod models;
mod moment;
mod ohttp;
mod pq;
mod profile;
mod provenance;
mod quote;
mod registry;
mod report;
mod review;
mod routes;
mod style;
mod verdict;

#[derive(Parser)]
#[command(
    version,
    about = "Checks a NEAR AI model endpoint's attestation, link by link"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Fetch reports from a direct model host with fresh nonces until no new machine appears, and save one bundle per machine
    Fetch {
        /// The model host, e.g. `<model>.completions.near.ai`; through NEAR's gateway, use `gateway fetch`
        #[arg(long)]
        host: String,
        /// Directory for `sweep.json` and one `machine-N.json` bundle per machine; machines of earlier sweeps stay for 24 hours
        #[arg(long)]
        out: PathBuf,
        /// Most report fetches to make
        #[arg(long, default_value_t = 12)]
        tries: u32,
        /// Stop after this many fetches in a row reach no new machine
        #[arg(long, default_value_t = 4)]
        quiet: u32,
        /// Saved `drift` output: keep fetching, up to `--tries`, until every machine it reached on this host is reached again
        #[arg(long)]
        expect: Option<PathBuf>,
    },
    /// Fetch the dstack OS image a bundle declares into the cache, checked against its hash
    Image {
        bundle: PathBuf,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Check a saved bundle offline and print the review as JSON
    Check {
        bundle: PathBuf,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Check two saved bundles of one endpoint offline and print what changed as JSON
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Verify GitHub's saved build attestations for an image offline and print what built it as JSON
    Provenance {
        /// GitHub's answer for `/repos/<repository>/attestations/sha256:<digest>`, saved
        answer: PathBuf,
        /// The image, pinned by digest (`docker.io/nearaidev/cloud-api@sha256:…`)
        #[arg(long)]
        image: String,
    },
    /// What a saved bundle's launcher log left running at a moment (UTC), or what changed between two, as JSON
    At {
        /// A saved bundle (`machine-N.json`) or gateway answer
        bundle: PathBuf,
        /// The moment, in UTC: `2026-11-06`, `2026-11-06T12:00` or `2026-11-06T12:00:00Z`
        #[arg(long, required_unless_present = "from", conflicts_with = "from")]
        time: Option<moment::Moment>,
        /// With `--to`: the actions logged between two moments, and what they changed
        #[arg(long, requires = "to")]
        from: Option<moment::Moment>,
        #[arg(long, requires = "from")]
        to: Option<moment::Moment>,
    },
    /// Review every machine of a fetch directory and write the next feed entry, unsigned
    Draft {
        sweep: PathBuf,
        /// Saved `drift` output: refuse a bundle fetched before drift saw its machine change
        #[arg(long)]
        drift: Option<PathBuf>,
        /// Leave out machines fetched this many hours ago or earlier
        #[arg(long, default_value_t = 24, value_parser = clap::value_parser!(u64).range(1..=24))]
        max_age: u64,
        #[command(flatten)]
        feed: FeedArgs,
        #[command(flatten)]
        images: ImageArgs,
        #[command(flatten)]
        announce: AnnounceArgs,
    },
    /// Review an entry's own evidence again and write the unsigned entry that corrects it
    Correct {
        seq: u64,
        /// The entry's evidence, as `draft` was given it: the fetch directory of a direct entry, or
        /// the answer directory of each of a gateway entry's routes
        #[arg(required = true, value_name = "EVIDENCE")]
        dirs: Vec<PathBuf>,
        /// The mistaken words, exactly as the entry has them
        #[arg(long)]
        said: String,
        /// What is true instead, in whole sentences
        #[arg(long)]
        truth: String,
        /// What caused the mistake and which release fixes it, in one sentence
        #[arg(long)]
        cause: String,
        /// The correction changes a check's result or a status; without this such a change is refused
        #[arg(long)]
        changes_result: bool,
        #[command(flatten)]
        feed: FeedArgs,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Write an unsigned entry that takes an earlier one's verdict back: status `none` for it and
    /// every machine in it, until `correct` or a new verdict follows
    Withdraw {
        seq: u64,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        feed: FeedArgs,
    },
    /// Write an unsigned last entry for a host the feed reviews: status `none`, with why it ended
    End {
        host: String,
        #[arg(long)]
        reason: String,
        /// The feed name clients use instead, e.g. `cloud-api.near.ai/z-ai/glm-5.3-flash`
        #[arg(long)]
        successor: Option<String>,
        #[command(flatten)]
        feed: FeedArgs,
    },
    /// Write an unsigned entry that retires a feed key, for another key to sign
    Retire {
        /// The key id to retire, as `watcher verify` lists it
        kid: String,
        #[arg(long)]
        reason: String,
        #[command(flatten)]
        feed: FeedArgs,
    },
    /// Join a draft and its YubiKey signature into the next feed entry, after checking both
    Seal {
        draft: PathBuf,
        signature: PathBuf,
        #[command(flatten)]
        feed: FeedArgs,
    },
    /// Verify every feed entry and summarise the current verdict per host; JSON on stdout when piped or with `--json`
    Verify {
        #[command(flatten)]
        feed: FeedArgs,
        /// Print the JSON on stdout even when it is a terminal
        #[arg(long)]
        json: bool,
    },
    /// Compare the feed with its NEAR testnet mirror, read from several RPC providers; JSON on stdout when piped or with `--json`
    Mirror {
        /// The mirror contract's account, e.g. `<name>.testnet`
        #[arg(long)]
        contract: String,
        #[command(flatten)]
        feed: FeedArgs,
        #[arg(long = "rpc", help = RPC_HELP)]
        rpcs: Vec<String>,
        /// Print the JSON, with the feed key ids and code hashes, on stdout even when it is a terminal
        #[arg(long)]
        json: bool,
    },
    /// Fetch each unexpired verdict's host again, ended hosts aside, without a key, and report every reviewed machine whose workload or boot measurements changed
    Drift {
        #[command(flatten)]
        feed: FeedArgs,
        /// Most report fetches per host reached directly
        #[arg(long, default_value_t = 6)]
        tries: u32,
        /// Stop after this many fetches in a row reach no new machine
        #[arg(long, default_value_t = 3)]
        quiet: u32,
        /// Print the JSON on stdout even when it is a terminal
        #[arg(long)]
        json: bool,
    },
    /// List NEAR's sealed models from the gateway's catalog, grouped by the machine each answer names, without a key; JSON on stdout when piped or with `--json`
    Models {
        /// Read a run `--save` wrote instead of fetching
        #[arg(long, conflicts_with = "save")]
        from: Option<PathBuf>,
        /// Write the catalog and every answer as received, to list again offline or compare later
        #[arg(long)]
        save: Option<PathBuf>,
        /// An earlier saved run: name the models and machines that came or went, and fail if any did
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Print the JSON on stdout even when it is a terminal
        #[arg(long)]
        json: bool,
    },
    /// Read the feed from its mirror and say whether a request to the host may be sent, and to which machines
    Gate {
        #[command(flatten)]
        gate: GateArgs,
    },
    /// Send one chat request through the gate, only to a machine the current verdict reviewed (reads NEARAI_API_KEY)
    Ask {
        #[command(flatten)]
        gate: GateArgs,
        /// The model to ask; a gateway route names its own, so this is needed only for a direct host
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        prompt: String,
        /// Ask for a streamed answer; it is accepted only once its authenticated end arrives
        #[arg(long)]
        stream: bool,
        /// Write the exact request and answer bytes, still encrypted, and NEAR's signature for them to this file
        #[arg(long)]
        save: Option<PathBuf>,
        /// Through the gateway, encrypt to the model key every instance shares instead of one
        /// reviewed instance's own key, checked against the entry's evidence
        #[arg(long)]
        shared_key: bool,
        /// Where each entry's evidence is released, for the Intel collateral an instance's own key is checked with
        #[arg(long, default_value = history::RELEASES)]
        evidence: String,
    },
    /// NEAR's gateway (cloud-api.near.ai): fetch its answer for a model, its images, or check it offline
    Gateway {
        #[command(subcommand)]
        command: GatewayCommand,
    },
    /// The feed's post-quantum keys: make one, or sign a draft with one before the YubiKey signs it
    Pq {
        #[command(subcommand)]
        command: PqCommand,
    },
}

#[derive(Subcommand)]
enum PqCommand {
    /// Make a key: `<out>.key`, sealed under a passphrase asked twice, and `<out>-public.pem`
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// ML-DSA-65 signs every entry after the checkpoint; SLH-DSA-SHA2-128s, a hash-based
        /// signature, every entry once an entry adds one of its keys
        #[arg(long, value_enum, default_value = "ml-dsa-65")]
        alg: pq::Alg,
    },
    /// Add the key's signature to a draft, in place, before the YubiKey signs it
    Sign {
        draft: PathBuf,
        /// The key file `pq keygen` wrote; its passphrase is asked for
        #[arg(long)]
        key_file: PathBuf,
    },
}

#[derive(Subcommand)]
enum GatewayCommand {
    /// Fetch the gateway's attestation answer with a fresh nonce, no API key, and the evidence it needs
    Fetch {
        /// The model's id in the gateway's catalog, e.g. `z-ai/glm-5.3-flash`; `models` lists the sealed ones
        #[arg(long)]
        model: String,
        /// Directory for the model's gateway answers, one `answer-<time>.json` each; answers stay for 24 hours
        #[arg(long)]
        out: PathBuf,
    },
    /// Fetch the dstack OS images the gateway and its candidates declare into the cache
    Image {
        /// A directory `gateway fetch` fills, for the images of every answer kept in it, or one saved answer
        answers: PathBuf,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Check the newest answer of a directory `gateway fetch` fills (or one saved answer) offline and print the review as JSON
    Check {
        answers: PathBuf,
        /// The previous gateway entry's evidence (its `gateway.json`, or a directory of answers): name what changed in the gateway's compose since, under `since_previous`
        #[arg(long)]
        previous: Option<PathBuf>,
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Review the newest answer of each directory `gateway fetch` fills, one per model in the feed's routes, and write the next feed entry, unsigned: one entry for one route, or from method 2, which this release does not draft by, one entry for the gateway with a section per route
    Draft {
        #[arg(required = true)]
        answers: Vec<PathBuf>,
        #[command(flatten)]
        feed: FeedArgs,
        #[command(flatten)]
        images: ImageArgs,
        #[command(flatten)]
        announce: Box<AnnounceArgs>,
    },
}

#[derive(clap::Args)]
struct GateArgs {
    /// The feed name: `cloud-api.near.ai/<model id>` for the route through NEAR's gateway, or a direct host
    #[arg(long)]
    host: String,
    /// The mirror contract's account, e.g. `<name>.testnet`
    #[arg(long)]
    contract: String,
    /// The feed's public keys (PEM), one `--key` each: P-256, and ML-DSA-65 with `--checkpoint`
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    /// `<seq>:<sha256>` of the last entry signed by P-256 alone; every later entry needs an ML-DSA-65 signature too
    #[arg(long)]
    checkpoint: Option<feed::Checkpoint>,
    /// Also let `warning` verdicts through
    #[arg(long, value_parser = ["warning"])]
    accept: Option<String>,
    #[arg(long = "rpc", help = RPC_HELP)]
    rpcs: Vec<String>,
}

const RPC_HELP: &str = "A NEAR testnet RPC provider to read the mirror from, `host` or `host/path` over HTTPS, \
     one `--rpc` each, replacing the built-in test.rpc.fastnear.com, testnet-rpc.intea.rs and \
     api.zan.top/near-testnet; at least two must answer, and every answer must agree";

impl GateArgs {
    async fn admit(&self) -> Result<gate::Admission> {
        let keys = feed::Keys::read(&self.keys, self.checkpoint.clone())?;
        let rpcs = mirror::providers(&self.rpcs)?;
        let policy = gate::Policy {
            accept_warning: self.accept.is_some(),
        };
        gate::gate(&self.host, &self.contract, keys, policy, now()?, &rpcs).await
    }
}

#[derive(clap::Args)]
struct ImageArgs {
    /// Extracted dstack OS image (ovmf.fd, bzImage, initramfs.cpio.gz, metadata.json, sha256sum.txt);
    /// overrides the cache
    #[arg(long)]
    image_dir: Option<PathBuf>,
    /// Image cache, one directory per os_image_hash [default: ~/.cache/sealed-review/images]
    #[arg(long)]
    cache: Option<PathBuf>,
}

impl ImageArgs {
    fn cache(&self) -> Result<PathBuf> {
        self.cache.clone().map_or_else(image::default_cache, Ok)
    }

    fn images(&self) -> Result<image::Images> {
        Ok(match &self.image_dir {
            Some(dir) => image::Images::Dir(dir.clone()),
            None => image::Images::Cache(self.cache()?),
        })
    }
}

#[derive(clap::Args)]
struct FeedArgs {
    /// Feed directory: `000001.jwt`, `000002.jwt`, …
    #[arg(long)]
    feed: PathBuf,
    /// The feed's public keys (PEM), one `--key` each: P-256 as each YubiKey exported its key, the
    /// first one not retired signing new drafts; and ML-DSA-65 with `--checkpoint`
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    /// `<seq>:<sha256>` of the last entry signed by P-256 alone; every later entry needs an ML-DSA-65 signature too
    #[arg(long)]
    checkpoint: Option<feed::Checkpoint>,
    /// Where each entry's evidence is released (`<base>/feed-<seq>/evidence-<seq>.tar.gz` and
    /// `SHA256SUMS`), for `draft` and `drift` to compare launcher logs with the current entry's
    #[arg(long, default_value = history::RELEASES)]
    evidence: String,
}

impl FeedArgs {
    fn open(&self) -> Result<feed::Feed> {
        feed::Feed::open(
            &self.feed,
            feed::Keys::read(&self.keys, self.checkpoint.clone())?,
        )
    }
}

#[derive(clap::Args)]
struct AnnounceArgs {
    /// Announce in this entry that every entry from `--method-from` on follows this method version
    #[arg(long, requires_all = ["method_from", "method_page"])]
    announce_method: Option<u32>,
    /// When the announced method applies, in Unix seconds: at least 7 days after this entry
    #[arg(long, requires = "announce_method")]
    method_from: Option<u64>,
    /// Where the announced method is described, such as METHOD.md at its release tag
    #[arg(long, requires = "announce_method")]
    method_page: Option<String>,
    /// An ML-DSA-65 or SLH-DSA-SHA2-128s public key (PEM) that joins the feed with this entry,
    /// after the checkpoint; it signs the draft beside the feed's keys
    #[arg(long, requires = "add_reason")]
    add_key: Option<PathBuf>,
    /// Why the key joins, such as "ML-DSA-65 YubiKey C replaces software key 1"
    #[arg(long, requires = "add_key")]
    add_reason: Option<String>,
    /// A post-quantum key id, as `watcher verify` lists it, that stops signing with this entry;
    /// another of the feed's keys of its type signs the draft
    #[arg(long, requires = "drop_reason")]
    drop_key: Option<String>,
    /// Why the key stops, such as "replaced by YubiKey C"
    #[arg(long, requires = "drop_key")]
    drop_reason: Option<String>,
}

impl AnnounceArgs {
    fn apply(&self, claims: &mut serde_json::Value) -> Result<()> {
        if let (Some(kid), Some(reason)) = (&self.drop_key, &self.drop_reason) {
            feed::Feed::drop_key(claims, kid, reason)?;
            eprintln!("drops key {kid}: {reason}");
        }
        if let (Some(path), Some(reason)) = (&self.add_key, &self.add_reason) {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let key = pq::Public::from_pem(&text)?;
            feed::Feed::add_key(claims, &key, reason)?;
            eprintln!("adds {} key {}: {reason}", key.alg.name(), key.kid);
        }
        let (Some(version), Some(from), Some(page)) =
            (self.announce_method, self.method_from, &self.method_page)
        else {
            return Ok(());
        };
        let next = feed::MethodNext {
            version,
            from,
            page: page.clone(),
        };
        feed::Feed::announce(claims, &next)?;
        eprintln!("announces method {version} from {from}: {page}");
        Ok(())
    }
}

/// The launcher logs behind a host's current entry, from that entry's released evidence.
async fn previous(evidence: &str, current: Option<&feed::Current>) -> history::Previous {
    let previous = history::previous(evidence, current).await;
    if let history::Previous::Unavailable { seq, why } = &previous {
        eprintln!(
            "entry {seq}'s evidence could not be read, so launcher logs are not compared: {why}"
        );
    }
    previous
}

/// Each launcher log check that did not pass, one line per machine.
fn continuity(reviews: &[&review::Review]) {
    for review in reviews {
        let open = review
            .checks
            .iter()
            .filter(|c| c.id == "launcher_log_continuous" && c.status != verdict::Status::Pass);
        for check in open {
            eprintln!(
                "{}: launcher log {:?}, {}",
                &review.facts.instance_id[..review.facts.instance_id.len().min(8)],
                check.status,
                check.detail
            );
        }
    }
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn reviewed(path: &Path, images: &image::Images) -> Result<(bundle::Bundle, review::Review)> {
    let bundle = bundle::Bundle::read(path)?;
    let review = review::review(&bundle, images)?;
    Ok((bundle, review))
}

fn problems(bundle: &bundle::Bundle) -> String {
    let mut problems: Vec<String> = bundle
        .collateral
        .iter()
        .filter_map(|c| {
            let error = c.error.as_ref()?;
            Some(format!("collateral {:?}/{:?}: {error}", c.source, c.stream))
        })
        .collect();
    if let Some(error) = bundle.gpu.as_ref().and_then(|g| g.error.as_ref()) {
        problems.push(format!("nras: {error}"));
    }
    if problems.is_empty() {
        "ok".into()
    } else {
        problems.join("; ")
    }
}

/// The instance ids a saved `drift` output reached on `host`; none without one.
fn expected(path: Option<&Path>, host: &str) -> Result<Vec<String>> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let saved = drift::read(path)?;
    let entry = saved
        .into_iter()
        .find(|d| d.host == host)
        .with_context(|| format!("{} has no drift for {host}", path.display()))?;
    Ok(entry.reached)
}

/// Names each machine kept from an earlier sweep, with its age.
fn kept(sweep: &bundle::Sweep, fresh: &[bundle::Bundle], now: u64) -> Result<()> {
    let Some(last) = sweep.runs.last().map(|r| r.at) else {
        return Ok(());
    };
    for b in fresh.iter().filter(|b| b.fetched_at < last) {
        eprintln!(
            "kept from an earlier sweep: {} fetched {} h ago",
            b.machine()?.0,
            now.saturating_sub(b.fetched_at) / 3600
        );
    }
    Ok(())
}

/// Refuses bundles fetched before a drift run saw their machine change.
fn outdated(drifts: &[drift::Saved], fresh: &[bundle::Bundle]) -> Result<()> {
    let changed: HashMap<&str, u64> = drifts
        .iter()
        .flat_map(|d| {
            d.changed_instances
                .iter()
                .map(move |id| (id.as_str(), d.at))
        })
        .collect();
    let mut refused = Vec::new();
    for b in fresh {
        let instance = b.machine()?.0;
        if changed
            .get(instance.as_str())
            .is_some_and(|at| b.fetched_at < *at)
        {
            refused.push(instance);
        }
    }
    anyhow::ensure!(
        refused.is_empty(),
        "drift saw {} change after their bundles were fetched: fetch them again, or move the bundles aside",
        refused.join(", ")
    );
    Ok(())
}

fn drafted(drafted: &feed::Drafted) {
    let path = &drafted.path;
    let sig = path.with_extension("sig");
    eprintln!("draft {}", path.display());
    for (alg, kids) in &drafted.cosigners {
        eprintln!(
            "first, with the key file of {} key {}: watcher pq sign {} --key-file <file>",
            alg.name(),
            kids.join(" or "),
            path.display()
        );
    }
    if let Some(kid) = &drafted.adding {
        eprintln!(
            "and the key it adds, {kid}: watcher pq sign {} --key-file <its file>",
            path.display()
        );
    }
    eprintln!(
        "sign it on the YubiKey holding key {}: yubico-piv-tool -a verify-pin --sign -s 9c -A ECCP256 -H SHA256 -i {} -o {}",
        drafted.kid,
        path.display(),
        sig.display()
    );
    let checkpoint = if drafted.cosigners.is_empty() {
        ""
    } else {
        " --checkpoint <seq>:<sha256>"
    };
    eprintln!(
        "then: watcher seal {} {} --feed <dir> --key <pem> --key <pem>{checkpoint}",
        path.display(),
        sig.display()
    );
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Fetch {
            host,
            out,
            tries,
            quiet,
            expect,
        } => {
            let at = now()?;
            let mut coverage =
                fetch::Coverage::new(tries, quiet).expecting(expected(expect.as_deref(), &host)?);
            let earlier = bundle::Sweep::read(&out)
                .map(|(_, b)| b)
                .unwrap_or_default();
            let mut attested =
                provenance::Asked::seeded(earlier.iter().flat_map(|b| &b.provenance));
            let bundles = fetch::sweep(&host, &mut coverage, &mut attested).await?;
            let made = coverage.tries();
            for b in &bundles {
                eprintln!("{}: {}", b.peer_spki_sha256, problems(b));
            }
            let missing: Vec<&str> = coverage.missing().collect();
            if !missing.is_empty() {
                eprintln!(
                    "not reached again in {made} fetch(es), though drift reached them: {}",
                    missing.join(", ")
                );
            }
            let run = bundle::Run { at, tries: made };
            let merged = bundle::Sweep::merge(&out, &host, run, &bundles, now()?)?;
            let plan = &merged.plan;
            eprintln!(
                "{} machine(s) in {made} fetch(es): {} new, {} seen again; {} kept from earlier sweeps, {} dropped (24 h old); {} machine(s) in {}",
                bundles.len(),
                plan.add.len(),
                plan.replace.len(),
                plan.keep.len(),
                plan.drop.len(),
                merged.sweep.bundles.len(),
                out.display()
            );
        }
        Command::Image { bundle, images } => {
            let bundle = bundle::Bundle::read(&bundle)?;
            let vm = report::Report::parse(&bundle.report)?.vm_config()?;
            let name = vm.image.context("vm_config names no image")?;
            let dir = image::fetch(&name, &vm.os_image_hash, &images.cache()?).await?;
            eprintln!("{name}: {}", dir.display());
        }
        Command::Check { bundle, images } => {
            let (_, review) = reviewed(&bundle, &images.images()?)?;
            println!("{}", serde_json::to_string_pretty(&review)?);
        }
        Command::Diff { old, new, images } => {
            let images = images.images()?;
            let (old_bundle, old_review) = reviewed(&old, &images)?;
            let (new_bundle, new_review) = reviewed(&new, &images)?;
            let diff = diff::diff((&old_bundle, &old_review), (&new_bundle, &new_review))?;
            println!("{}", serde_json::to_string_pretty(&diff)?);
        }
        Command::Provenance { answer, image } => {
            let (_, digest) = image
                .split_once("@sha256:")
                .context("give the image pinned by digest, `name@sha256:…`")?;
            let repository = provenance::repository(&image).with_context(|| {
                format!("{image} is not in the reviewed repositories (profiles/provenance.json)")
            })?;
            let answer = std::fs::read_to_string(&answer)
                .with_context(|| format!("reading {}", answer.display()))?;
            let appraisal = provenance::appraise(&answer, digest, repository)?;
            println!("{}", serde_json::to_string_pretty(&appraisal)?);
        }
        Command::At {
            bundle,
            time,
            from,
            to,
        } => {
            let machines = match (time, from, to) {
                (Some(time), _, _) => moment::at(&bundle, &time)?,
                (None, Some(from), Some(to)) => moment::between(&bundle, &from, &to)?,
                _ => anyhow::bail!("give --time, or --from and --to"),
            };
            println!("{}", serde_json::to_string_pretty(&machines)?);
        }
        Command::Draft {
            sweep,
            drift,
            max_age,
            feed,
            images,
            announce,
        } => {
            let (evidence, feed) = (feed.evidence.clone(), feed.open()?);
            let images = images.images()?;
            let now = now()?;
            let (sweep, bundles) = bundle::Sweep::read(&sweep)?;
            let summary = feed.summary(now);
            let current = summary.current.iter().find(|c| c.host == sweep.host);
            let previous = previous(&evidence, current).await;
            let oldest = now.saturating_sub(max_age * 60 * 60);
            let (fresh, stale): (Vec<_>, Vec<_>) =
                bundles.into_iter().partition(|b| b.fetched_at > oldest);
            if !stale.is_empty() {
                eprintln!(
                    "left out {} machine(s) fetched {max_age} hours ago or earlier",
                    stale.len()
                );
            }
            kept(&sweep, &fresh, now)?;
            if let Some(path) = drift {
                outdated(&drift::read(&path)?, &fresh)?;
            }
            let reviewed = direct_reviews(fresh, &images, &previous)?;
            let mut claims = feed.verdict(&sweep, &reviewed, now)?;
            announce.apply(&mut claims)?;
            eprintln!("status {}", claims["ear_status"]);
            drafted(&feed.write_draft(&claims)?);
        }
        Command::Correct {
            seq,
            dirs,
            said,
            truth,
            cause,
            changes_result,
            feed,
            images,
        } => {
            let mistake = correction::Mistake {
                said,
                truth,
                cause,
                changes_result,
            };
            let (base, feed) = (feed.evidence.clone(), feed.open()?);
            let (original, issued) = feed.correctable(seq)?;
            let host = original["sr_scope"]["host"].as_str().unwrap_or_default();
            let redraft = if host.split('/').next() == Some(gateway::HOST) {
                gateway_claims(&feed, &base, &dirs, &images, issued, Some(seq)).await?
            } else {
                anyhow::ensure!(dirs.len() == 1, "a direct entry has one fetch directory");
                let (sweep, mut bundles) = bundle::Sweep::read(&dirs[0])?;
                let nonces = correction::nonces(&original);
                bundles.retain(|b| nonces.contains(b.nonce.as_str()));
                let followed = feed.followed(seq, &sweep.host, issued);
                let previous = previous(&base, followed.as_ref()).await;
                let reviewed = direct_reviews(bundles, &images.images()?, &previous)?;
                feed.verdict(&sweep, &reviewed, issued)?
            };
            let (claims, differences) = feed.restatement(seq, redraft, &mistake, now()?)?;
            for difference in &differences {
                eprintln!("{difference}");
            }
            eprintln!("reason: {}", claims["sr_feed"]["corrects"]["reason"]);
            eprintln!("status {}", claims["ear_status"]);
            drafted(&feed.write_draft(&claims)?);
        }
        Command::Withdraw { seq, reason, feed } => {
            let feed = feed.open()?;
            let claims = feed.correction(seq, verdict::Tier::None, &reason, now()?)?;
            drafted(&feed.write_draft(&claims)?);
        }
        Command::End {
            host,
            reason,
            successor,
            feed,
        } => {
            let feed = feed.open()?;
            let ended = feed::Ended { reason, successor };
            let claims = feed.end(&host, &ended, now()?)?;
            drafted(&feed.write_draft(&claims)?);
        }
        Command::Retire { kid, reason, feed } => {
            let feed = feed.open()?;
            let claims = feed.retirement(&kid, &reason, now()?)?;
            drafted(&feed.write_draft(&claims)?);
        }
        Command::Seal {
            draft,
            signature,
            feed,
        } => {
            let entry = feed.open()?.seal(&draft, &signature)?;
            eprintln!("entry {}", entry.display());
        }
        Command::Verify { feed, json } => {
            let at = now()?;
            let summary = feed.open()?.summary(at);
            if json || !std::io::stdout().is_terminal() {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            }
            eprint!("{}", style::Style::stderr().verified(&summary, at));
        }
        Command::Mirror {
            contract,
            feed,
            rpcs,
            json,
        } => {
            let feed = feed.open()?;
            let rpcs = mirror::providers(&rpcs)?;
            let report = mirror::check(
                &contract,
                feed.kids(),
                feed.checkpoint(),
                &feed.hashes(),
                &rpcs,
            )
            .await?;
            if json || !std::io::stdout().is_terminal() {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            eprint!("{}", style::Style::stderr().mirror(&report));
            if let Some(mirror::Standing::Behind { missing }) = &report.standing {
                for seq in missing {
                    appendable(&contract, &feed.entry_file(*seq)?);
                }
            }
            anyhow::ensure!(report.ok, "the mirror does not confirm this feed");
        }
        Command::Drift {
            feed,
            tries,
            quiet,
            json,
        } => {
            let summary = feed.open()?.summary(now()?);
            let mut drifts = Vec::with_capacity(summary.current.len());
            let mut earlier: HashMap<u64, history::Previous> = HashMap::new();
            for current in summary
                .current
                .iter()
                .filter(|c| !c.expired && c.ended.is_none())
            {
                let at = now()?;
                let observed = drift::observe(current, fetch::Coverage::new(tries, quiet)).await?;
                let previous = match earlier.entry(current.seq) {
                    std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                    std::collections::hash_map::Entry::Vacant(e) => {
                        e.insert(history::previous(&feed.evidence, Some(current)).await)
                    }
                };
                drifts.push(drift::compare(current, &observed, at, previous));
            }
            if json || !std::io::stdout().is_terminal() {
                println!("{}", serde_json::to_string_pretty(&drifts)?);
            }
            eprint!("{}", style::Style::stderr().drift(&drifts));
            if let Some(reasons) = drift::due(&drifts) {
                anyhow::bail!("{reasons}: a new review is due");
            }
        }
        Command::Models {
            from,
            save,
            previous,
            json,
        } => {
            let saved = match &from {
                Some(path) => models::Saved::read(path)?,
                None => models::fetch().await?,
            };
            if let Some(path) = &save {
                saved.write(path)?;
            }
            let mut listing = models::list(&saved)?;
            if let Some(path) = &previous {
                let earlier = models::list(&models::Saved::read(path)?)?;
                listing.since_previous = Some(models::since(&earlier, &listing));
            }
            if json || !std::io::stdout().is_terminal() {
                println!("{}", serde_json::to_string_pretty(&listing)?);
            }
            eprint!("{}", style::Style::stderr().models(&listing));
            anyhow::ensure!(
                !listing
                    .since_previous
                    .as_ref()
                    .is_some_and(models::Since::changed),
                "NEAR's models or their machines changed since the previous run"
            );
        }
        Command::Gate { gate } => match gate.admit().await {
            Ok(admission) => println!("{}", serde_json::to_string_pretty(&admission)?),
            Err(refusal) => {
                eprint!("{}", style::Style::stderr().refused(&refusal));
                std::process::exit(1);
            }
        },
        Command::Ask {
            gate,
            model,
            prompt,
            stream,
            save,
            shared_key,
            evidence,
        } => {
            let (connect, routed) = gate::connect(&gate.host);
            if save.is_some() && routed.is_none() {
                anyhow::bail!(
                    "--save needs a gateway route, whose answers are signed and encrypted"
                );
            }
            let model = match (routed, model) {
                (Some(routed), Some(model)) if routed != model => {
                    anyhow::bail!("the verdict for {} covers {routed}, not {model}", gate.host)
                }
                (Some(routed), _) => routed.to_owned(),
                (None, Some(model)) => model,
                (None, None) => anyhow::bail!("--model is needed for the direct host {connect}"),
            };
            let api_key = std::env::var("NEARAI_API_KEY")
                .context("set NEARAI_API_KEY to your NEAR AI API key")?;
            let style = style::Style::stderr();
            let reading =
                style.spin("reading the verdicts from the NEAR mirror, through two providers");
            let admitted = gate.admit().await;
            drop(reading);
            let admission = match admitted {
                Ok(admission) => admission,
                Err(refusal) => {
                    eprint!("{}", style.refused(&refusal));
                    std::process::exit(1);
                }
            };
            eprint!("{}", style.passed(&admission.pass));
            let ephemeral = routed.is_some() && !shared_key;
            let (sealed, instance_id) = match routed {
                None => (None, None),
                Some(_) if shared_key => {
                    let key = admission
                        .pass
                        .model_keys
                        .first()
                        .context("the gate passed no model key")?;
                    (Some(e2ee::Client::new(key)?), None)
                }
                Some(_) => {
                    let checking = style.spin(&format!(
                        "checking each instance's own key against entry {}'s evidence",
                        admission.pass.seq
                    ));
                    let verified = instance::own_key(
                        &evidence,
                        &format!("https://{connect}"),
                        &admission.pass,
                        &model,
                    )
                    .await;
                    drop(checking);
                    match verified {
                        Ok(verified) => (
                            Some(e2ee::Client::new(&verified.key)?.ephemeral()),
                            Some(verified.instance_id),
                        ),
                        Err(error) => {
                            eprintln!(
                                "{}",
                                style.failed(
                                    &error.context("refused: no reviewed instance's own key")
                                )
                            );
                            std::process::exit(1);
                        }
                    }
                }
            };
            let request = serde_json::json!({
                "model": model,
                "messages": [{ "role": "user", "content": prompt }],
                "stream": stream,
            });
            let (request, opener) = match &sealed {
                Some(client) => {
                    let (body, opener) = client.seal(&request)?;
                    (body, Some(opener))
                }
                None => (request, None),
            };
            let waiting = style.spin(&format!("waiting for {model} to answer"));
            let answered = gate::ask(
                &format!("https://{connect}"),
                gate::system_roots()?,
                &admission.pass.tls_keys,
                &api_key,
                &sealed
                    .as_ref()
                    .map(e2ee::Client::headers)
                    .unwrap_or_default(),
                &request,
            )
            .await;
            drop(waiting);
            let mut answer = match answered {
                Ok(answer) => answer,
                Err(error) => {
                    eprintln!("{}", style.failed(&error));
                    std::process::exit(1);
                }
            };
            if let Some(opener) = &opener {
                answer.response = match answer.response.as_array() {
                    Some(events) => serde_json::Value::Array(opener.open_stream(events)?),
                    None => opener.open_answer(&answer.response)?,
                };
            }
            let signed = match &sealed {
                Some(client) => {
                    let checking = style.spin("fetching the answer's signature");
                    let fetched = match gate::answer_id(&answer.response) {
                        Some(id) => {
                            gate::signature(
                                &format!("https://{connect}"),
                                gate::system_roots()?,
                                &admission.pass.tls_keys,
                                &api_key,
                                id,
                                &model,
                            )
                            .await
                        }
                        None => Err(anyhow::anyhow!("the answer carries no id")),
                    };
                    drop(checking);
                    let recorded = fetched.map(|signature| gate::Recorded {
                        model: model.clone(),
                        model_key: client.model_key().to_owned(),
                        stream,
                        sent: answer.sent.clone(),
                        received: answer.received.clone(),
                        signature,
                    });
                    if let (Some(path), Ok(recorded)) = (&save, &recorded) {
                        std::fs::write(path, serde_json::to_string_pretty(recorded)? + "\n")
                            .with_context(|| format!("saving {}", path.display()))?;
                    }
                    Some(recorded.map(|recorded| recorded.signer()))
                }
                None => None,
            };
            let strict = !stream || ephemeral;
            let signed = match (signed, stream) {
                (None, _) => None,
                (Some(Ok(Err(error))), _) => {
                    eprintln!(
                        "{}",
                        style.failed(&error.context("refused: the answer's signature"))
                    );
                    std::process::exit(1);
                }
                (Some(Err(error)), _) if strict => {
                    eprintln!(
                        "{}",
                        style.failed(&error.context("refused: the answer is not signed"))
                    );
                    std::process::exit(1);
                }
                (Some(Ok(Ok(gate::Signer::Gateway(key)))), _) if strict => {
                    let error = anyhow::anyhow!(
                        "refused: the answer is signed by the gateway (key {}), not by the reviewed model key",
                        &key[..16]
                    );
                    eprintln!("{}", style.failed(&error));
                    std::process::exit(1);
                }
                (Some(Ok(Ok(signer))), _) => Some(Ok(signer)),
                (Some(Err(error)), _) => Some(Err(error)),
            };
            let model_key = sealed.as_ref().map(|c| &c.model_key()[..16]);
            let instance_id = instance_id.as_deref();
            eprint!("{}", style.served(&answer.tls_key, model_key, instance_id));
            if let Some(signed) = &signed {
                eprintln!("{}", style.signed(signed, instance_id));
            }
            eprintln!("{}", style.opening(&model));
            match gate::reply_text(&answer.response) {
                Some(text) => println!("{text}"),
                None => println!("{}", serde_json::to_string_pretty(&answer.response)?),
            }
            eprintln!("{}", style.closing());
        }
        Command::Gateway { command } => gateway_command(command).await?,
        Command::Pq { command } => pq_command(command)?,
    }
    Ok(())
}

fn pq_command(command: PqCommand) -> Result<()> {
    match command {
        PqCommand::Keygen { out, alg } => {
            let secret = pq::Secret::generate(alg)?;
            let passphrase = pq::passphrase("passphrase for the new key")?;
            anyhow::ensure!(
                passphrase == pq::passphrase("the same passphrase again")?,
                "the passphrases differ"
            );
            let sealed = secret.seal(&passphrase, pq::ITERATIONS)?;
            let (key, public) = (suffixed(&out, ".key"), suffixed(&out, "-public.pem"));
            create_new(&key, &sealed, true)?;
            create_new(&public, &secret.public().pem(), false)?;
            eprintln!(
                "{} key {}: {} (keep two copies, offline) and {}",
                alg.name(),
                secret.public().kid,
                key.display(),
                public.display()
            );
        }
        PqCommand::Sign { draft, key_file } => {
            let described = feed::describe(&draft)?;
            let status = described
                .status
                .map_or("none, a key change".to_owned(), |s| {
                    serde_json::to_string(&s).unwrap_or_default()
                });
            eprintln!(
                "entry {}: {}, status {status}",
                described.seq,
                described.host.as_deref().unwrap_or("no host")
            );
            if let Some(kid) = &described.adds {
                eprintln!("it adds key {kid}");
            }
            if let Some(kid) = &described.drops {
                eprintln!("it drops key {kid}");
            }
            let passphrase = pq::passphrase(&format!("passphrase for {}", key_file.display()))?;
            let secret = pq::Secret::read(&key_file, &passphrase)?;
            let (kid, alg) = (&secret.public().kid, secret.public().alg.name());
            match feed::cosign(&draft, &secret)? {
                Some(adding) => eprintln!(
                    "signed by {alg} key {kid}; now sign with the key it adds, {adding}: \
                     watcher pq sign {} --key-file <its file>",
                    draft.display()
                ),
                None => eprintln!(
                    "signed by {alg} key {kid}; now sign {} on the YubiKey, as `draft` said, \
                     after each post-quantum key it lists",
                    draft.display()
                ),
            }
        }
    }
    Ok(())
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Writes a file that must not exist yet; a key file readable by its owner only.
fn create_new(path: &Path, text: &str, private: bool) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    options
        .open(path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, text.as_bytes()))
        .with_context(|| format!("writing {}", path.display()))
}

async fn gateway_command(command: GatewayCommand) -> Result<()> {
    match command {
        GatewayCommand::Fetch { model, out } => {
            let earlier = gateway::answers(&out).unwrap_or_default();
            let mut attested = provenance::Asked::seeded(earlier.iter().flat_map(|a| a.lookups()));
            let bundle = gateway::fetch(&model, &mut attested).await?;
            let saved = gateway::save(&out, &bundle, now()?)?;
            eprintln!(
                "{}: {} candidate listing(s); saved {}; {} earlier answer(s) kept, {} dropped (24 h old)",
                bundle.peer_spki_sha256,
                bundle.candidates.len(),
                saved.path.display(),
                saved.kept.len(),
                saved.dropped
            );
            kept_answers(&saved.kept, bundle.fetched_at);
        }
        GatewayCommand::Image { answers, images } => {
            let cache = images.cache()?;
            let mut wanted = BTreeSet::new();
            for answer in gateway::answers(&answers)? {
                wanted.extend(answer.images()?);
            }
            for (name, hash) in wanted {
                let dir = image::fetch(&name, &hash, &cache).await?;
                eprintln!("{name}: {}", dir.display());
            }
        }
        GatewayCommand::Check {
            answers,
            previous,
            images,
        } => {
            let review = gateway_reviewed(&answers, &images, None)?;
            let mut printed = serde_json::to_value(&review)?;
            if let Some(previous) = previous {
                let since = gateway::since(&previous, &answers)?;
                eprint!("{}", style::Style::stderr().since(&since));
                printed["since_previous"] = serde_json::to_value(&since)?;
            }
            println!("{}", serde_json::to_string_pretty(&printed)?);
        }
        GatewayCommand::Draft {
            answers,
            feed,
            images,
            announce,
        } => {
            let (evidence, feed) = (feed.evidence.clone(), feed.open()?);
            let mut claims =
                gateway_claims(&feed, &evidence, &answers, &images, now()?, None).await?;
            announce.apply(&mut claims)?;
            for (route, section) in claims["sr_scope"]["routes"]
                .as_object()
                .into_iter()
                .flatten()
            {
                eprintln!("{route}: status {}", section["ear_status"]);
            }
            eprintln!(
                "{}: status {}",
                claims["sr_scope"]["host"], claims["ear_status"]
            );
            drafted(&feed.write_draft(&claims)?);
        }
    }
    Ok(())
}

/// The claims of a gateway entry drafted at `at` from one answer directory per route. When it
/// restates entry `corrects`, launcher logs are compared with the entry that one followed.
async fn gateway_claims(
    feed: &feed::Feed,
    evidence: &str,
    answers: &[PathBuf],
    images: &ImageArgs,
    at: u64,
    corrects: Option<u64>,
) -> Result<Value> {
    let sections = feed.sections(at);
    anyhow::ensure!(
        sections || answers.len() == 1,
        "method 2, which puts several routes in one entry, does not apply yet; draft one route per entry"
    );
    let summary = feed.summary(at);
    let mut earlier: HashMap<Option<u64>, history::Previous> = HashMap::new();
    let mut routed = Vec::with_capacity(answers.len());
    for dir in answers {
        let newest = gateway::answers(dir)?
            .pop()
            .context("no gateway answer to draft from")?;
        anyhow::ensure!(
            !sections || routes::listed(&newest.model),
            "{} is not in the feed's routes (profiles/routes.json)",
            newest.model
        );
        let route = format!("{}/{}", newest.host, newest.model);
        let followed = corrects.and_then(|seq| feed.followed(seq, &route, at));
        let current = match corrects {
            Some(_) => followed.as_ref(),
            None => summary.current.iter().find(|c| c.host == route),
        };
        let seq = current.filter(|c| c.ended.is_none()).map(|c| c.seq);
        if let std::collections::hash_map::Entry::Vacant(e) = earlier.entry(seq) {
            e.insert(previous(evidence, current).await);
        }
        routed.push((dir, seq));
    }
    let mut reviews = Vec::with_capacity(answers.len());
    for (dir, seq) in routed {
        let review = gateway_reviewed(dir, images, earlier.get(&seq))?;
        continuity(&review.candidates.iter().collect::<Vec<_>>());
        reviews.push(review);
    }
    if !sections {
        return feed.gateway_verdict(&reviews[0], at);
    }
    unrouted(&reviews);
    feed.routes_verdict(&reviews, at)
}

/// Reviews each bundle of a host reached directly, its launcher log compared with the previous entry's.
fn direct_reviews(
    bundles: Vec<bundle::Bundle>,
    images: &image::Images,
    previous: &history::Previous,
) -> Result<Vec<(bundle::Bundle, review::Review)>> {
    let reviewed = bundles
        .into_iter()
        .map(|b| {
            let logs = history::check(&history::of_bundle(previous, &b));
            let review = review::machine(&b, images, review::Role::Direct, vec![logs])?;
            Ok((b, review))
        })
        .collect::<Result<Vec<_>>>()?;
    continuity(&reviewed.iter().map(|(_, r)| r).collect::<Vec<_>>());
    Ok(reviewed)
}

/// Names each route of the feed's list that no answer directory covers: the entry gives it no verdict.
fn unrouted(reviews: &[gateway::Review]) {
    let drafted: HashSet<&str> = reviews.iter().map(|r| r.model.as_str()).collect();
    for model in routes::models()
        .iter()
        .filter(|m| !drafted.contains(m.as_str()))
    {
        eprintln!(
            "{model}: in the feed's routes, but no answer directory; this entry gives it no verdict"
        );
    }
}

/// Names each earlier answer with its age and the time it has left in the 24-hour window.
fn kept_answers(kept: &[u64], at: u64) {
    for &fetched_at in kept {
        let age = at.saturating_sub(fetched_at);
        eprintln!(
            "kept: an answer fetched {:.1} h ago, {:.1} h left",
            age as f64 / 3600.0,
            bundle::MAX_AGE_SECS.saturating_sub(age) as f64 / 3600.0
        );
    }
}

/// Reviews the newest answer at `answers` and names, per candidate, how its listing counted.
fn gateway_reviewed(
    answers: &Path,
    images: &ImageArgs,
    previous: Option<&history::Previous>,
) -> Result<gateway::Review> {
    let review = gateway::review(gateway::answers(answers)?, &images.images()?, previous)?;
    kept_answers(&review.earlier, review.fetched_at);
    for candidate in &review.candidates {
        if let Some(check) = candidate
            .checks
            .iter()
            .find(|c| c.id == "listed_repeatedly")
        {
            eprintln!(
                "{}: {:?}, {}",
                candidate.facts.instance_id, check.status, check.detail
            );
        }
    }
    Ok(review)
}

fn appendable(contract: &str, entry: &Path) {
    eprintln!(
        "append with your NEAR account: near contract call-function as-transaction {contract} append json-args \"$(jq -Rc '{{jws: .}}' {})\" prepaid-gas '100 Tgas' attached-deposit '0.1 NEAR' sign-as <relay>.testnet network-config testnet sign-with-legacy-keychain send",
        entry.display()
    );
}
