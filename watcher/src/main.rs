use std::collections::{BTreeSet, HashMap};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

mod attributes;
mod binding;
mod bundle;
mod compose;
mod diff;
mod drift;
mod e2ee;
mod events;
mod feed;
mod fetch;
mod gate;
mod gateway;
mod gpu;
mod image;
mod kms;
mod launcher;
mod measure;
mod mirror;
mod ohttp;
mod quote;
mod registry;
mod report;
mod review;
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
    },
    /// Write an unsigned entry that corrects an earlier one
    Correct {
        seq: u64,
        #[arg(long, value_parser = parse_tier)]
        status: verdict::Tier,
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
    /// Verify every feed entry and print the current verdict per host as JSON
    Verify {
        #[command(flatten)]
        feed: FeedArgs,
    },
    /// Compare the feed with its NEAR testnet mirror, read from two RPC providers
    Mirror {
        /// The mirror contract's account, e.g. `<name>.testnet`
        #[arg(long)]
        contract: String,
        #[command(flatten)]
        feed: FeedArgs,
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
    },
    /// NEAR's gateway (cloud-api.near.ai): fetch its answer for a model, its images, or check it offline
    Gateway {
        #[command(subcommand)]
        command: GatewayCommand,
    },
}

#[derive(Subcommand)]
enum GatewayCommand {
    /// Fetch the gateway's attestation answer with a fresh nonce, no API key, and the evidence it needs
    Fetch {
        #[arg(long, default_value = gateway::MODEL)]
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
        #[command(flatten)]
        images: ImageArgs,
    },
    /// Review the newest answer of a directory `gateway fetch` fills and write the next feed entry for its route, unsigned
    Draft {
        answers: PathBuf,
        #[command(flatten)]
        feed: FeedArgs,
        #[command(flatten)]
        images: ImageArgs,
    },
}

#[derive(clap::Args)]
struct GateArgs {
    /// The feed name: `cloud-api.near.ai/<model id>` for the route through NEAR's gateway, or a direct host
    #[arg(long, default_value = gateway::ROUTE)]
    host: String,
    /// The mirror contract's account, e.g. `<name>.testnet`
    #[arg(long)]
    contract: String,
    /// The feed's P-256 public keys (PEM), one `--key` each
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
    /// Also let `warning` verdicts through
    #[arg(long, value_parser = ["warning"])]
    accept: Option<String>,
}

impl GateArgs {
    async fn admit(&self) -> Result<gate::Admission> {
        let keys = feed::Keys::read(&self.keys)?;
        let policy = gate::Policy {
            accept_warning: self.accept.is_some(),
        };
        gate::gate(&self.host, &self.contract, keys, policy, now()?).await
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
    /// The feed's P-256 public keys (PEM), one `--key` each, as each YubiKey exported its key;
    /// the first one not retired signs new drafts
    #[arg(long = "key", required = true)]
    keys: Vec<PathBuf>,
}

impl FeedArgs {
    fn open(&self) -> Result<feed::Feed> {
        feed::Feed::open(&self.feed, feed::Keys::read(&self.keys)?)
    }
}

fn parse_tier(text: &str) -> Result<verdict::Tier> {
    serde_json::from_value(text.into()).context("affirming, warning, contraindicated or none")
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
    eprintln!(
        "sign it on the YubiKey holding key {}: yubico-piv-tool -a verify-pin --sign -s 9c -A ECCP256 -H SHA256 -i {} -o {}",
        drafted.kid,
        path.display(),
        sig.display()
    );
    eprintln!(
        "then: watcher seal {} {} --feed <dir> --key <pem> --key <pem>",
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
            let bundles = fetch::sweep(&host, &mut coverage).await?;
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
        Command::Draft {
            sweep,
            drift,
            max_age,
            feed,
            images,
        } => {
            let feed = feed.open()?;
            let images = images.images()?;
            let now = now()?;
            let (sweep, bundles) = bundle::Sweep::read(&sweep)?;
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
            let reviewed = fresh
                .into_iter()
                .map(|b| {
                    let review = review::review(&b, &images)?;
                    Ok((b, review))
                })
                .collect::<Result<Vec<_>>>()?;
            let claims = feed.verdict(&sweep, &reviewed, now)?;
            eprintln!("status {}", claims["ear_status"]);
            drafted(&feed.write_draft(&claims)?);
        }
        Command::Correct {
            seq,
            status,
            reason,
            feed,
        } => {
            let feed = feed.open()?;
            let claims = feed.correction(seq, status, &reason, now()?)?;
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
        Command::Verify { feed } => {
            let feed = feed.open()?;
            println!("{}", serde_json::to_string_pretty(&feed.summary(now()?))?);
        }
        Command::Mirror { contract, feed } => {
            let feed = feed.open()?;
            let report = mirror::check(&contract, feed.kids(), &feed.hashes()).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            if let Some(mirror::Standing::Behind { missing }) = &report.standing {
                for seq in missing {
                    appendable(&contract, &feed.entry_file(*seq)?);
                }
            }
            anyhow::ensure!(
                report.ok,
                "the mirror does not confirm this feed (see agree, locked, same_keys, standing)"
            );
        }
        Command::Drift {
            feed,
            tries,
            quiet,
            json,
        } => {
            let summary = feed.open()?.summary(now()?);
            let mut drifts = Vec::with_capacity(summary.current.len());
            for current in summary
                .current
                .iter()
                .filter(|c| !c.expired && c.ended.is_none())
            {
                let at = now()?;
                let observed = drift::observe(current, fetch::Coverage::new(tries, quiet)).await?;
                drifts.push(drift::compare(current, &observed, at));
            }
            if json || !std::io::stdout().is_terminal() {
                println!("{}", serde_json::to_string_pretty(&drifts)?);
            }
            eprint!("{}", style::Style::stderr().drift(&drifts));
            let changed: usize = drifts.iter().map(|d| d.changed().count()).sum();
            anyhow::ensure!(
                changed == 0,
                "{changed} reviewed machine(s) changed since their verdict: a new review is due"
            );
        }
        Command::Gate { gate } => {
            let admission = gate.admit().await?;
            println!("{}", serde_json::to_string_pretty(&admission)?);
        }
        Command::Ask {
            gate,
            model,
            prompt,
        } => {
            let (connect, routed) = gate::connect(&gate.host);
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
                    eprintln!("{}", style.failed(&refusal));
                    std::process::exit(1);
                }
            };
            eprint!("{}", style.passed(&admission.pass));
            let sealed = routed
                .map(|_| {
                    let key = admission
                        .pass
                        .model_keys
                        .first()
                        .context("the gate passed no model key")?;
                    e2ee::Client::new(key)
                })
                .transpose()?;
            let content = match &sealed {
                Some(client) => client.seal(&prompt)?,
                None => prompt,
            };
            let request = serde_json::json!({
                "model": model,
                "messages": [{ "role": "user", "content": content }],
                "stream": false,
            });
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
            if let Some(client) = &sealed {
                client.open_answer(&mut answer.response)?;
            }
            let model_key = sealed.as_ref().map(|c| &c.model_key()[..16]);
            eprint!("{}", style.served(&answer.tls_key, model_key));
            eprintln!("{}", style.opening(&model));
            let content = &answer.response["choices"][0]["message"]["content"];
            match content.as_str() {
                Some(text) => println!("{text}"),
                None => println!("{}", serde_json::to_string_pretty(&answer.response)?),
            }
            eprintln!("{}", style.closing());
        }
        Command::Gateway { command } => gateway_command(command).await?,
    }
    Ok(())
}

async fn gateway_command(command: GatewayCommand) -> Result<()> {
    match command {
        GatewayCommand::Fetch { model, out } => {
            let bundle = gateway::fetch(&model).await?;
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
        GatewayCommand::Check { answers, images } => {
            let review = gateway_reviewed(&answers, &images)?;
            println!("{}", serde_json::to_string_pretty(&review)?);
        }
        GatewayCommand::Draft {
            answers,
            feed,
            images,
        } => {
            let feed = feed.open()?;
            let review = gateway_reviewed(&answers, &images)?;
            let claims = feed.gateway_verdict(&review, now()?)?;
            eprintln!(
                "{}: status {}",
                claims["sr_scope"]["host"], claims["ear_status"]
            );
            drafted(&feed.write_draft(&claims)?);
        }
    }
    Ok(())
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
fn gateway_reviewed(answers: &Path, images: &ImageArgs) -> Result<gateway::Review> {
    let review = gateway::review(gateway::answers(answers)?, &images.images()?)?;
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
