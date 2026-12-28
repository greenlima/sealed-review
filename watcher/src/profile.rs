//! A machine's profile: for each model its running deployment files serve, the proxy that answers
//! for it, where that proxy forwards, and every service it reaches or starts. Derived from the
//! files the launcher log leaves running, not from the services the log names, since starting one
//! service also starts its `depends_on`. What counts as the proxy is reviewed data
//! (`profiles/near.json`), not code.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};

use crate::deploy::{self, File};
use crate::launcher::{EVERY_SERVICE, Workload};

/// What the profile reads a provider's deployment files by.
#[derive(Debug, Deserialize)]
pub struct Rules {
    /// The namespaces of the provider's own images.
    pub provider: Vec<String>,
    /// The image of the proxy that answers for a model, without tag or digest.
    pub proxy: String,
    /// The proxy's variable naming its model.
    pub model: String,
    /// The proxy's variables naming where it forwards, as comma-separated URLs.
    pub upstream: Vec<String>,
    /// The images of the GPU metrics exporters, which may hold GPU devices beside the engines.
    pub metrics: Vec<String>,
}

static RULES: LazyLock<Rules> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../profiles/near.json"))
        .expect("profiles/near.json holds the profile rules")
});

pub fn rules() -> &'static Rules {
    &RULES
}

/// One model's way through one deployment file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Path {
    pub model: String,
    pub file: String,
    pub proxy: String,
    /// The services the proxy's upstream URLs name.
    pub upstream: Vec<String>,
    /// Upstream hosts that are no service of the file.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outside: Vec<String>,
    /// The proxy and every service it forwards to or starts: upstreams, `depends_on` and network
    /// namespaces, followed to the end.
    pub services: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Served {
    #[serde(flatten)]
    pub path: Path,
    /// The file's SHA-256 of each running release that holds this path.
    pub releases: Vec<String>,
    /// The path's services the launcher log itself leaves running from those releases; the
    /// others were started with them, or by actions the log does not hold.
    pub logged: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Profile {
    pub models: Vec<Served>,
    /// Running files that could not be read, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<String>,
}

/// The image's repository, without registry prefix for Docker Hub, tag or digest.
pub(crate) fn repository(image: &str) -> &str {
    let image = deploy::hub(image.split('@').next().unwrap_or(image));
    let start = image.rfind('/').map_or(0, |i| i + 1);
    match image[start..].find(':') {
        Some(colon) => &image[..start + colon],
        None => image,
    }
}

fn host(url: &str) -> Option<&str> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    host.split(':').next().filter(|h| !h.is_empty())
}

/// Each service by its name and by its `container_name`.
fn names(services: &Mapping) -> BTreeMap<&str, &str> {
    services
        .iter()
        .filter_map(|(name, value)| Some((name.as_str()?, value)))
        .flat_map(|(name, value)| {
            let alias = value.get("container_name").and_then(Value::as_str);
            [Some((name, name)), alias.map(|a| (a, name))]
        })
        .flatten()
        .collect()
}

/// The services a service starts with it: its `depends_on` and the service whose network it shares.
fn started(value: &Value) -> Vec<&str> {
    let depends: Vec<&str> = match value.get("depends_on") {
        Some(Value::Sequence(items)) => items.iter().filter_map(Value::as_str).collect(),
        Some(Value::Mapping(map)) => map.keys().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let namespace = value
        .get("network_mode")
        .and_then(Value::as_str)
        .and_then(|m| m.strip_prefix("service:"));
    depends.into_iter().chain(namespace).collect()
}

fn upstreams(proxy: &Value, names: &BTreeMap<&str, &str>) -> (Vec<String>, Vec<String>) {
    let hosts: BTreeSet<String> = rules()
        .upstream
        .iter()
        .filter_map(|key| deploy::variable(proxy, key))
        .flat_map(|urls| {
            urls.split(',')
                .filter_map(host)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    let (inside, outside): (Vec<String>, Vec<String>) = hosts
        .into_iter()
        .partition(|h| names.contains_key(h.as_str()));
    let upstream: BTreeSet<String> = inside
        .iter()
        .map(|h| names[h.as_str()].to_owned())
        .collect();
    (upstream.into_iter().collect(), outside)
}

fn reached(services: &Mapping, from: &str, upstream: &[String]) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut next: Vec<String> = std::iter::once(from.to_owned())
        .chain(upstream.iter().cloned())
        .collect();
    while let Some(name) = next.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let Some(value) = services.get(name.as_str()) else {
            continue;
        };
        next.extend(started(value).into_iter().map(str::to_owned));
    }
    seen.into_iter().collect()
}

fn proxies(file: &str, services: &Mapping) -> Vec<Path> {
    let rules = rules();
    let names = names(services);
    services
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str()?;
            let image = value.get("image")?.as_str()?;
            if repository(image) != rules.proxy {
                return None;
            }
            let model = deploy::variable(value, &rules.model)?;
            let (upstream, outside) = upstreams(value, &names);
            let reached = reached(services, name, &upstream);
            Some(Path {
                model,
                file: file.to_owned(),
                proxy: name.to_owned(),
                upstream,
                outside,
                services: reached,
            })
        })
        .collect()
}

/// Whether the log leaves `service` running from `file` at one of `releases`.
fn logged(
    running: &BTreeMap<(&str, Option<&str>), BTreeSet<&str>>,
    file: &str,
    releases: &BTreeSet<String>,
    service: &str,
) -> bool {
    releases.iter().any(|sha256| {
        running
            .get(&(file, Some(sha256.as_str())))
            .is_some_and(|named| named.contains(service) || named.contains(EVERY_SERVICE))
    })
}

/// The profile of the files `workload` leaves running, read from their fetched copies.
pub fn derive(workload: &Workload, files: &[File]) -> Profile {
    let mut running: BTreeMap<(&str, Option<&str>), BTreeSet<&str>> = BTreeMap::new();
    for d in &workload.deployments {
        running
            .entry((d.file.as_str(), d.release.sha256.as_deref()))
            .or_default()
            .extend(d.services.iter().map(String::as_str));
    }
    let mut paths: BTreeMap<Path, BTreeSet<String>> = BTreeMap::new();
    let mut unread = Vec::new();
    for &(file, sha256) in running.keys() {
        let Some(sha256) = sha256 else {
            unread.push(format!("the log gives {file} no SHA-256"));
            continue;
        };
        match deploy::copy(files, file, sha256) {
            Ok(services) => {
                for path in proxies(file, &services) {
                    paths.entry(path).or_default().insert(sha256.to_owned());
                }
            }
            Err(e) => unread.push(format!("{e:#}")),
        }
    }
    let models = paths
        .into_iter()
        .map(|(path, releases)| {
            let logged = path
                .services
                .iter()
                .filter(|s| logged(&running, &path.file, &releases, s))
                .cloned()
                .collect();
            Served {
                path,
                releases: releases.into_iter().collect(),
                logged,
            }
        })
        .collect();
    Profile { models, unread }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::launcher;

    const SPLIT: &str = r#"
services:
  nginx:
    image: nginx
    depends_on: [proxy-a]
  proxy-a:
    image: docker.io/nearaidev/vllm-proxy-rs:v2@sha256:aa
    environment:
      MODEL_NAME: vendor/model-a
      VLLM_BACKEND_URLS: http://router-a:9200,http://elsewhere.example:8000
    depends_on:
      probe: { condition: service_started }
  router-a:
    image: nearaidev/vllm
    depends_on: [engine-a-prefill, engine-a-decode]
  engine-a-prefill:
    image: nearaidev/vllm
    network_mode: service:netns-a
  engine-a-decode:
    image: nearaidev/vllm
    network_mode: service:netns-a
  netns-a:
    image: curlimages/curl
  probe:
    image: curlimages/curl
  proxy-b:
    image: nearaidev/vllm-proxy-rs
    environment:
      - MODEL_NAME=vendor/model-b
      - VLLM_BASE_URL=http://engine-b-box:8000
  engine-b:
    image: nearaidev/sglang
    container_name: engine-b-box
  sidecar:
    image: thirdparty/tool
"#;

    fn running(file: &str, content: &str, services: &str) -> (Workload, File) {
        let sha256 = hex::encode(Sha256::digest(content.as_bytes()));
        let up = serde_json::json!({
            "action": "compose_up", "file": file, "file_sha256": sha256, "services": services
        });
        let copy = File {
            file: file.into(),
            commit: "c".repeat(40),
            sha256,
            content: Some(content.into()),
            error: None,
            merged: None,
        };
        (launcher::workload(&[up]), copy)
    }

    #[test]
    fn the_rules_name_the_proxy_and_the_providers_images() {
        assert_eq!(rules().proxy, "nearaidev/vllm-proxy-rs");
        assert_eq!(rules().provider, ["nearaidev/", "nearai/"]);
    }

    #[test]
    fn a_model_runs_on_its_proxy_and_everything_the_proxy_starts() {
        let (workload, copy) = running("prod/split.yaml", SPLIT, "['router-a']");
        let profile = derive(&workload, &[copy]);
        assert!(profile.unread.is_empty(), "{:?}", profile.unread);
        let logged: Vec<&[String]> = profile.models.iter().map(|s| s.logged.as_slice()).collect();
        assert_eq!(logged, [&["router-a".to_owned()][..], &[]]);
        let paths: Vec<&Path> = profile.models.iter().map(|s| &s.path).collect();
        assert_eq!(paths.len(), 2);
        let a = paths[0];
        assert_eq!(a.model, "vendor/model-a");
        assert_eq!(a.proxy, "proxy-a");
        assert_eq!(a.upstream, ["router-a"]);
        assert_eq!(a.outside, ["elsewhere.example"]);
        assert_eq!(
            a.services,
            [
                "engine-a-decode",
                "engine-a-prefill",
                "netns-a",
                "probe",
                "proxy-a",
                "router-a"
            ]
        );
        let b = paths[1];
        assert_eq!(b.model, "vendor/model-b");
        assert_eq!(b.upstream, ["engine-b"]);
        assert!(b.outside.is_empty());
        assert_eq!(b.services, ["engine-b", "proxy-b"]);
    }

    #[test]
    fn two_releases_holding_the_same_path_are_listed_once() {
        let renamed = SPLIT.replace("thirdparty/tool", "thirdparty/tool:2");
        let (first, one) = running("prod/split.yaml", SPLIT, "['nginx']");
        let (second, two) = running("prod/split.yaml", &renamed, "['sidecar']");
        let workload = Workload {
            manager: None,
            deployments: [first.deployments, second.deployments].concat(),
        };
        let profile = derive(&workload, &[one, two]);
        assert_eq!(profile.models.len(), 2);
        assert!(profile.models.iter().all(|s| s.releases.len() == 2));
    }

    #[test]
    fn a_running_file_without_its_copy_is_unread() {
        let (workload, _) = running("prod/split.yaml", SPLIT, "['nginx']");
        let profile = derive(&workload, &[]);
        assert!(profile.models.is_empty());
        assert_eq!(profile.unread.len(), 1);
        assert!(profile.unread[0].starts_with("no copy of prod/split.yaml"));
    }

    #[test]
    fn an_image_is_compared_without_registry_tag_or_digest() {
        assert_eq!(
            repository("docker.io/nearaidev/vllm-proxy-rs:v1@sha256:ab"),
            "nearaidev/vllm-proxy-rs"
        );
        assert_eq!(
            repository("registry.local:5000/team/proxy"),
            "registry.local:5000/team/proxy"
        );
        assert_eq!(host("http://user@router:9200/v1"), Some("router"));
        assert_eq!(host("router-b:9201"), Some("router-b"));
    }
}
