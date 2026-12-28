use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value as Json;
use serde_yaml::Value as Yaml;
use sha2::{Digest, Sha256};

use crate::drift::Change;
use crate::verdict::{Check, Status};

/// Longest value shown as itself in a change; a longer one is shown by its SHA-256.
const SHOWN: usize = 80;
const ABSENT: &str = "absent";
/// How many anchors deep a `<<` merge may reach.
const MERGES: usize = 8;

/// Mounts or settings that let a container start or change other containers.
const CONTROL: [&str; 3] = ["docker.sock", "/var/run:/var/run", "privileged: true"];
pub const SETTINGS: &str = "launcher_settings";

#[derive(Debug, Default, PartialEq, Eq)]
struct Service {
    name: String,
    images: Vec<String>,
    controls: bool,
}

/// A line scan of the `services:` block, enough for dstack's generated compose files.
fn services(yaml: &str) -> Vec<Service> {
    let mut found: Vec<Service> = Vec::new();
    let mut inside = false;
    let mut indent_of_service = None;
    for line in yaml.lines() {
        let text = line.trim();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent == 0 {
            inside = text == "services:";
            continue;
        }
        if !inside {
            continue;
        }
        let service_indent = *indent_of_service.get_or_insert(indent);
        if indent == service_indent {
            found.push(Service {
                name: text.trim_end_matches(':').to_owned(),
                ..Service::default()
            });
            continue;
        }
        let Some(service) = found.last_mut() else {
            continue;
        };
        if let Some(image) = text.strip_prefix("image:") {
            service
                .images
                .push(image.trim().trim_matches('"').to_owned());
        }
        service.controls |= CONTROL.iter().any(|c| text.contains(c));
    }
    found
}

fn appraise(app_compose: &str) -> (Status, String) {
    let Some(yaml) = serde_json::from_str::<serde_json::Value>(app_compose)
        .ok()
        .and_then(|c| c.get("docker_compose_file")?.as_str().map(str::to_owned))
    else {
        return (
            Status::Unknown,
            "app_compose has no docker_compose_file".into(),
        );
    };
    let services = services(&yaml);
    if services.is_empty() {
        return (
            Status::Unknown,
            "no services found in the compose file".into(),
        );
    }
    let unpinned: Vec<&str> = services
        .iter()
        .flat_map(|s| &s.images)
        .filter(|i| !i.contains("@sha256:"))
        .map(String::as_str)
        .collect();
    if !unpinned.is_empty() {
        return (
            Status::Fail,
            format!("images not pinned by digest: {}", unpinned.join(", ")),
        );
    }
    let controlling: Vec<&str> = services
        .iter()
        .filter(|s| s.controls)
        .map(|s| s.name.as_str())
        .collect();
    if controlling.is_empty() {
        return (
            Status::Pass,
            format!("{} services, every image pinned by digest", services.len()),
        );
    }
    (
        Status::Warn,
        format!(
            "every image pinned by digest, but {} can start or change containers (Docker socket or \
             privileged) and no launcher log records what they start",
            controlling.join(", ")
        ),
    )
}

/// Link 7 for a machine without a launcher: the compose is all that runs only if every image is
/// pinned and no service can start others.
pub fn check(app_compose: &str) -> Check {
    let (status, detail) = appraise(app_compose);
    Check::new(7, "compose_pinned", status, detail)
}

/// Link 7 on a model machine: names the host sets at deployment (`allowed_envs`) are measured
/// by name only, so one given a default where a service that starts containers reads it is a
/// setting that can change what gets started without a new compose hash.
pub fn settings(app_compose: &str) -> Check {
    let (status, detail, services) = steering(app_compose);
    Check::new(7, SETTINGS, status, detail).about(services)
}

fn steering(app_compose: &str) -> (Status, String, Vec<String>) {
    let unknown = |why: &str| (Status::Unknown, why.to_owned(), Vec::new());
    let Ok(compose) = serde_json::from_str::<Json>(app_compose) else {
        return unknown("app_compose is not JSON");
    };
    let allowed: BTreeSet<&str> = compose
        .get("allowed_envs")
        .and_then(Json::as_array)
        .map(|names| names.iter().filter_map(Json::as_str).collect())
        .unwrap_or_default();
    if allowed.is_empty() {
        return (
            Status::Pass,
            "the host sets no values at deployment (no allowed_envs)".into(),
            Vec::new(),
        );
    }
    let Some(yaml) = compose.get("docker_compose_file").and_then(Json::as_str) else {
        return unknown("app_compose has no docker_compose_file");
    };
    let Ok(document) = document(yaml) else {
        return unknown("the compose file is not YAML");
    };
    let Some(services) = document.get("services").and_then(Yaml::as_mapping) else {
        return unknown("no services found in the compose file");
    };
    let mut steered = Vec::new();
    let mut named = Vec::new();
    let mut undefaulted = BTreeSet::new();
    for (name, service) in services {
        let Some(name) = name.as_str() else {
            continue;
        };
        let text = serde_yaml::to_string(service).unwrap_or_default();
        if !CONTROL.iter().any(|c| text.contains(c)) {
            continue;
        }
        let mut takes = Vec::new();
        for (setting, default) in references(&text, &allowed) {
            match default {
                Some(default) => takes.push(format!("{setting} (default {default})")),
                None => {
                    undefaulted.insert(setting);
                }
            }
        }
        if !takes.is_empty() {
            steered.push(format!("{name} takes {}", takes.join(", ")));
            named.push(name.to_owned());
        }
    }
    let rest = if undefaulted.is_empty() {
        String::new()
    } else {
        let rest: Vec<String> = undefaulted.into_iter().collect();
        format!("; read there without a default: {}", rest.join(", "))
    };
    if steered.is_empty() {
        return (
            Status::Pass,
            format!(
                "{} names set by the host at deployment; none with a default reaches a service that \
                 starts containers{rest}",
                allowed.len()
            ),
            Vec::new(),
        );
    }
    (
        Status::Warn,
        format!(
            "{}: set by the host at deployment and measured by name only, so what is started can \
             change without a new compose hash{rest}",
            steered.join("; ")
        ),
        named,
    )
}

/// Each `${NAME}`, `${NAME:-default}` or `${NAME-default}` in `text` naming an allowed name, with
/// its default if not empty; `$${…}` is a literal, not a reference.
fn references(text: &str, allowed: &BTreeSet<&str>) -> BTreeMap<String, Option<String>> {
    let mut found: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        let escaped = rest[..at].ends_with('$');
        let after = &rest[at + 2..];
        let Some(end) = after.find('}') else {
            break;
        };
        let inner = &after[..end];
        rest = &after[end + 1..];
        if escaped {
            continue;
        }
        let (name, default) = match inner.split_once('-') {
            Some((name, default)) => (name.trim_end_matches(':'), Some(default)),
            None => (inner, None),
        };
        if !allowed.contains(name) {
            continue;
        }
        let default = default.filter(|d| !d.is_empty()).map(str::to_owned);
        let entry = found.entry(name.to_owned()).or_default();
        if entry.is_none() {
            *entry = default;
        }
    }
    found
}

/// A compose file as YAML, with anchors resolved and `<<` merges applied. One pass of
/// `apply_merge` leaves the merges of a merged anchor as keys, so it repeats until none is left.
pub fn document(yaml: &str) -> Result<Yaml> {
    let mut document: Yaml = serde_yaml::from_str(yaml).context("not YAML")?;
    for _ in 0..MERGES {
        if !merges(&document) {
            return Ok(document);
        }
        document.apply_merge().context("its merge keys")?;
    }
    ensure!(!merges(&document), "merge keys nested over {MERGES} deep");
    Ok(document)
}

fn merges(value: &Yaml) -> bool {
    match value {
        Yaml::Mapping(map) => map
            .iter()
            .any(|(k, v)| k.as_str() == Some("<<") || merges(v)),
        Yaml::Sequence(items) => items.iter().any(merges),
        Yaml::Tagged(tagged) => merges(&tagged.value),
        _ => false,
    }
}

/// A value as compact JSON when short, else the SHA-256 of that JSON.
fn shown<T: Serialize>(value: &T) -> String {
    let text = serde_json::to_string(value).unwrap_or_default();
    match text.len() {
        0..=SHOWN => text.trim_matches('"').to_owned(),
        _ => hex::encode(Sha256::digest(text.as_bytes())),
    }
}

fn entries(value: Option<&Yaml>) -> BTreeMap<String, &Yaml> {
    let Some(Yaml::Mapping(map)) = value else {
        return BTreeMap::new();
    };
    map.iter()
        .filter_map(|(k, v)| Some((k.as_str()?.to_owned(), v)))
        .collect()
}

fn without<'a>(value: &'a Yaml, key: &str) -> BTreeMap<String, &'a Yaml> {
    let mut all = entries(Some(value));
    all.remove(key);
    all
}

/// Every key of two mappings whose value differs, as `<prefix><key>`, absent on one side named so.
fn compared<T: Serialize + PartialEq>(
    prefix: &str,
    before: &BTreeMap<String, T>,
    after: &BTreeMap<String, T>,
) -> Vec<Change> {
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    keys.into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .map(|k| {
            let side = |m: &BTreeMap<String, T>| m.get(k).map_or(ABSENT.to_owned(), shown);
            Change::new(format!("{prefix}{k}"), side(before), side(after))
        })
        .collect()
}

/// What changed between two measured composes: the hash, each other `app_compose` field, each
/// service (image first, then each setting), and each config, volume or other top-level entry.
pub fn changes(before: &str, after: &str) -> Result<Vec<Change>> {
    if before == after {
        return Ok(Vec::new());
    }
    let parse = |text: &str| -> Result<(BTreeMap<String, Json>, Yaml)> {
        let fields: BTreeMap<String, Json> =
            serde_json::from_str(text).context("app_compose is not a JSON object")?;
        let yaml = fields
            .get("docker_compose_file")
            .and_then(Json::as_str)
            .context("app_compose has no docker_compose_file")?;
        let document = document(yaml)?;
        Ok((fields, document))
    };
    let (mut old_fields, old) = parse(before)?;
    let (mut new_fields, new) = parse(after)?;
    old_fields.remove("docker_compose_file");
    new_fields.remove("docker_compose_file");
    let hash = |text: &str| hex::encode(Sha256::digest(text.as_bytes()));
    let mut out = vec![Change::new("compose hash", hash(before), hash(after))];
    out.extend(compared("", &old_fields, &new_fields));
    let (old_services, new_services) = (entries(old.get("services")), entries(new.get("services")));
    let names: BTreeSet<&String> = old_services.keys().chain(new_services.keys()).collect();
    for name in names {
        let (was, is) = (old_services.get(name), new_services.get(name));
        let image = |s: Option<&&Yaml>| {
            s.map_or(ABSENT, |s| {
                s.get("image").and_then(Yaml::as_str).unwrap_or("no image")
            })
            .to_owned()
        };
        if was.is_none() || is.is_none() || image(was) != image(is) {
            out.push(Change::new(format!("{name} image"), image(was), image(is)));
        }
        let (Some(was), Some(is)) = (was, is) else {
            continue;
        };
        out.extend(compared(
            &format!("{name} "),
            &without(was, "image"),
            &without(is, "image"),
        ));
    }
    let (old_top, new_top) = (without(&old, "services"), without(&new, "services"));
    let scalars = |m: &BTreeMap<String, &Yaml>| -> BTreeMap<String, Yaml> {
        m.iter()
            .filter(|(_, v)| !v.is_mapping())
            .map(|(k, v)| (k.clone(), (*v).clone()))
            .collect()
    };
    out.extend(compared("compose ", &scalars(&old_top), &scalars(&new_top)));
    let sections: BTreeSet<&String> = old_top.keys().chain(new_top.keys()).collect();
    for section in sections {
        out.extend(compared(
            &format!("{section} "),
            &entries(old_top.get(section).copied()),
            &entries(new_top.get(section).copied()),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compose(yaml: &str) -> String {
        serde_json::json!({ "docker_compose_file": yaml }).to_string()
    }

    const PINNED: &str = "services:\n  api:\n    image: org/api@sha256:aa\n    volumes:\n      - /data:/data\nconfigs:\n  c:\n    content: unix:///var/run/docker.sock\n";

    #[test]
    fn merges_of_merged_anchors_apply_and_the_nearest_wins() {
        let yaml = "x-base: &base\n  image: vendor/base@sha256:0\n  user: root\n  privileged: true\n\
                    x-mid: &mid\n  <<: *base\n  user: app\nservices:\n  app:\n    <<: *mid\n    \
                    privileged: false\n";
        let app = document(yaml).unwrap()["services"]["app"].clone();
        assert_eq!(app["image"].as_str(), Some("vendor/base@sha256:0"));
        assert_eq!(app["user"].as_str(), Some("app"));
        assert_eq!(app["privileged"].as_bool(), Some(false));
        assert!(!merges(&app));
    }

    /// JSON that hides its depth in strings `serde_json` before 1.0.157 parsed again, without its
    /// limit of 128 levels (RUSTSEC-2026-0650).
    fn hidden_depth(layers: usize) -> String {
        (0..layers).fold("1".to_owned(), |inner, _| {
            let text = format!("{}{inner}{}", "[".repeat(120), "]".repeat(120))
                .replace('\\', "\\u005c")
                .replace('"', "\\u0022");
            format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#)
        })
    }

    #[test]
    fn hidden_depth_is_refused_not_followed_until_the_stack_ends() {
        let hostile = hidden_depth(400);
        assert!(serde_json::from_str::<serde_json::Value>(&hostile).is_err());
        assert_eq!(appraise(&hostile).0, Status::Unknown);
    }

    #[test]
    fn pinned_without_control_passes() {
        assert_eq!(appraise(&compose(PINNED)).0, Status::Pass);
    }

    #[test]
    fn unpinned_image_fails() {
        let yaml = PINNED.replace("org/api@sha256:aa", "org/api:latest");
        assert_eq!(appraise(&compose(&yaml)).0, Status::Fail);
    }

    #[test]
    fn docker_socket_warns_and_names_the_service() {
        let yaml = PINNED.replace(
            "/data:/data",
            "/var/run/docker.sock:/var/run/docker.sock:ro",
        );
        let (status, detail) = appraise(&compose(&yaml));
        assert_eq!(status, Status::Warn);
        assert!(detail.contains("api can start"));
    }

    #[test]
    fn services_are_read_from_the_services_block_only() {
        let found = services(PINNED);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].images, ["org/api@sha256:aa"]);
        assert!(!found[0].controls);
    }

    #[test]
    fn unreadable_compose_is_unknown() {
        assert_eq!(appraise("{}").0, Status::Unknown);
        assert_eq!(appraise(&compose("version: '3'\n")).0, Status::Unknown);
    }

    const SHARED: &str = "x-env: &env\n  LOG: info\nservices:\n  api:\n    image: org/api@sha256:aa\n    environment: *env\n  proxy:\n    image: org/proxy@sha256:cc\nconfigs:\n  c:\n    content: one\n";

    fn named(before: &str, after: &str) -> Vec<(String, String, String)> {
        changes(before, after)
            .unwrap()
            .into_iter()
            .skip(1)
            .map(|c| (c.what, c.reviewed, c.now))
            .collect()
    }

    fn owned(found: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
        found
            .iter()
            .map(|(w, r, n)| ((*w).into(), (*r).into(), (*n).into()))
            .collect()
    }

    #[test]
    fn the_same_compose_has_no_changes() {
        assert!(
            changes(&compose(SHARED), &compose(SHARED))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_new_image_is_named_with_both_digests_after_the_hash() {
        let after = compose(&SHARED.replace("org/api@sha256:aa", "org/api@sha256:bb"));
        let found = changes(&compose(SHARED), &after).unwrap();
        assert_eq!(found[0].what, "compose hash");
        assert_eq!(found[0].now, hex::encode(Sha256::digest(after.as_bytes())));
        assert_eq!(
            named(&compose(SHARED), &after),
            owned(&[("api image", "org/api@sha256:aa", "org/api@sha256:bb")])
        );
    }

    #[test]
    fn services_added_or_removed_are_named() {
        let after = SHARED.replace(
            "  proxy:\n    image: org/proxy@sha256:cc\n",
            "  cache:\n    image: org/cache@sha256:dd\n",
        );
        assert_eq!(
            named(&compose(SHARED), &compose(&after)),
            owned(&[
                ("cache image", "absent", "org/cache@sha256:dd"),
                ("proxy image", "org/proxy@sha256:cc", "absent"),
            ])
        );
    }

    #[test]
    fn a_change_through_an_anchor_reaches_each_service_using_it() {
        let after = SHARED.replace("LOG: info", "LOG: debug");
        assert_eq!(
            named(&compose(SHARED), &compose(&after)),
            owned(&[
                (
                    "api environment",
                    "{\"LOG\":\"info\"}",
                    "{\"LOG\":\"debug\"}"
                ),
                ("x-env LOG", "info", "debug"),
            ])
        );
    }

    #[test]
    fn configs_and_app_compose_fields_are_compared_and_long_values_hashed() {
        let long = "two ".repeat(40);
        let before =
            serde_json::json!({ "docker_compose_file": SHARED, "kms_enabled": true }).to_string();
        let after = serde_json::json!({
            "docker_compose_file": SHARED.replace("content: one", &format!("content: {long}")),
            "kms_enabled": false,
        })
        .to_string();
        let found = named(&before, &after);
        assert_eq!(
            found[0],
            ("kms_enabled".into(), "true".into(), "false".into())
        );
        assert_eq!(found[1].0, "configs c");
        assert_eq!(found[1].1, "{\"content\":\"one\"}");
        assert_eq!(found[1].2.len(), 64);
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn a_compose_without_its_file_is_an_error() {
        assert!(changes("{}", &compose(SHARED)).is_err());
        assert!(changes(&compose(SHARED), "not json").is_err());
    }

    fn app_compose(allowed: &[&str], yaml: &str) -> String {
        serde_json::json!({"allowed_envs": allowed, "docker_compose_file": yaml}).to_string()
    }

    const LAUNCHER: &str = "services:\n  launcher:\n    image: org/launcher@sha256:aa\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n    environment:\n      - LAUNCHER_CHANNEL=${LAUNCHER_CHANNEL:-latest}\n      - MIN_AGE=${CM_MIN_TAG_AGE_HOURS:-0}\n      - BEARER_TOKEN=${BEARER_TOKEN}\n      - REGISTRY_USER=${DOCKER_REGISTRY_USER:-}\n  certbot:\n    image: org/certbot@sha256:bb\n    command: certonly --email ${CERTBOT_EMAIL:-ops@example.invalid}\n";

    #[test]
    fn settings_with_a_default_reaching_the_launcher_warn_and_the_rest_are_listed() {
        let allowed = [
            "BEARER_TOKEN",
            "CM_MIN_TAG_AGE_HOURS",
            "LAUNCHER_CHANNEL",
            "DOCKER_REGISTRY_USER",
            "CERTBOT_EMAIL",
        ];
        let check = settings(&app_compose(&allowed, LAUNCHER));
        assert_eq!(check.status, Status::Warn, "{}", check.detail);
        assert_eq!(
            check.detail,
            "launcher takes CM_MIN_TAG_AGE_HOURS (default 0), LAUNCHER_CHANNEL (default latest): set \
             by the host at deployment and measured by name only, so what is started can change \
             without a new compose hash; read there without a default: BEARER_TOKEN, \
             DOCKER_REGISTRY_USER"
        );
        assert_eq!(check.services, ["launcher"]);
        assert_eq!((check.link, check.id), (7, SETTINGS));
    }

    #[test]
    fn a_compose_without_allowed_envs_passes() {
        let check = settings(&serde_json::json!({"docker_compose_file": LAUNCHER}).to_string());
        assert_eq!(check.status, Status::Pass, "{}", check.detail);
        assert_eq!(
            check.detail,
            "the host sets no values at deployment (no allowed_envs)"
        );
    }

    #[test]
    fn defaults_outside_a_service_that_starts_containers_and_escaped_references_pass() {
        let yaml = "services:\n  launcher:\n    image: org/launcher@sha256:aa\n    privileged: true\n    command: echo $${LAUNCHER_CHANNEL:-latest} ${BEARER_TOKEN}\n  certbot:\n    image: org/certbot@sha256:bb\n    command: certonly --email ${CERTBOT_EMAIL:-ops@example.invalid}\n";
        let allowed = ["BEARER_TOKEN", "LAUNCHER_CHANNEL", "CERTBOT_EMAIL"];
        let check = settings(&app_compose(&allowed, yaml));
        assert_eq!(check.status, Status::Pass, "{}", check.detail);
        assert_eq!(
            check.detail,
            "3 names set by the host at deployment; none with a default reaches a service that \
             starts containers; read there without a default: BEARER_TOKEN"
        );
        assert!(check.services.is_empty());
    }
}
