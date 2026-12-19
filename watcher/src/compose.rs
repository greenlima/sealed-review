use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value as Json;
use serde_yaml::Value as Yaml;
use sha2::{Digest, Sha256};

use crate::drift::Change;
use crate::verdict::{Check, Status};

/// Longest value shown as itself in a change; a longer one is shown by its SHA-256.
const SHOWN: usize = 80;
const ABSENT: &str = "absent";

/// Mounts or settings that let a container start or change other containers.
const CONTROL: [&str; 3] = ["docker.sock", "/var/run:/var/run", "privileged: true"];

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

/// A compose file as YAML, with anchors resolved and `<<` merges applied.
pub fn document(yaml: &str) -> Result<Yaml> {
    let mut document: Yaml = serde_yaml::from_str(yaml).context("not YAML")?;
    document.apply_merge().context("its merge keys")?;
    Ok(document)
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
}
