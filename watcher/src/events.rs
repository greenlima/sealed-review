use dcap_qvl::quote::TDReport10;
use sha2::{Digest, Sha256, Sha384};

use crate::report::Event;
use crate::verdict::Check;

/// dstack's runtime event digest: `SHA-384(event_type LE32 || ":" || event || ":" || payload)`.
pub fn runtime_digest(event: &Event, payload: &[u8]) -> [u8; 48] {
    Sha384::new()
        .chain_update(event.event_type.to_le_bytes())
        .chain_update(b":")
        .chain_update(event.event.as_bytes())
        .chain_update(b":")
        .chain_update(payload)
        .finalize()
        .into()
}

fn extend(register: &mut [u8; 48], digest: &[u8]) {
    *register = Sha384::new()
        .chain_update(*register)
        .chain_update(digest)
        .finalize()
        .into();
}

/// dstack's last boot event; software started afterwards can still extend RTMR3.
const BOOT_END: &str = "system-ready";

/// The payload RTMR3 measured under `name` during the boot. None unless the boot ended and exactly
/// one event of that name exists, before the first `system-ready`: a repeat or a late one is refused.
pub fn booted(events: &[Event], name: &str) -> Option<Vec<u8>> {
    let mut found: Option<&Event> = None;
    let mut ended = false;
    for event in events.iter().filter(|e| e.imr == 3) {
        if event.event == BOOT_END {
            ended = true;
        } else if event.event == name {
            if ended || found.is_some() {
                return None;
            }
            found = Some(event);
        }
    }
    hex::decode(&found.filter(|_| ended)?.event_payload).ok()
}

/// Every value RTMR3 held from the end of the boot on, when `events` lead to the `quoted` one; the
/// quoted value alone when they do not.
pub fn held(events: &[Event], quoted: &[u8; 48]) -> Vec<String> {
    let mut register = [0u8; 48];
    let mut ended = false;
    let mut values = Vec::new();
    for event in events.iter().filter(|e| e.imr == 3) {
        let payload = hex::decode(&event.event_payload).unwrap_or_default();
        extend(&mut register, &runtime_digest(event, &payload));
        ended |= event.event == BOOT_END;
        if ended {
            values.push(hex::encode(register));
        }
    }
    if ended && register == *quoted {
        values
    } else {
        vec![hex::encode(quoted)]
    }
}

/// The report's own ids, outside the quote, that RTMR3's `instance-id` and `app-id` events measure.
pub struct Ids<'a> {
    pub instance_id: &'a str,
    pub app_id: &'a str,
}

/// The report's ids that their boot events do not carry, a missing, repeated or late event included.
fn unmatched(
    instance_event: Option<&[u8]>,
    app_event: Option<&[u8]>,
    ids: &Ids,
) -> Vec<&'static str> {
    let measured = |event: Option<&[u8]>, id: &str| {
        event.is_some_and(|e| hex::encode(e).eq_ignore_ascii_case(id))
    };
    [
        ("instance_id", measured(instance_event, ids.instance_id)),
        ("app_id", measured(app_event, ids.app_id)),
    ]
    .into_iter()
    .filter(|(_, ok)| !ok)
    .map(|(name, _)| name)
    .collect()
}

/// Whether two records of one event agree. The log taken with a quote leaves out the payloads of boot
/// events and the digests of RTMR3's, so a digest left out is recomputed.
fn same(a: &Event, b: &Event) -> bool {
    if (a.imr, a.event_type, &a.event) != (b.imr, b.event_type, &b.event) {
        return false;
    }
    if a.imr != 3 {
        return a.digest.eq_ignore_ascii_case(&b.digest);
    }
    let digest = |e: &Event| {
        let payload = hex::decode(&e.event_payload).ok()?;
        let computed = hex::encode(runtime_digest(e, &payload));
        (e.digest.is_empty() || e.digest.eq_ignore_ascii_case(&computed)).then_some(computed)
    };
    digest(a).is_some_and(|d| Some(d) == digest(b))
}

/// How the saved copy of the event log relates to `events`: a note when it is an earlier part of
/// them, an error when it contradicts them.
fn copy(events: &[Event], saved: &[Event]) -> Result<Option<String>, String> {
    let agrees = saved.len() <= events.len() && saved.iter().zip(events).all(|(s, e)| same(s, e));
    if !agrees {
        return Err("the copy of the event log in info contradicts it".to_owned());
    }
    Ok((saved.len() < events.len()).then(|| {
        format!(
            "the copy of the event log in info is out of date: it holds the first {} of them",
            saved.len()
        )
    }))
}

/// Replays all four RTMRs in one pass, recomputing and cross-checking every RTMR3 event. `saved` is
/// the report's other copy of the log, which may be older but must not contradict `events`.
pub fn checks(
    events: &[Event],
    saved: &[Event],
    td: &TDReport10,
    app_compose: &str,
    os_image_hash: &[u8],
    ids: &Ids,
) -> Vec<Check> {
    let mut registers = [[0u8; 48]; 4];
    let mut bad_digests: Vec<&str> = Vec::new();
    let mut malformed = false;

    for event in events {
        let (Ok(digest), Some(register)) = (
            hex::decode(&event.digest),
            registers.get_mut(event.imr as usize),
        ) else {
            malformed = true;
            continue;
        };
        if event.imr != 3 {
            extend(register, &digest);
            continue;
        }
        let payload = hex::decode(&event.event_payload).unwrap_or_default();
        let computed = runtime_digest(event, &payload);
        if !digest.is_empty() && digest != computed {
            bad_digests.push(&event.event);
        }
        extend(register, &computed);
    }

    let quoted = [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3];
    let mismatched: Vec<String> = (0..4)
        .filter(|&i| registers[i] != quoted[i])
        .map(|i| format!("RTMR{i}"))
        .collect();
    let replayed = !malformed && mismatched.is_empty();
    let mut replay_detail = if replayed {
        format!("{} events replay to RTMR0–3", events.len())
    } else {
        format!(
            "mismatch: [{}]; malformed events: {malformed}",
            mismatched.join(", ")
        )
    };
    let copy = copy(events, saved);
    let replay_ok = replayed && copy.is_ok();
    if let Ok(Some(note)) | Err(note) = copy {
        replay_detail.push_str("; ");
        replay_detail.push_str(&note);
    }

    let compose_hash = Sha256::digest(app_compose.as_bytes());
    let compose_ok = booted(events, "compose-hash").as_deref() == Some(compose_hash.as_slice());
    let image_ok = booted(events, "os-image-hash").as_deref() == Some(os_image_hash);
    let unmatched = unmatched(
        booted(events, "instance-id").as_deref(),
        booted(events, "app-id").as_deref(),
        ids,
    );
    let ids_ok = unmatched.is_empty();
    let ids_detail = match ids_ok {
        true => "true".to_owned(),
        false => format!("false ({})", unmatched.join(", ")),
    };
    let events_ok = bad_digests.is_empty() && compose_ok && image_ok && ids_ok;
    let events_detail = format!(
        "digests recomputed (bad: [{}]); compose-hash event matches app_compose: {compose_ok}; \
         os-image-hash event matches vm_config: {image_ok}; instance-id and app-id events match \
         the report: {ids_detail}",
        bad_digests.join(", ")
    );

    vec![
        Check::from_bool(3, "rtmr_replay", replay_ok, replay_detail),
        Check::from_bool(5, "rtmr3_events", events_ok, events_detail),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: Ids = Ids {
        instance_id: "7bb9af0ac5b0e22dde3903218f58e56f743164a1",
        app_id: "2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b",
    };

    fn event(imr: u32, name: &str, payload: &[u8]) -> Event {
        Event {
            imr,
            event_type: 0x0800_0001,
            digest: String::new(),
            event: name.to_owned(),
            event_payload: hex::encode(payload),
        }
    }

    #[test]
    fn rtmr3_is_followed_from_the_boot_s_end_only_when_the_events_lead_to_the_quote() {
        let events = [
            event(3, "app-id", b"a"),
            event(3, "system-ready", b""),
            event(1, "other", b"x"),
            event(3, "report-key", b"k"),
        ];
        let after = |n: usize| {
            let mut register = [0u8; 48];
            for e in events[..n].iter().filter(|e| e.imr == 3) {
                let payload = hex::decode(&e.event_payload).unwrap();
                extend(&mut register, &runtime_digest(e, &payload));
            }
            register
        };
        let (booted, now) = (after(2), after(4));
        assert_eq!(held(&events, &now), [booted, now].map(hex::encode));
        assert_eq!(held(&events[..3], &now), [hex::encode(now)]);
        assert_eq!(held(&events[..1], &after(1)), [hex::encode(after(1))]);
        assert_eq!(held(&[], &now), [hex::encode(now)]);
    }

    #[test]
    fn a_boot_value_is_read_once_and_only_before_the_boot_ends() {
        let app = event(3, "app-id", b"app");
        let other = event(3, "app-id", b"other");
        let end = event(3, BOOT_END, b"");
        let late = event(3, "container-event", b"x");
        let read = |events: &[&Event]| {
            let events: Vec<Event> = events.iter().map(|e| (*e).clone()).collect();
            booted(&events, "app-id")
        };
        assert_eq!(read(&[&app, &end]).as_deref(), Some(&b"app"[..]));
        assert_eq!(
            read(&[&app, &end, &late, &end]).as_deref(),
            Some(&b"app"[..])
        );
        assert_eq!(read(&[&app]), None, "the boot never ended");
        assert_eq!(read(&[&end, &app]), None, "late");
        assert_eq!(read(&[&app, &end, &other]), None, "late, another value");
        assert_eq!(read(&[&app, &end, &other, &end]), None, "a second end");
        assert_eq!(read(&[&app, &other, &end]), None, "repeated");
        assert_eq!(read(&[&app, &app, &end]), None, "repeated, equal");
        assert_eq!(read(&[&end]), None, "missing");
        let elsewhere = [event(2, "app-id", b"app"), event(3, BOOT_END, b"")];
        assert_eq!(booted(&elsewhere, "app-id"), None, "another register");
        let unmeasured_end = [app.clone(), event(2, BOOT_END, b"")];
        assert_eq!(booted(&unmeasured_end, "app-id"), None, "end elsewhere");
    }

    #[test]
    fn each_report_id_must_be_the_one_its_event_measures() {
        let instance = hex::decode(IDS.instance_id).unwrap();
        let app = hex::decode(IDS.app_id).unwrap();
        assert!(unmatched(Some(&instance), Some(&app), &IDS).is_empty());
        let upper = Ids {
            instance_id: &IDS.instance_id.to_ascii_uppercase(),
            ..IDS
        };
        assert!(unmatched(Some(&instance), Some(&app), &upper).is_empty());
        assert_eq!(unmatched(Some(&app), Some(&app), &IDS), ["instance_id"]);
        assert_eq!(unmatched(Some(&instance), None, &IDS), ["app_id"]);
        assert_eq!(unmatched(None, None, &IDS), ["instance_id", "app_id"]);
    }
}
