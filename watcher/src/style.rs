//! How `ask` and `drift` read on a terminal: colour only when stderr is one and `NO_COLOR` is unset.

use std::io::IsTerminal;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::drift::{Change, Drift, Seen};
use crate::feed::{ALG, Current, METHOD, OpenCheck, Summary};
use crate::gate::{Pass, Refusal, Signer, scope_name};
use crate::mirror::{Report, Standing, State};
use crate::models::{Listing, Machine, Reason, Since};
use crate::routes;
use crate::verdict::{Status, Tier};

/// 256-colour codes, so the colours do not depend on the terminal's scheme.
const GREEN: &str = "1;38;5;42";
const YELLOW: &str = "1;38;5;220";
const RED: &str = "1;38;5;203";
const MAGENTA: &str = "1;38;5;177";
const CYAN: &str = "38;5;45";
const DIM: &str = "2";
const BOLD: &str = "1";
const WIDEST: usize = 120;
const NARROWEST_REASON: usize = 24;
const FRAMES: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const HEADINGS: [&str; 4] = ["status", "machine", "check", "reason"];

#[derive(Debug, Clone, Copy)]
pub struct Style {
    color: bool,
    live: bool,
    width: usize,
}

/// Animates a line on stderr until dropped, then clears it.
pub struct Spinner {
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Style {
    pub fn stderr() -> Self {
        let live = std::io::stderr().is_terminal();
        let width = terminal_size::terminal_size_of(std::io::stderr())
            .map_or(100, |(w, _)| usize::from(w.0));
        Self {
            color: live && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
            live,
            width: width.min(WIDEST),
        }
    }

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn tier(self, tier: Tier) -> String {
        let (code, name) = shade(tier);
        self.paint(code, name)
    }

    fn ok(self) -> String {
        self.paint(GREEN, "✓")
    }

    /// Shows `label` with a spinner and the seconds waited, on a terminal only.
    pub fn spin(self, label: &str) -> Spinner {
        let done = Arc::new(AtomicBool::new(false));
        let thread = self.live.then(|| {
            let done = Arc::clone(&done);
            let label = label.to_owned();
            std::thread::spawn(move || {
                let start = Instant::now();
                for frame in FRAMES.iter().cycle() {
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                    let spent = start.elapsed().as_secs_f32();
                    let frame = self.paint(CYAN, &frame.to_string());
                    eprint!(
                        "\r\x1b[2K{frame} {label} {}",
                        self.paint(DIM, &format!("{spent:.1} s"))
                    );
                    std::thread::sleep(Duration::from_millis(80));
                }
                eprint!("\r\x1b[2K");
            })
        });
        Spinner { done, thread }
    }

    /// The gate's verdict, then a table of the checks it did not pass.
    pub fn passed(self, pass: &Pass) -> String {
        let keys = pass.tls_keys.len();
        let gate = format!(
            "{} {}  entry {} · {} · {keys} reviewed TLS key{}\n",
            self.ok(),
            self.paint(BOLD, "gate passed"),
            pass.seq,
            self.tier(pass.status),
            plural(keys)
        );
        format!("{gate}{}", self.checks(&pass.open))
    }

    /// A refusal with every reason, then the checks the host's verdict did not pass.
    pub fn refused(self, error: &anyhow::Error) -> String {
        let open = error
            .downcast_ref::<Refusal>()
            .map_or(&[][..], |r| r.open.as_slice());
        format!("{}\n{}", self.failed(error), self.checks(open))
    }

    fn checks(self, open: &[OpenCheck]) -> String {
        if open.is_empty() {
            return String::new();
        }
        let count = open.len();
        let intro = self.paint(
            DIM,
            &format!(
                "  {count} check{} did not pass; each is explained in METHOD.md\n",
                plural(count)
            ),
        );
        format!("{intro}{}", self.table(open))
    }

    fn table(self, open: &[OpenCheck]) -> String {
        let rows: Vec<[String; 3]> = open
            .iter()
            .map(|c| {
                [
                    label(c.status).to_owned(),
                    scope_name(&c.scope),
                    c.id.clone(),
                ]
            })
            .collect();
        let fixed: [usize; 3] = std::array::from_fn(|i| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain([HEADINGS[i].chars().count()])
                .max()
                .unwrap_or_default()
        });
        let borders = 3 * HEADINGS.len() + 1;
        let reason = self
            .width
            .saturating_sub(fixed.iter().sum::<usize>() + borders)
            .max(NARROWEST_REASON);
        let widths = [fixed[0], fixed[1], fixed[2], reason];
        let line = |left: &str, mid: &str, right: &str| {
            let cells: Vec<String> = widths.iter().map(|w| "─".repeat(w + 2)).collect();
            format!(
                "{}\n",
                self.paint(DIM, &format!("{left}{}{right}", cells.join(mid)))
            )
        };
        let bar = self.paint(DIM, "│");
        let row = |cells: [String; 4]| {
            let inner: Vec<String> = cells.into_iter().map(|c| format!(" {c} ")).collect();
            format!("{bar}{}{bar}\n", inner.join(&bar))
        };
        let heading = row(std::array::from_fn(|i| {
            self.paint(BOLD, &pad(HEADINGS[i], widths[i]))
        }));
        let body: Vec<String> = open
            .iter()
            .zip(&rows)
            .map(|(check, cells)| {
                let code = colour(check.status);
                wrap(&check.detail, reason)
                    .iter()
                    .enumerate()
                    .map(|(i, text)| {
                        let first = i == 0;
                        let shown = |s: &str| if first { s.to_owned() } else { String::new() };
                        row([
                            self.paint(code, &pad(&shown(&cells[0]), widths[0])),
                            pad(&shown(&cells[1]), widths[1]),
                            self.paint(code, &pad(&shown(&cells[2]), widths[2])),
                            pad(text, reason),
                        ])
                    })
                    .collect()
            })
            .collect();
        format!(
            "{}{heading}{}{}{}",
            line("┌", "┬", "┐"),
            line("├", "┼", "┤"),
            body.join(&line("├", "┼", "┤")),
            line("└", "┴", "┘")
        )
    }

    /// The server key the answer came over and, through the gateway, the key it was sealed to: one
    /// instance's own, or the model key every instance shares.
    pub fn served(self, tls_key: &str, model_key: Option<&str>, instance: Option<&str>) -> String {
        let mut out = format!(
            "{} answered on the connection with TLS key {}\n",
            self.ok(),
            self.paint(CYAN, tls_key)
        );
        if let Some(key) = model_key {
            out.push_str(&format!(
                "{} end-to-end encrypted to {} {}\n",
                self.ok(),
                holder(instance, "the shared model key"),
                self.paint(CYAN, key)
            ));
        }
        if let Some(id) = instance {
            out.push_str(&format!(
                "  wherever the gateway forwarded it, only instance {} can read this request or sign its answer, so forwarding_observable does not apply to it\n",
                short(id)
            ));
        }
        out
    }

    /// Who signed a stream, or why it carries no signature.
    pub fn signed(self, signed: &anyhow::Result<Signer>, instance: Option<&str>) -> String {
        let warn = self.paint(YELLOW, "▲");
        match signed {
            Ok(Signer::Model(key)) => format!(
                "{} signed by {} {}",
                self.ok(),
                holder(instance, "model key"),
                self.paint(CYAN, &key[..16])
            ),
            Ok(Signer::Gateway(key)) => format!(
                "{warn} signed by the gateway only (key {}): it does not show which model wrote it",
                self.paint(CYAN, &key[..16])
            ),
            Err(error) => format!("{warn} not signed: {error:#}"),
        }
    }

    /// The rule above the model's answer, naming the model.
    pub fn opening(self, model: &str) -> String {
        let title = format!("─── {model} ");
        let fill = "─".repeat(self.width.saturating_sub(title.chars().count()));
        self.paint(MAGENTA, &format!("{title}{fill}"))
    }

    pub fn closing(self) -> String {
        self.paint(MAGENTA, &"─".repeat(self.width))
    }

    pub fn failed(self, error: &anyhow::Error) -> String {
        format!("{} {error:#}", self.paint(RED, "✗"))
    }

    /// `drift`'s findings per host: each machine's state, what a change means and each value as
    /// reviewed and now, then whether a new review is due.
    pub fn drift(self, drifts: &[Drift]) -> String {
        let mut out = String::new();
        for d in drifts {
            out.push_str(&format!(
                "{}  {}\n",
                self.paint(BOLD, &d.host),
                self.paint(DIM, &format!("entry {}", d.seq))
            ));
            for seen in &d.machines {
                out.push_str(&self.seen(seen));
            }
            if let Some(logs) = &d.logs {
                out.push_str(&format!("  {}\n", self.paint(DIM, logs)));
            }
            out.push('\n');
        }
        let result = match crate::drift::due(drifts) {
            None => self.paint(
                GREEN,
                "✓ every reviewed machine reached matches its verdict",
            ),
            Some(reasons) => format!("{} {reasons}", self.paint(RED, "✗ a new review is due:")),
        };
        out.push_str(&result);
        out.push('\n');
        out
    }

    /// `verify`'s summary: the feed's head and keys, then one line per host's current verdict.
    pub fn verified(self, summary: &Summary, now: u64) -> String {
        let head = summary.head.as_ref().map_or("no entries".to_owned(), |h| {
            format!("head {} {}", h.seq, abbreviated(&h.sha256))
        });
        let keys: Vec<String> = summary
            .keys
            .iter()
            .map(|k| {
                let mut name = match k.alg {
                    ALG => short(&k.kid).to_owned(),
                    alg => format!("{alg} {}", short(&k.kid)),
                };
                if let Some(seq) = k.added_by {
                    name.push_str(&format!(" (added by entry {seq})"));
                }
                match k.retired_by {
                    Some(seq) => format!("{name} (retired by entry {seq})"),
                    None => name,
                }
            })
            .collect();
        let mut out = format!(
            "{} {} · {head} · keys {}\n",
            self.ok(),
            self.paint(
                BOLD,
                &format!(
                    "{} entr{} verified",
                    summary.entries,
                    if summary.entries == 1 { "y" } else { "ies" }
                )
            ),
            keys.join(", ")
        );
        if summary.method > METHOD {
            out.push_str(&format!(
                "  {} method {} applies, which this build does not know; use a release that does\n",
                self.paint(RED, "✗"),
                summary.method
            ));
        }
        if let Some(next) = &summary.method_next {
            out.push_str(&format!(
                "  {} method {} applies from {}: {}\n",
                self.paint(YELLOW, "▲"),
                next.version,
                utc(next.from),
                next.page
            ));
        }
        if summary.current.is_empty() {
            return out;
        }
        let host = summary
            .current
            .iter()
            .map(|c| c.host.chars().count())
            .chain(["host".len()])
            .max()
            .unwrap_or_default();
        out.push_str(&self.paint(
            DIM,
            &format!(
                "  {}  entry  {}  machines  open  expires\n",
                pad("host", host),
                pad("status", 15)
            ),
        ));
        for c in &summary.current {
            out.push_str(&format!(
                "  {}  {:>5}  {}  {:>8}  {:>4}  {}\n",
                pad(&c.host, host),
                c.seq,
                self.standing(c),
                c.machines.len(),
                c.open.len(),
                self.expiry(c, now)
            ));
            if let (Some(seq), Some(reason)) = (c.corrected_by, &c.correction) {
                out.push_str(&format!("      entry {seq}: {reason}\n"));
            }
            out.extend(c.neighbours.iter().map(|n| {
                format!(
                    "      {}  {} runs beside it on {}, named by {}\n",
                    self.paint(colour(n.status), label(n.status)),
                    n.service,
                    scope_name(&n.machine),
                    n.check
                )
            }));
        }
        out.push_str(&self.paint(
            DIM,
            "  --json prints each verdict's TLS and model keys, machines and open checks\n",
        ));
        out
    }

    fn standing(self, current: &Current) -> String {
        if current.ended.is_some() {
            return self.paint(DIM, &pad("ended", 15));
        }
        let (code, name) = shade(current.status);
        self.paint(code, &pad(name, 15))
    }

    fn expiry(self, current: &Current, now: u64) -> String {
        let unknown = match current.method > METHOD {
            true => format!(" · method {}, unknown to this build", current.method),
            false => String::new(),
        };
        let corrected = current
            .corrected_by
            .map(|seq| format!(" · corrected by entry {seq}"))
            .unwrap_or_default()
            + &unknown;
        if let Some(ended) = &current.ended {
            let instead = ended
                .successor
                .as_ref()
                .map(|s| format!("; use {s}"))
                .unwrap_or_default();
            return self.paint(DIM, &format!("{}{instead}", ended.reason));
        }
        if current.expired {
            return self.paint(RED, &format!("expired {}{corrected}", utc(current.exp)));
        }
        format!(
            "{} (in {}){corrected}",
            utc(current.exp),
            left(current.exp.saturating_sub(now))
        )
    }

    /// `models`' listing: each machine with its models and what its launcher log leaves running,
    /// then the models left out and what changed since the previous run.
    pub fn models(self, listing: &Listing) -> String {
        let mut out = format!(
            "{}  {}\n  {} of {} catalog models on {} machine{}, as the answers state\n",
            self.paint(BOLD, "NEAR's sealed models"),
            self.paint(DIM, &utc(listing.fetched_at)),
            listing.sealed.len(),
            listing.catalog,
            listing.machines.len(),
            plural(listing.machines.len())
        );
        for m in &listing.machines {
            out.push_str(&format!(
                "\n{}  {}\n",
                self.paint(BOLD, &format!("{}…", prefix(&m.info.instance_id, 12))),
                self.paint(
                    DIM,
                    &format!(
                        "{} · compose {} · {} model{}",
                        m.info.app_name,
                        prefix(&m.info.compose_hash, 8),
                        m.models.len(),
                        plural(m.models.len())
                    )
                )
            ));
            out.extend(m.models.iter().map(|model| match routes::listed(model) {
                true => format!("  {model}  {}\n", self.paint(GREEN, "in the feed")),
                false => format!("  {model}\n"),
            }));
            if m.sdk_only {
                out.push_str(&format!(
                    "  {} its answers carry dstack_attestation, which NEAR verifies with its SDK only: no review by this build passes it\n",
                    self.paint(YELLOW, "▲")
                ));
            }
            if let Some(evidence) = &m.evidence {
                out.push_str(&format!("    {}\n", self.paint(DIM, &evidence.describe())));
            }
            out.push_str(&self.models_running(m));
        }
        let width = listing
            .excluded
            .iter()
            .filter(|e| e.reason != Reason::Incognito)
            .map(|e| e.model.len())
            .max()
            .unwrap_or_default();
        out.push_str(&format!("\n{}\n", self.paint(BOLD, "excluded")));
        for e in listing
            .excluded
            .iter()
            .filter(|e| e.reason != Reason::Incognito)
        {
            let why = match e.reason {
                Reason::NoReport => format!("no machine: {}", e.detail.as_deref().unwrap_or("")),
                _ => "a third party's machine, under its own attestation".to_owned(),
            };
            out.push_str(&format!(
                "  {} {}  {why}\n",
                self.paint(YELLOW, "▲"),
                pad(&e.model, width)
            ));
        }
        let incognito = listing
            .excluded
            .iter()
            .filter(|e| e.reason == Reason::Incognito)
            .count();
        out.push_str(&format!(
            "  {} {incognito} model{} with no TEE evidence from the gateway, served at the vendor (Incognito); --json lists them with the gateway's reason\n",
            self.paint(DIM, "·"),
            plural(incognito)
        ));
        for model in &listing.listed_unsealed {
            out.push_str(&format!(
                "  {} {model}  in the feed's routes, but not sealed in this run\n",
                self.paint(YELLOW, "▲")
            ));
        }
        out.push_str(&self.models_deprecated(listing));
        if let Some(since) = &listing.since_previous {
            out.push_str(&self.models_since(since));
        }
        out
    }

    fn models_deprecated(self, listing: &Listing) -> String {
        if listing.deprecated.is_empty() {
            return String::new();
        }
        let mut out = format!("\n{}\n", self.paint(BOLD, "deprecated"));
        for d in &listing.deprecated {
            let successor = d
                .successor
                .as_deref()
                .map_or_else(String::new, |s| format!(", successor {s}"));
            let (mark, routes) = match d.listed {
                true => (self.paint(YELLOW, "▲"), "; in the feed's routes"),
                false => (self.paint(DIM, "·"), ""),
            };
            out.push_str(&format!(
                "  {mark} {}  from {}{successor}{routes}\n",
                d.model, d.date
            ));
        }
        out
    }

    fn models_running(self, m: &Machine) -> String {
        let head = format!("{} launcher log action{}", m.actions, plural(m.actions));
        if m.deployments.is_empty() {
            return format!(
                "  {}\n",
                self.paint(DIM, &format!("{head}, nothing left running"))
            );
        }
        let mut out = format!(
            "  {}\n",
            self.paint(DIM, &format!("{head}, leaving running:"))
        );
        for d in &m.deployments {
            let sha = d
                .release
                .sha256
                .as_deref()
                .map_or("no SHA-256", |s| prefix(s, 8));
            let unsure = match d.maybe_removed.as_slice() {
                [] => String::new(),
                removed => format!(
                    "; may have been removed (project not logged): {}",
                    removed.join(", ")
                ),
            };
            out.push_str(&format!(
                "    {}\n",
                self.paint(
                    DIM,
                    &format!("{} {sha}: {}{unsure}", d.file, d.services.join(", "))
                )
            ));
        }
        out
    }

    fn models_since(self, since: &Since) -> String {
        let mut out = format!(
            "\n{}  {}\n",
            self.paint(BOLD, "since the previous run"),
            self.paint(DIM, &utc(since.previous_fetched_at))
        );
        let lines = [
            ("+", GREEN, "new in the catalog", &since.models_added),
            ("-", RED, "gone from the catalog", &since.models_removed),
            ("+", GREEN, "sealed", &since.sealed_added),
            ("-", RED, "no longer sealed", &since.sealed_removed),
            ("+", GREEN, "new machines", &since.machines_added),
            ("-", RED, "machines gone", &since.machines_removed),
            ("▲", YELLOW, "newly deprecated", &since.deprecated_added),
        ];
        for (mark, code, what, list) in lines.iter().filter(|l| !l.3.is_empty()) {
            out.push_str(&format!(
                "  {} {what}: {}\n",
                self.paint(code, mark),
                list.join(", ")
            ));
        }
        if !since.changed() {
            out.push_str(&format!("  {} nothing changed\n", self.ok()));
        }
        out
    }

    pub fn mirror(self, report: &Report) -> String {
        let bad = |text: &str| format!("  {} {text}\n", self.paint(RED, "✗"));
        let good = |text: &str| format!("  {} {text}\n", self.ok());
        let mut out = format!(
            "{}  {}\n",
            self.paint(BOLD, &report.contract),
            self.paint(DIM, &format!("block {}", report.height))
        );
        let rpc = report
            .providers
            .iter()
            .map(|p| p.rpc.len())
            .max()
            .unwrap_or_default();
        for p in &report.providers {
            match (&p.state, &p.error) {
                (Some(state), _) => out.push_str(&good(&format!(
                    "{}  head {} · {} access key{}",
                    pad(&p.rpc, rpc),
                    state.head.as_ref().map_or(0, |h| h.seq),
                    state.keys,
                    plural(state.keys)
                ))),
                (None, error) => out.push_str(&bad(&format!(
                    "{}  {}",
                    pad(&p.rpc, rpc),
                    error.as_deref().unwrap_or("no answer")
                ))),
            }
        }
        if !report.agree {
            out.push_str(&bad(
                "the providers do not agree on the contract and its entries",
            ));
            return out;
        }
        let answered: Vec<&State> = report
            .providers
            .iter()
            .filter_map(|p| p.state.as_ref())
            .collect();
        out.push_str(&good(&match answered.len() == report.providers.len() {
            true => format!("all {} providers agree", answered.len()),
            false => format!(
                "{} of {} providers answered, and they agree",
                answered.len(),
                report.providers.len()
            ),
        }));
        let keys = answered.first().map_or(0, |s| s.keys);
        out.push_str(&match report.locked {
            true => good("locked: no access key can change its code"),
            false => bad(&format!(
                "not locked: {keys} access key{} can change its code",
                plural(keys)
            )),
        });
        out.push_str(&match report.same_keys {
            true => good("holds this feed's keys"),
            false => bad("holds feed keys other than this feed's"),
        });
        out.push_str(&match report.same_checkpoint {
            None => String::new(),
            Some(true) => good("holds this feed's checkpoint"),
            Some(false) => bad("holds a checkpoint other than this feed's"),
        });
        out.push_str(&match &report.standing {
            Some(Standing::InSync) => good("in sync with this feed"),
            Some(Standing::Behind { missing }) => format!(
                "  {} behind: entr{} {} not appended yet\n",
                self.paint(YELLOW, "▲"),
                if missing.len() == 1 { "y" } else { "ies" },
                missing
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Some(Standing::Ahead { mirror, feed }) => bad(&format!(
                "ahead: the mirror holds {mirror} entries, this feed {feed}; this feed is old or cut short"
            )),
            Some(Standing::Forked { seq }) => bad(&format!(
                "forked: the mirror's entry {seq} is not this feed's"
            )),
            None => String::new(),
        });
        if report.ok {
            out.push_str(&self.paint(GREEN, "✓ the mirror confirms this feed"));
            out.push('\n');
        }
        out
    }

    fn seen(self, seen: &Seen) -> String {
        let (mark, code, name, note, changes): (&str, &str, String, String, &[Change]) = match seen
        {
            Seen::Unchanged { scope } => {
                ("✓ unchanged", GREEN, scope_name(scope), String::new(), &[])
            }
            Seen::Changed {
                scope,
                means,
                changes,
            } => (
                "▲ changed",
                YELLOW,
                scope_name(scope),
                self.paint(BOLD, &means.join("; ")),
                changes,
            ),
            Seen::Unrecorded { scope } => (
                "· unrecorded",
                DIM,
                scope_name(scope),
                self.paint(DIM, "(the verdict recorded nothing to compare)"),
                &[],
            ),
            Seen::Replica {
                role,
                instance_id,
                of,
            } => (
                "· replica",
                DIM,
                format!("{role} {}", &instance_id[..instance_id.len().min(8)]),
                self.paint(DIM, &format!("(booted as {} was)", scope_name(of))),
                &[],
            ),
            Seen::NotReviewed {
                role,
                instance_id,
                admitted,
            } => {
                let name = format!("{role} {}", &instance_id[..instance_id.len().min(8)]);
                if *admitted {
                    let note = self.paint(BOLD, "in no verdict, and the gate admits it");
                    ("▲ not reviewed", YELLOW, name, note, &[])
                } else {
                    let note = self.paint(DIM, "(not in the verdict)");
                    ("· not reviewed", DIM, name, note, &[])
                }
            }
            Seen::NotReached { scope } => {
                ("· not reached", DIM, scope_name(scope), String::new(), &[])
            }
        };
        let line = format!(
            "  {}  {}  {note}",
            self.paint(code, &pad(mark, 14)),
            pad(&name, 18)
        );
        format!("{}\n{}", line.trim_end(), self.changes(changes, 6))
    }

    /// Each change on its own line, `before → after`, under a common column.
    fn changes(self, changes: &[Change], indent: usize) -> String {
        let widest = changes
            .iter()
            .map(|c| c.what.chars().count())
            .max()
            .unwrap_or(0);
        changes
            .iter()
            .map(|c| {
                format!(
                    "{:indent$}{}  {} → {}\n",
                    "",
                    pad(&c.what, widest),
                    abbreviated(&c.reviewed),
                    self.paint(BOLD, &abbreviated(&c.now))
                )
            })
            .collect()
    }

    /// What `gateway check --previous` found changed in the gateway's compose since the previous entry.
    pub fn since(self, changes: &[Change]) -> String {
        if changes.is_empty() {
            return format!(
                "{}\n",
                self.paint(GREEN, "✓ the gateway's compose is the previous entry's")
            );
        }
        format!(
            "{}\n{}{}\n",
            self.paint(
                YELLOW,
                "▲ the gateway's compose changed since the previous entry:"
            ),
            self.changes(changes, 2),
            self.paint(
                DIM,
                "a hash stands for a value too long to show; review each change before drafting, and name it in the entry's claims"
            )
        )
    }
}

/// A hash, or an image's digest, cut to its first 12 digits; any other value as it is.
fn abbreviated(value: &str) -> String {
    let is_hash = |v: &str| v.len() >= 32 && v.chars().all(|c| c.is_ascii_hexdigit());
    if is_hash(value) {
        return format!("{}…", &value[..12]);
    }
    match value.split_once("@sha256:") {
        Some((name, digest)) if is_hash(digest) => format!("{name}@sha256:{}…", &digest[..12]),
        _ => value.to_owned(),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn shade(tier: Tier) -> (&'static str, &'static str) {
    match tier {
        Tier::Affirming => (GREEN, "affirming"),
        Tier::Warning => (YELLOW, "warning"),
        Tier::Contraindicated => (RED, "contraindicated"),
        Tier::None => (MAGENTA, "none"),
    }
}

/// A feed key's id cut to its first 8 characters.
fn short(kid: &str) -> &str {
    prefix(kid, 8)
}

/// Whose key: one instance's own, named by the start of its id, or `shared` when none is named.
fn holder(instance: Option<&str>, shared: &str) -> String {
    instance.map_or_else(
        || shared.to_string(),
        |id| format!("instance {}'s own key", short(id)),
    )
}

fn prefix(text: &str, n: usize) -> &str {
    text.get(..n).unwrap_or(text)
}

/// Seconds since the Unix epoch as a UTC date and time to the minute.
fn utc(secs: u64) -> String {
    let (year, month, day) = crate::moment::civil(secs);
    let minutes = secs % 86_400 / 60;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        minutes / 60,
        minutes % 60
    )
}

fn left(secs: u64) -> String {
    let hours = secs / 3_600;
    match hours {
        24.. => format!("{} d {} h", hours / 24, hours % 24),
        _ => format!("{hours} h {} min", secs % 3_600 / 60),
    }
}

fn label(status: Status) -> &'static str {
    match status {
        Status::Pass => "✓ pass",
        Status::Warn => "▲ warn",
        Status::Fail => "✗ fail",
        Status::Unknown => "? unknown",
    }
}

fn colour(status: Status) -> &'static str {
    match status {
        Status::Pass => GREEN,
        Status::Warn => YELLOW,
        Status::Fail => RED,
        Status::Unknown => MAGENTA,
    }
}

fn pad(text: &str, width: usize) -> String {
    format!("{text:<width$}")
}

/// Breaks `text` at spaces into lines of at most `width` characters; a longer word is cut.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let pieces = text.split_whitespace().flat_map(|word| {
        let chars: Vec<char> = word.chars().collect();
        chars
            .chunks(width)
            .map(|c| c.iter().collect::<String>())
            .collect::<Vec<_>>()
    });
    let mut lines = vec![String::new()];
    for piece in pieces {
        let Some(line) = lines.last_mut() else {
            continue;
        };
        let used = line.chars().count();
        if used == 0 {
            line.push_str(&piece);
        } else if used + 1 + piece.chars().count() <= width {
            line.push(' ');
            line.push_str(&piece);
        } else {
            lines.push(piece);
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::{Boot, Ended, HeadRef, KeyState, MethodNext, Reviewed};
    use crate::mirror::{self, Provider, State};

    const PLAIN: Style = Style {
        color: false,
        live: false,
        width: 82,
    };
    const COLOR: Style = Style {
        color: true,
        live: false,
        width: 72,
    };

    fn check(scope: &str, id: &str, detail: &str) -> OpenCheck {
        OpenCheck {
            scope: scope.into(),
            id: id.into(),
            status: Status::Warn,
            detail: detail.into(),
        }
    }

    fn warning() -> Pass {
        Pass {
            seq: 2,
            status: Tier::Warning,
            exp: 0,
            corrected_by: None,
            tls_keys: vec!["aa".into()],
            model_keys: Vec::new(),
            instances: Vec::new(),
            open: vec![
                check("route", "forwarding_observable", "not visible"),
                check(
                    "candidate/19aea1693533dc2d/aaf70a60",
                    "nvswitch",
                    "vm_config declares 4 NVSwitches and the report carries no switch evidence",
                ),
            ],
        }
    }

    #[test]
    fn drift_reads_per_machine_with_each_change() {
        let hash = |head: &str, fill: &str| format!("{head}{}", fill.repeat(56));
        let drift = Drift {
            host: "model.example".into(),
            seq: 7,
            at: 0,
            machines: vec![
                Seen::Unchanged {
                    scope: "candidate/19aea1693533/aaf7".into(),
                },
                Seen::Changed {
                    scope: "gateway/fdf4942e9bd3/b125".into(),
                    means: vec!["new compose".into(), "new workload".into()],
                    changes: vec![
                        Change::new("compose hash", hash("53cd435e", "0"), hash("e4b83d92", "1")),
                        Change::new("r1", "glm.yaml aa (v1)", "glm.yaml bb (v2)"),
                    ],
                },
                Seen::NotReviewed {
                    role: "gateway".into(),
                    instance_id: "9a8b7c6d5e4f".into(),
                    admitted: true,
                },
                Seen::NotReviewed {
                    role: "machine".into(),
                    instance_id: "1b2c3d4e5f60".into(),
                    admitted: false,
                },
            ],
            reached: Vec::new(),
            changed_instances: Vec::new(),
            logs: None,
        };
        let expected = "\
model.example  entry 7
  ✓ unchanged     candidate 19aea169
  ▲ changed       gateway fdf4942e    new compose; new workload
      compose hash  53cd435e0000… → e4b83d921111…
      r1            glm.yaml aa (v1) → glm.yaml bb (v2)
  ▲ not reviewed  gateway 9a8b7c6d    in no verdict, and the gate admits it
  · not reviewed  machine 1b2c3d4e    (not in the verdict)

✗ a new review is due: 1 reviewed machine changed since its verdict; 1 machine the gate admits is in no verdict
";
        assert_eq!(PLAIN.drift(&[drift]), expected);
    }

    #[test]
    fn open_checks_read_as_a_table() {
        let expected = "\
✓ gate passed  entry 2 · warning · 1 reviewed TLS key
  2 checks did not pass; each is explained in METHOD.md
┌────────┬────────────────────┬───────────────────────┬──────────────────────────┐
│ status │ machine            │ check                 │ reason                   │
├────────┼────────────────────┼───────────────────────┼──────────────────────────┤
│ ▲ warn │ route              │ forwarding_observable │ not visible              │
├────────┼────────────────────┼───────────────────────┼──────────────────────────┤
│ ▲ warn │ candidate 19aea169 │ nvswitch              │ vm_config declares 4     │
│        │                    │                       │ NVSwitches and the       │
│        │                    │                       │ report carries no switch │
│        │                    │                       │ evidence                 │
└────────┴────────────────────┴───────────────────────┴──────────────────────────┘
";
        assert_eq!(PLAIN.passed(&warning()), expected);
        let wide = Style {
            width: 100,
            ..PLAIN
        }
        .passed(&warning());
        assert!(wide.lines().all(|l| l.chars().count() <= 100), "{wide}");
        assert_eq!(wide.lines().nth(2).map(|l| l.chars().count()), Some(100));
    }

    const EXP: u64 = 1_797_243_833;
    const NOW: u64 = EXP - (2 * 86_400 + 18 * 3_600 + 5 * 60);

    fn machines(n: usize) -> Vec<Reviewed> {
        (0..n)
            .map(|i| Reviewed {
                scope: format!("candidate/{i}"),
                instance_id: None,
                workload: None,
                boot: Boot::default(),
                tls_key: None,
            })
            .collect()
    }

    fn verdict(host: &str, seq: u64, exp: u64, reviewed: usize, open: usize) -> Current {
        Current {
            host: host.into(),
            seq,
            method: 1,
            status: Tier::Warning,
            exp,
            expired: exp <= NOW,
            corrected_by: None,
            correction: None,
            tls_keys: vec!["aa".into()],
            model_keys: Vec::new(),
            open: (0..open).map(|_| check("route", "nvswitch", "x")).collect(),
            machines: machines(reviewed),
            ended: None,
            neighbours: Vec::new(),
        }
    }

    /// The saved feed's head on 11 Dec: entries 43 and 44, both keys, the gateway route first.
    fn saved_feed() -> Summary {
        Summary {
            entries: 44,
            head: Some(HeadRef {
                seq: 44,
                sha256: "93c861ebfc838072b7009ea297a24760a219e588414fe3140c4a631fe7684e77".into(),
            }),
            keys: vec![
                KeyState {
                    alg: ALG,
                    kid: "iit2a6pLyZ0vObtpjo4bYro9GsmIrXR-U1MbDS5j5eY".into(),
                    added_by: None,
                    retired_by: None,
                },
                KeyState {
                    alg: ALG,
                    kid: "MQLw81quH7bKRZPW_GNiuWIylUf8IkQv9n38iWNv8DA".into(),
                    added_by: None,
                    retired_by: None,
                },
            ],
            method: 1,
            method_next: None,
            current: vec![
                verdict("cloud-api.near.ai/z-ai/glm-5.3-flash", 44, EXP, 3, 8),
                verdict("glm-5-3-flash.completions.near.ai", 43, EXP - 214, 2, 4),
            ],
        }
    }

    #[test]
    fn verify_summarises_each_host_on_one_line() {
        let expected = "\
✓ 44 entries verified · head 44 93c861ebfc83… · keys iit2a6pL, MQLw81qu
  host                                  entry  status           machines  open  expires
  cloud-api.near.ai/z-ai/glm-5.3-flash     44  warning                 3     8  2026-12-14 10:23 UTC (in 2 d 18 h)
  glm-5-3-flash.completions.near.ai        43  warning                 2     4  2026-12-14 10:20 UTC (in 2 d 18 h)
  --json prints each verdict's TLS and model keys, machines and open checks
";
        assert_eq!(PLAIN.verified(&saved_feed(), NOW), expected);
    }

    #[test]
    fn verify_names_an_expired_corrected_or_ended_verdict() {
        let mut summary = saved_feed();
        summary.keys[1].retired_by = Some(45);
        summary.current[0].expired = true;
        summary.current[0].corrected_by = Some(46);
        summary.current[0].correction = Some("Entry 44 says of machine aa \"x\".".into());
        summary.current[1].ended = Some(Ended {
            reason: "served through the gateway only".into(),
            successor: Some("cloud-api.near.ai/z-ai/glm-5.3-flash".into()),
        });
        let out = PLAIN.verified(&summary, NOW);
        assert!(
            out.contains("keys iit2a6pL, MQLw81qu (retired by entry 45)"),
            "{out}"
        );
        assert!(
            out.contains(
                "expired 2026-12-14 10:23 UTC · corrected by entry 46\n      entry 46: Entry 44 says of machine aa \"x\".\n"
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "ended                   2     4  served through the gateway only; use cloud-api"
            ),
            "{out}"
        );
    }

    #[test]
    fn verify_names_the_services_beside_a_route() {
        let mut summary = saved_feed();
        summary.current[0].neighbours = vec![crate::feed::Neighbour {
            machine: "candidate/a8a25faa0a/cccccccccccccccc/z-ai/glm-5.3-flash".into(),
            service: "sidecar".into(),
            check: "quote_access".into(),
            status: Status::Warn,
        }];
        let out = PLAIN.verified(&summary, NOW);
        assert!(
            out.contains(
                "(in 2 d 18 h)\n      ▲ warn  sidecar runs beside it on candidate a8a25faa, \
                 named by quote_access\n  glm-5-3-flash"
            ),
            "{out}"
        );
    }

    #[test]
    fn verify_names_an_announced_or_unknown_method() {
        let mut summary = saved_feed();
        summary.method_next = Some(MethodNext {
            version: 2,
            from: EXP + 7 * 86_400,
            page: "https://example.org/METHOD.md".into(),
        });
        let out = PLAIN.verified(&summary, NOW);
        assert!(
            out.contains(
                "▲ method 2 applies from 2026-12-21 10:23 UTC: https://example.org/METHOD.md"
            ),
            "{out}"
        );
        let unknown = crate::feed::METHOD + 1;
        summary.method = unknown;
        summary.method_next = None;
        summary.current[0].method = unknown;
        let out = PLAIN.verified(&summary, NOW);
        assert!(
            out.contains(&format!(
                "✗ method {unknown} applies, which this build does not know"
            )),
            "{out}"
        );
        assert!(
            out.contains(&format!(
                "(in 2 d 18 h) · method {unknown}, unknown to this build"
            )),
            "{out}"
        );
    }

    fn mirrored(head: u64, keys: usize) -> State {
        State {
            code_hash: "code".into(),
            keys,
            kids: vec!["kid".into()],
            checkpoint: None,
            head: Some(mirror::Head {
                seq: head,
                sha256: "head".into(),
            }),
        }
    }

    fn report(standing: Option<Standing>, providers: Vec<Provider>) -> Report {
        let agreed = standing.is_some();
        Report {
            contract: "sealed-review-feed.testnet".into(),
            height: 123,
            providers,
            agree: agreed,
            locked: agreed,
            same_keys: agreed,
            same_checkpoint: None,
            ok: standing == Some(Standing::InSync),
            standing,
        }
    }

    fn all() -> Vec<Provider> {
        mirror::RPCS
            .iter()
            .map(|rpc| Provider::answered(rpc, Some(mirrored(44, 0)), None))
            .collect()
    }

    #[test]
    fn mirror_reads_in_one_screen() {
        let expected = "\
sealed-review-feed.testnet  block 123
  ✓ test.rpc.fastnear.com     head 44 · 0 access keys
  ✓ testnet-rpc.intea.rs      head 44 · 0 access keys
  ✓ api.zan.top/near-testnet  head 44 · 0 access keys
  ✓ all 3 providers agree
  ✓ locked: no access key can change its code
  ✓ holds this feed's keys
  ✓ in sync with this feed
✓ the mirror confirms this feed
";
        assert_eq!(
            PLAIN.mirror(&report(Some(Standing::InSync), all())),
            expected
        );
    }

    #[test]
    fn mirror_names_a_silent_provider_beside_two_that_agree() {
        let mut providers = all();
        providers[1] = Provider::answered(mirror::RPCS[1], None, Some("429 Too Many Requests"));
        let out = PLAIN.mirror(&report(Some(Standing::InSync), providers));
        assert!(
            out.contains("  ✗ testnet-rpc.intea.rs      429 Too Many Requests\n"),
            "{out}"
        );
        assert!(
            out.contains("  ✓ 2 of 3 providers answered, and they agree\n"),
            "{out}"
        );
        assert!(out.ends_with("✓ the mirror confirms this feed\n"), "{out}");
    }

    #[test]
    fn mirror_names_missing_entries_and_a_silent_provider() {
        let behind = PLAIN.mirror(&report(
            Some(Standing::Behind {
                missing: vec![43, 44],
            }),
            all(),
        ));
        assert!(
            behind.contains("▲ behind: entries 43, 44 not appended yet"),
            "{behind}"
        );
        assert!(!behind.contains("confirms"), "{behind}");
        let split = PLAIN.mirror(&report(
            None,
            vec![
                Provider::answered(mirror::RPCS[0], Some(mirrored(44, 0)), None),
                Provider::answered(mirror::RPCS[1], None, Some("timed out")),
            ],
        ));
        assert!(
            split.ends_with(
                "  ✗ testnet-rpc.intea.rs   timed out\n  \
                 ✗ the providers do not agree on the contract and its entries\n"
            ),
            "{split}"
        );
    }

    #[test]
    fn a_refusal_names_the_checks_behind_it() {
        let refusal = anyhow::Error::from(Refusal {
            reasons: vec!["verdict 44 is \"warning\"; pass --accept warning to accept it".into()],
            open: vec![check("route", "forwarding_observable", "not visible")],
        });
        let out = PLAIN.refused(&refusal);
        assert!(
            out.starts_with(
                "✗ refused: verdict 44 is \"warning\"; pass --accept warning to accept it\n  \
                 1 check did not pass; each is explained in METHOD.md\n┌"
            ),
            "{out}"
        );
        assert!(
            out.contains("│ ▲ warn │ route   │ forwarding_observable │"),
            "{out}"
        );
        let bare = PLAIN.refused(&anyhow::anyhow!(
            "refused: the feed has no verdict for this host"
        ));
        assert_eq!(bare, "✗ refused: the feed has no verdict for this host\n");
    }

    #[test]
    fn dates_read_in_utc() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc(EXP), "2026-12-14 10:23 UTC");
        assert_eq!(left(3_660), "1 h 1 min");
        assert_eq!(left(90_000), "1 d 1 h");
    }

    #[test]
    fn long_words_are_cut_and_short_ones_kept() {
        assert_eq!(wrap("aaaaaaa bb c", 3), ["aaa", "aaa", "a", "bb", "c"]);
        assert_eq!(wrap("", 5), [""]);
    }

    #[test]
    fn an_instance_s_own_key_is_named_with_the_instance() {
        assert_eq!(
            PLAIN.served("aa", Some("bb"), Some("19aea1693533c0de")),
            "✓ answered on the connection with TLS key aa\n\
             ✓ end-to-end encrypted to instance 19aea169's own key bb\n  \
             wherever the gateway forwarded it, only instance 19aea169 can read this request or sign its answer, \
             so forwarding_observable does not apply to it\n"
        );
        let signer: anyhow::Result<Signer> = Ok(Signer::Model("b".repeat(64)));
        assert_eq!(
            PLAIN.signed(&signer, Some("19aea1693533c0de")),
            format!("✓ signed by instance 19aea169's own key {}", "b".repeat(16))
        );
        assert_eq!(
            PLAIN.signed(&signer, None),
            format!("✓ signed by model key {}", "b".repeat(16))
        );
    }

    #[test]
    fn colour_marks_the_tier_and_each_check() {
        let out = COLOR.passed(&warning());
        assert!(out.contains("\x1b[1;38;5;220mwarning\x1b[0m"), "{out}");
        assert!(
            out.contains("\x1b[1;38;5;220mforwarding_observable\x1b[0m"),
            "{out}"
        );
        assert!(!PLAIN.passed(&warning()).contains('\x1b'));
        assert_eq!(
            PLAIN.served("aa", Some("bb"), None),
            "✓ answered on the connection with TLS key aa\n\
             ✓ end-to-end encrypted to the shared model key bb\n"
        );
        assert_eq!(PLAIN.opening("m").chars().count(), 82);
    }

    #[test]
    fn the_gateway_compose_changes_read_with_short_digests() {
        assert_eq!(
            PLAIN.since(&[]),
            "✓ the gateway's compose is the previous entry's\n"
        );
        let out = PLAIN.since(&[
            Change::new("compose hash", "a1".repeat(32), "c8".repeat(32)),
            Change::new(
                "cloud-api image",
                format!("org/api@sha256:{}", "d9".repeat(32)),
                format!("org/api@sha256:{}", "ca".repeat(32)),
            ),
        ]);
        assert!(
            out.starts_with(
                "▲ the gateway's compose changed since the previous entry:\n  \
                 compose hash     a1a1a1a1a1a1… → c8c8c8c8c8c8…\n  \
                 cloud-api image  org/api@sha256:d9d9d9d9d9d9… → org/api@sha256:cacacacacaca…\n"
            ),
            "{out}"
        );
    }
}
