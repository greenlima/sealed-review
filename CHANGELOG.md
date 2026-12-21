# Changelog

Each release of the watcher. Every feed entry names the build that drafted it in `ear_verifier_id.build`
(`sealed-review-watcher/<version>`), and is rerun with that release (README step 3b). The code judged in the
NEAR hackathon is `0.1.0`, the tag
[`submission-2026-11-14`](https://github.com/greenlima/sealed-review/tree/submission-2026-11-14).

## 0.3.1 (21 December 2026)

Since 21 December 2026 a NEAR model report may carry `dstack_attestation`: AMD SEV-SNP or Intel TDX evidence
that NEAR says to verify with its SDK only, never falling back to the report's Intel quote. The watcher now
fails closed on it.

- A report that carries `dstack_attestation`, even empty, is not appraised from its `intel_quote`:
  `quote_signature` names the field, and it, `tcb_status` and every check that needs a verified quote stay
  unknown, so the machine's review cannot pass and `watcher ask` never encrypts to its key. A report
  without `intel_quote` reads as one with an empty quote.
- `watcher drift` reports a reviewed machine whose report carries the field as a change (`evidence`), and
  does not compare its boot measurements.
- Entries are unchanged: every earlier release verifies the feed as before. GLM 5.3 Flash's reports did not
  carry the field on 21 December.

## 0.3.0 (19 December 2026)

Requests through NEAR's gateway use its encryption version 4 and are shown only when the reviewed model
signed the answer. `drift` reports more of what changes on a reviewed machine, and the commands and the
public check are easier to read. Each entry names the method it follows, and a new method is announced a week ahead. Entries stay
readable by every earlier release.

### Encryption version 4

- Through the gateway, `watcher ask` speaks NEAR's end-to-end encryption version 4 in place of version 2:
  the whole request in one padded envelope bound to the endpoint, the model, the client's key, a fresh nonce
  and the time; the answer encrypted with a key derived from the same exchange. Every request says version
  4 and nothing falls back to an older version.
- An answer is read only from its encrypted part; a streamed answer only after its authenticated end, which
  counts every event; a stream whose salt changes, that is cut short, reordered or aborted, or that carries
  a plaintext event is refused.
- `watcher ask --stream` asks for a streamed answer.
- Tested against NEAR's shared version 4 vectors (MIT, in `watcher/tests/fixtures/`), both ways: NEAR's
  requests open with our framing, ours open on the model's side, and NEAR's answers and streams open.

### Response signatures

- Through the gateway, `watcher ask` fetches NEAR's Ed25519 signature for each answer from the same
  reviewed gateway machine and checks it over the exact request and response bytes and the model named.
- An answer is shown only if the model key it was encrypted to signed it (`provider_tee`), and `ask` names
  that key; any other signer, a missing signature or one that does not verify refuses it.
- A stream is shown with the signature it carries: the model's, checked the same way, or "signed by the
  gateway only", which does not show which model wrote it. A stream whose signature does not verify is
  refused; one without a signature is shown as not signed.
- `watcher ask --save <file>` writes the exact request and answer bytes, still encrypted, and NEAR's
  signature for them, so the check can be rerun offline.
- Tested on two answers recorded from NEAR on 11 December 2026 (`watcher/tests/fixtures/signed-*.json`), one
  plain and one streamed, both signed by the model key entry 44 reviews; changing a single byte refuses them.

### Readable commands

- `watcher verify` prints a summary on a terminal: the entries verified, the head and the feed keys, then one
  line per host with its current verdict, the machines it reviewed, its open checks and when it expires.
- `watcher mirror` prints one screen: each provider's head and access keys, then whether they agree, the
  contract is locked, it holds the feed's keys and it is in sync.
- Both print their JSON as before when their output is piped, or with `--json` on a terminal; the key ids
  and code hashes are in the JSON.
- A refusal from `watcher gate` or `watcher ask` gives each reason once (a refused `warning` no longer adds
  that its model keys are not accepted) and lists the checks the verdict did not pass, with their reasons,
  as an accepted one does.

### A new TLS key

- `watcher drift` reports a reviewed machine whose report attests a TLS key other than the one its verdict
  recorded as a change ("new TLS key"), since a gate holding that verdict refuses the machine; it was
  printed `unchanged` before. A verdict or report without the key is not compared.

### Method versions

- Every entry names the version of METHOD.md it follows in `sr_method`, 1 for now; an entry without it, as
  every entry drafted by an earlier release, follows version 1.
- `watcher draft` and `gateway draft` take `--announce-method <version> --method-from <unix seconds>
  --method-page <url>` to announce a new version in the entry (`sr_scope.method_next`), at least 7 days
  ahead. `watcher verify` shows a pending announcement.
- From the announced time every entry must follow the new version, and `verify` refuses one that names
  another; a correction does not repeat an announcement.
- `watcher gate` refuses a verdict of a version its build does not know, saying to use a release that
  does, and `verify` marks such a verdict.
- Earlier releases verify entries carrying both fields and ignore them.

### The gateway's compose since the previous entry

- `watcher gateway check --previous <evidence>` compares the gateway's measured compose with the one in
  the previous gateway entry's evidence (its `gateway` directory or `gateway.json`) and names each change:
  the compose hash, each service's image, each service setting, config or volume, services added or
  removed, and the other `app_compose` fields. The review's JSON gains `since_previous`; the changes are
  also printed before it, one per line.

### The mirror's RPC providers

- NEAR's `archival-rpc.testnet.near.org` now refuses every request as deprecated. The mirror is read from
  `test.rpc.fastnear.com`, `testnet-rpc.intea.rs` and `api.zan.top/near-testnet`: at least two must
  answer, and every answer must agree, so one provider leaving no longer stops the gate, and one alone
  still cannot show another mirror.
- `--rpc <host>` on `watcher mirror`, `gate` and `ask` replaces them, one `--rpc` each, at least two
  distinct, under the same rule.
- A provider that answers 429 is asked again twice, a second apart.
- `0.2.0` and earlier still read NEAR's endpoint, so their `mirror`, `gate` and `ask` refuse while it does;
  their `verify` and `drift` are unaffected.

### The public check

- The check runs four times a day instead of once, as two jobs: `feed` (every entry verifies, the mirror
  confirms the feed) and `review` (no current verdict expires within 24 hours, no reviewed machine changed),
  which runs only after `feed` passes. A red `review` with a green `feed` means a new review is due, not a
  broken feed.
- A third job, `released`, builds the watcher of `submission-2026-11-14`, `maintenance-0.1.1` and `v0.2.0` and
  verifies the whole feed with each, so new entries stay readable by every released build.

### The documents

- README, METHOD.md, ROADMAP.md and AGENTS.md: Countersign reviews providers that serve models or run
  other workloads in TEEs, is not affiliated with or endorsed by any of them, and starts with NEAR AI.

- METHOD.md, "What a verdict does not say": the recorded workload comes from the provider's launcher log,
  which a verdict binds as served but cannot show complete.
- METHOD.md, "Independence": a finding told to a provider privately may stay unpublished past the 7 days
  while the provider is in contact; verdicts are signed meanwhile.

### Reporting a vulnerability

- SECURITY.md: report a flaw in Countersign through GitHub's private vulnerability reporting; what is in
  scope, a suspected feed-key compromise, the latest release supported, coordinated disclosure, no bounty.

## 0.2.0 (11 December 2026)

NEAR's direct endpoints end on 18 December 2026. This release reviews the route through NEAR's gateway on its
own, and brings the improvements held back since submission.

### The gateway route on its own

- A candidate machine counts when gateway answers fetched at least 2 hours apart, all within 24 hours, list
  it alike: the same instance id, compose and TLS key, with the same review (`listed_repeatedly`, required).
  A candidate listed by one answer, or within a shorter span, warns. It replaces `reached_directly`, which
  needed a direct sweep of the same model; entries written before 0.2.0 keep it.
- `watcher gateway fetch --out DIR` keeps each answer as `answer-<fetched_at>.json` for 24 hours;
  `gateway image`, `check` and `draft` take the directory, review its newest answer and print how each
  candidate's listings counted. `gateway check` still takes one saved answer.
- A gateway entry names the fetch times of the earlier answers it counted in `sr_scope.earlier_answers`,
  and its released evidence holds every one of them under `gateway/`.
- A gateway entry expires three days after its newest answer, the one it reviews (METHOD.md, "What a
  verdict is").
- `watcher gate` and `watcher ask` default to the gateway route `cloud-api.near.ai/z-ai/glm-5.3-flash`;
  `ask` takes the model from the route, and needs `--model` only for a direct host. `watcher fetch` needs
  `--host`.
- Through the gateway, `ask` encrypts only to the model key of a candidate that passes `signer_bound` and
  `listed_repeatedly` (or `reached_directly`, in an older entry). It still uses NEAR's encryption version 2,
  which a changed gateway could get around (METHOD.md, "What passing the gate means"); version 4 comes in a
  later release.

### Ending a host

- `watcher end <host> --reason <text> [--successor <host>]` drafts a host's last entry: status `none`, no
  machine reviewed, and `sr_scope.ended` with the reason and the successor. An end is never corrected; a
  later verdict for the host replaces it.
- `verify` shows `ended` for the host; `drift` and the daily expiry check leave it out; the gate refuses it,
  naming the entry that ended it and the successor.
- An end entry verifies with the 0.1.1 build, and the mirror contract as deployed accepts it.

### Held back since submission

- `xfam`: a record for the dstack 0.5.15 OS image, whose machines read `unknown` until now.
- `collateral_early` names both of Intel's ratings when they differ, and the advisories the early set adds.
- Report requests, direct and through the gateway, wait out up to three rate-limit answers (HTTP 429) as
  `Retry-After` asks (5 seconds by default, at most 60), then fail as "rate-limited"; a connection failure
  reads "unreachable".
- `draft` names each machine kept from an earlier sweep with its age, leaves out machines older than
  `--max-age` hours (24 by default), and with `--drift FILE` refuses a bundle fetched before `drift` saw
  its machine change.
- `fetch --expect FILE` keeps sweeping, up to `--tries`, until every machine a saved `drift` output
  reached on that host is reached again, and names those it missed.
- `drift` compares each reviewed machine's compose, OS image and boot measurements (MRTD, RTMR0–3) as well
  as its workload, the gateway machine included; says what each change means ("new kernel", "restarted");
  names a machine that boots and runs exactly like a reviewed one as its replica; and prints a readable view
  on a terminal, with its JSON on stdout when redirected or with `--json`. Its JSON carries the time, the
  machines reached and those that changed, for `draft --drift` and `fetch --expect`.

### Documents

- METHOD.md, "What a verdict does not say": Intel's attestation certificates are all ECDSA P-256, so a
  verdict cannot rule out a forged quote if P-256 signatures can be forged.
- README and METHOD.md, "Independence": the hackathon is over and the entry was not selected for the final;
  NEAR's direct endpoints end on 18 December 2026, not 6 December.

## 0.1.1 (22 November 2026)

- NEAR's gateway lists a machine once for each context group it serves (base and long context). The
  watcher keeps one review of such a machine, only when every listing gives the same review, and names the
  repeat in the route's `candidates` check; when the listings differ, it refuses the answer.

## 0.1.0 (14 November 2026)

The code submitted to the NEAR hackathon: the watcher, the signed feed, the mirror contract on NEAR
testnet, the gate and `ask`, the direct route and the route through NEAR's gateway.
