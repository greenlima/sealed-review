# Changelog

Each release of the watcher. Every feed entry names the build that drafted it in `ear_verifier_id.build`
(`sealed-review-watcher/<version>`), and is rerun with that release (README step 3b). The code judged in the
NEAR hackathon is `0.1.0`, the tag
[`submission-2026-11-14`](https://github.com/greenlima/sealed-review/tree/submission-2026-11-14).

## 0.4.1 (29 December 2026)

- `launcher_log_continuous` no longer takes every change of RTMR3 for a new boot. A program that measures an
  event of its own after the boot moves RTMR3 on; the boot is the same when the earlier value is still
  reached in the replay, and the two logs are then compared. Entry 68 says of machine `19aea169` that it
  "booted again since entry 66". It did not: one event was added, and its log kept every earlier action, with three
  new ones. The check's result, `pass`, is right; its reason is not. A signed entry corrects it.
- The same check warns when more than seven days, the launcher's retention, lie between the two logs. No
  entry up to 68 is affected.
- `watcher correct` reviews an entry's own evidence again and writes the entry that corrects it. It refuses
  other evidence, words the entry does not have, and a changed result or status that is not declared; it
  lists every difference, and writes the reason in one form: what the entry said, what is true, whether a
  result changes, the cause. Until now it gave the entry and every machine in it one status, which is now
  `watcher withdraw`, always with status `none`.
- `watcher verify` shows a correction's reason under the verdict, and `--json` has it as `correction`.
- `image_provenance` also asks for the builds of NEAR's proxy (`vllm-proxy-rs`) and engines (`vllm`,
  `sglang`). An image built on NEAR's own runner instead of GitHub's stays `unknown`, and the detail says so.

## 0.4.0 (28 December 2026)

Feed entries can carry a second, post-quantum signature: ML-DSA-65 (FIPS 204) beside the YubiKey's ES256,
both required after a checkpoint, and a second mirror contract checks both. Earlier releases and the first
mirror keep verifying the ES256 signature and ignore the new one, so they rest on P-256 alone, as every
build before this one does: a quantum computer, or a classical break of P-256, could forge entries they
accept. The ML-DSA-65 keys, the checkpoint and the second mirror's account are published once it is
deployed.

A third type is known but not yet in use: SLH-DSA-SHA2-128s (FIPS 205), a hash-based signature that rests
on SHA-256 alone, should a flaw be found in the lattice problems ML-DSA rests on. Once an entry adds an
SLH-DSA key, every later entry needs an SLH-DSA signature too. The second mirror, which can never change,
knows it from the start.

### The second signature

- `watcher pq keygen --out <name>` makes an ML-DSA-65 key, and `--alg slh-dsa-sha2-128s` an SLH-DSA one:
  `<name>.key`, its seed (32 or 48 bytes) sealed under a passphrase (PBKDF2-HMAC-SHA256 with 1,000,000
  iterations, then AES-256-GCM), and `<name>-public.pem`. Its key id is the base64url SHA-256 of the public
  key's DER.
- `watcher pq sign <draft> --key-file <file>` adds the key's signature to the draft's protected header, as
  `sr_sigs: [{alg, kid, sig}]`, over `sealed-review/feed/ML-DSA-65` (or `…/SLH-DSA-SHA2-128s`), a newline
  and the base64url payload, with an empty context. SLH-DSA signs hedged, with fresh randomness. The
  YubiKey then signs the changed draft, so its ES256 signature covers the post-quantum ones, and the next
  entry's chain hash covers them all.
- Every command that reads the feed takes the ML-DSA-65 public keys with `--key`, beside the P-256 ones, and
  `--checkpoint <seq>:<sha256>`, the last entry signed by P-256 alone. Every later entry needs one valid
  signature of each type in use, by keys still in use; an entry up to the checkpoint carries none. `draft`
  names the keys that may sign and the commands, in order.
- Key changes ride on a verdict entry: `--add-key <pem> --add-reason <text>` adds an ML-DSA-65 or SLH-DSA
  key, signed by the new key and as any entry is; `--drop-key <kid> --drop-reason <text>` drops one, signed
  by another key of its type, so the last SLH-DSA key stays. A feed holds at most 8 keys of each type over
  its life. A P-256 key is still retired by its own entry, which also carries the post-quantum signatures.

### The second mirror

- `mirror2/`: a NEAR contract under the same reproducible build as the first (Rust 1.99.1, the same image
  pinned by digest). It is created with the P-256 keys, the ML-DSA-65 keys and the checkpoint, and holds the
  whole chain: up to the checkpoint, ES256 alone and the checkpoint's hash; after it, every signature type
  in use, ML-DSA-65 verified by NEAR's own `ml_dsa_verify` and SLH-DSA in the contract (the `slh-dsa`
  crate, built for speed: an append burns about 34 Tgas with both, against 12 with ML-DSA alone). It
  refuses a key added without its own signature, a key that drops itself, and a key change on a retirement.
- `watcher mirror` reads the second mirror's checkpoint and says whether it is the one given, and `watcher
  gate` refuses another; the key ids compared are those the contract was created with.
- The second mirror uses Rust's standard allocator instead of `near-sdk`'s default `wee_alloc`, which is no
  longer maintained (GHSA-rc23-xxgq-x27g). The first mirror is locked and keeps it.

### NEAR's sealed models

`watcher models` lists NEAR's sealed models, from the gateway's catalog and one keyless attestation
answer per model, grouped by the machine each answer names. It asks for every model except those a third
party attests itself, so a model is sealed by its answer, whoever the catalog says owns it; it names the
models it leaves out and why (a third party's attestation, no TEE evidence from the gateway, with the
gateway's reason, or no machine in the answer). It is a listing, not a review: the model name and the
machine's details are as the answers state, outside the quote. `--save` keeps the catalog and answers as
received, `--from` lists them again offline, and `--previous` names the models and machines that came or
went since an earlier saved run, and the models newly deprecated, and fails if any did. On 14 December, 12
of the catalog's 63 models ran on 6 machines, one of them serving 10. Each machine is listed with the
deployment files and services its launcher log leaves running, as the answer states them, and marked when
an answer for it carries `dstack_attestation`, which no review by this build passes, with what dstack's
envelope in that field states of itself, read but not verified: on 21 December, AMD SEV-SNP reports from
Turin CPUs on four machines, each with its launch measurement, firmware level and the compose its HOST_DATA
binds. `check`'s reason for leaving such a quote unappraised, `drift`'s change and `ask`'s refusal name the
same. The models the catalog gives a deprecation date are listed with their successor, and warned about
when they are in the feed's routes.

The feed covers a reviewed list of these models, kept as data in `profiles/routes.json`: GLM 5.3 Flash,
DeepSeek V4.1 Flash (and its abliterated variant), Qwen3.8 27B (and its abliterated variant), Qwen3.6 35B,
Qwen3 VL 30B, Qwen3 Embedding 0.6B, Qwen3 Reranker 0.6B, Whisper large v3, OpenAI's privacy filter and
FLUX.2 klein 4B: the models sealed on 21 December on machines that carry an Intel quote. `models` marks
them "in the feed" and warns about any listed model that the run did not find sealed.

Entries still follow review method 1, one route per entry: `watcher gateway draft` takes one answer
directory and writes that route's entry, as before. A section per route, one entry for every route, waits
for method 2, which the feed announces before it applies; this release neither drafts nor reads an entry by
method 2, and says to use a release that knows it.

- `watcher gateway fetch` needs `--model` and `watcher gate` and `watcher ask` need `--host`; they no longer
  default to GLM 5.3 Flash, now that the gateway serves several sealed models
  (`--model z-ai/glm-5.3-flash`, `--host cloud-api.near.ai/z-ai/glm-5.3-flash`).

### Every gateway replica

NEAR's gateway runs as several machines of one app, and the answers of one session often come from
different ones: each gateway entry so far reviewed only the newest answer's. A new route check,
`gateway_replicas`, reviews the gateway machine of every answer within 24 hours and names each, with how
many of the answers it gave. It passes
when all give the newest one's review, warns when one differs (its compose, OS image, TLS key or a check),
and fails when one fails its own review, which then lowers the route. Entries 44 and 45 each rested on
two replicas with the same review.

`listed_repeatedly` now says how many of the answers within 24 hours listed a candidate ("by 2 of 2
answers"), so a reader sees how often each machine was seen; the statuses are unchanged.

### The event log taken with the quote

A NEAR report carries the event log twice: once taken with the quote, and once in `info`, which NEAR's proxy
saves when it starts. The watcher replayed the saved copy. When another program on the machine measured an
event later, that copy no longer reached the signed RTMR3, and `rtmr_replay` failed on sound evidence.
`rtmr_replay` now replays the log taken with the quote. The copy in `info` may be an earlier part of it,
which the check's detail then says; any other difference fails the check. This error could only make earlier
releases refuse sound evidence, never accept unsound evidence.

### One machine, two results

The gateway lists a machine once for each context group it serves, each time with that group's own report.
Until now the watcher refused the whole answer when a machine's listings gave different reviews. It now
keeps one review of the machine, with the worst result of each check, when the listings agree on every fact
it reads: the signed measurements, the keys, the compose and what the launcher runs. The check's detail also
gives the other listing's result, and the route's `candidates` check warns and names the machine when a
result differs. Listings that differ in any fact are still refused.

### A redeployed gateway

- `watcher drift` fails when it reaches a machine no verdict covers that the gate would still admit: a gateway
  or candidate that is no replica of a reviewed one, or a direct machine on a TLS key the verdict accepts. Each
  `not_reviewed` machine says so in `admitted`. Earlier releases list it and pass, so a gateway redeployed on
  new instances, which keep its TLS key, went unreported: the public check passed eight times on 19 to 21
  December while the gateway no longer booted as entry 52 reviewed it.
- README.md and METHOD.md said the gate refuses the key of any machine no verdict reviewed. For the gateway's
  instances it does not; both now say so.

### A crafted answer

A server could end the watcher with a crafted answer of about 2 MB: its JSON hid its depth in strings that
`serde_json` before 1.0.157 parsed again, without its depth limit (RUSTSEC-2026-0650, published on
6 December). The program stopped without a verdict; it never passed a machine. `0.3.1` and earlier builds
with that library are affected. This build uses the fixed version and reviews such an answer like any
other: the machine fails. `url` is updated too (RUSTSEC-2026-0592, in a function the watcher never calls).

### CPU-feature records

The `xfam` check's recorded values are reviewed data in `profiles/xfam.json`: one record per OS image, with
its image name, value, source and date. A record for the gateway's dstack 0.5.15 image, first seen in entry
44, joins those for dstack 0.5.12 (both images) and the model machines' dstack 0.5.15; its machines read
`unknown` until now. Every record holds 0x602e7, the same value on every image so far.

### Quote access

- `watcher fetch` and `watcher gateway fetch` keep, for each model machine, the deployment files its
  launcher log names, downloaded from the repository its measured compose names at the logged commit
  (`raw.githubusercontent.com`, a new host) and kept only when their SHA-256 is the log's.
- New check `quote_access` (link 4): a running service whose image is outside NEAR's namespaces and that can
  get the machine's quotes, through the dstack agent's socket, the TDX guest device, a privileged container
  or another service relaying them, warns and is named, with the service it goes through. A missing or
  altered file is `unknown`. Not required, so it lowers a verdict to `warning` at most.
- Bundles and answers saved by an earlier release have no deployment files, so their `quote_access` is
  `unknown`; an earlier answer counts towards `listed_repeatedly` only with answers like it, so the two
  answers 2 hours apart are fetched with this release.

### The launcher log's history

- `watcher draft` and `gateway draft` add `launcher_log_continuous` to each model machine: on the same
  boot, its launcher log must still hold, in order and unchanged, every action of its log in the host's
  current entry's evidence. The lost start of a running service warns and a changed action fails, each named
  ("The log's history by cause", below); a new boot starts a new log; without that evidence the check is
  `unknown`.
- `watcher drift` reports such a log as a change, so the public check's `review` job fails on it.
- The evidence is read from the entry's GitHub release (`--evidence` names another base), checked against
  its `SHA256SUMS`, and each earlier log is used only if its own quote checks out.

### Deployment files

- Three new checks (link 4) read the deployment files of the services the launcher log leaves running:
  `deployment_images` (each image pinned by digest), `deployment_gpus` (each service that can use GPUs is
  on a model's path or is the GPU metrics exporter) and `deployment_weights` (each engine loads weights
  pinned to a revision). Each names what it finds, warns at most and is not required.
- `watcher/profiles/near.json` names the metrics exporter's image.
- Two more checks (link 4): `deployment_sockets` (no running service mounts the Docker socket; only the
  proxy mounts the dstack socket) and `deployment_health` (each health check probes only loopback hosts,
  local files or sockets). Each names what it finds, warns at most and is not required.
- `deployment_weights` also reads each engine's tokenizer and chat template: pinned in a commit-pinned
  snapshot, by `--tokenizer-revision`, written in the compose, or as a template file inside an image
  pinned by digest; the detail names the part that is not.
- A sixth check (link 4), `deployment_source`: each running service was started from a commit on the
  deployment repository's default branch. `watcher fetch` and `watcher gateway fetch` ask GitHub's API
  (`api.github.com`, keyless, once per commit and run) and keep the answer with each deployment file; a
  commit off the branch, a release tag included, or unknown to GitHub warns. Without an answer (GitHub
  allows 60 keyless requests an hour), a release tag or a commit passes and another tag or none warns. It
  warns at most and is not required.
- A seventh check (link 4), `deployment_reach`: what a flaw in one service could reach beyond it. It names
  an engine on a model's path that does not turn prefix caching off (vLLM and SGLang keep it on by default,
  and a cache shared between callers is a timing side channel), a service started with
  `--trust-remote-code`, weights loaded in PyTorch's bin format (`--load-format pt`), and vLLM's
  development or profiler endpoints. It warns at most and is not required.
- A check (link 7), `launcher_settings`: a name the host sets at deployment (`allowed_envs`), measured
  by name only, that a service able to start containers reads with a non-empty default warns, named with
  its default and the service; the other names it reads are listed. It warns at most and is not required.
- `launcher_log_bound` warns, naming both images, when the compose-manager the log last started is not the
  image the measured compose pins.
- Merge keys (`<<`) inside an anchor that is itself merged now apply, in every check that reads a compose
  file. A service that took its settings through two anchors read as having none of them: NEAR's GLM
  engines in its small-models file read as having no image, so `deployment_images` warned about engines
  pinned by digest, and a socket or privilege set two anchors deep went unseen.
- `watcher drift` fetches each machine's running deployment files and, for a service now running from
  another file or content, compares its resolved definition with the reviewed one: "restarted, definition
  unchanged", or the keys that changed. The machine still counts as changed.

### Build attestations

- A check at link 6, `image_provenance`, informational: it never warns or fails and is not required.
  `watcher fetch` and `watcher gateway fetch` ask GitHub's API (`api.github.com`, keyless) once per image
  digest for the build attestations of each NEAR image whose source repository
  `watcher/profiles/provenance.json` names, and keep the answer in the bundle; a digest GitHub already
  answered in the output directory's earlier evidence is not asked again.
- The check verifies each saved answer offline against Sigstore's trusted root, pinned in
  `watcher/profiles/sigstore.json`: Rekor's inclusion proof, signed checkpoint and entry timestamp, the
  Fulcio certificate chain at the logged time, the signature, a GitHub-hosted runner in the table's
  repository, and the SLSA subject equal to the digest. The detail names each image's workflow, ref and
  commit, or why it has none (not asked, no attestation, no reviewed repository, not pinned by digest, not
  verified). It passes when every NEAR image has a verified build and is `unknown` otherwise.
- A measured compose's image written as `${VAR:-default}` is read as its default, as `launcher_log_bound`
  already read compose-manager's.
- `watcher provenance <answer> --image <image>` prints the appraisal of one saved answer.

### Measured ids

- `rtmr3_events` also fails when the report's `instance_id` or `app_id` is not the value its RTMR3 event
  measures, or the event is missing. Both ids are outside the quote, and `drift` and the gateway review
  match machines by `instance_id`. Every saved machine passes.

### Boot values

- `rtmr3_events` reads the compose, OS image, instance and app events only from the boot: each must appear
  once, before the log's first `system-ready`. A repeated, late or missing one fails, equal or not, as does
  a log without `system-ready`; the key service a review records is read the same way. Earlier builds took
  the last event of each name, so software in a genuine machine able to add events after the boot could
  have named another OS image or machine there; the compose is also bound by MRCONFIGID, and MRTD and
  RTMR0–2 come from the quote. None of the 55 saved reports we reread has such an event.

### The log at a moment

- `watcher at <bundle> --time <UTC time>` prints, offline, what each machine's launcher log in a saved
  bundle or gateway answer left running then; `--from` and `--to` list the actions logged between two
  moments and what they changed. A moment before a log's first action reads `before_log`.

### The log's history by cause

- `launcher_log_continuous` names why each earlier action of the same boot is gone. One older than the
  launcher's seven days of retention, whose service was started again later or stopped, aged out and
  passes; the lost start of a service the earlier log still ran warns, as before; an action changed in
  place or written among the earlier ones fails, as retention explains neither.
- `watcher drift` no longer reports a log that only aged out.
- A start of a whole file is read through the copy of the file saved with the earlier evidence: once each
  service it started was started again, its loss ages out like any other start. The recorded workload,
  `watcher models` and `watcher drift` still list it as `*`.

### What a deploy removes

- The workload replays a deploy as compose-manager runs it, with `--remove-orphans`: a deploy of a whole
  file replaces every earlier service of that file, which it either started again or removed. Services
  started from an older release of the file no longer stay listed beside it.
- A deploy also removes its compose project's services that its file does not define, and the log does not
  name the project. A service started before a later deploy of another file stays listed and counted, with
  `maybe_removed` naming it in the workload and `watcher models` adding "may have been removed (project not
  logged)".
- `watcher drift` against an entry drafted by an earlier build may report such a service once as no longer
  running.

### One instance's own key

- Through the gateway, `watcher ask` encrypts to one reviewed instance's own key, in NEAR's ephemeral key
  mode, instead of the model key every instance shares. It asks the reviewed gateway machine, on the pinned
  connection, for the model's instances with a fresh nonce, and takes the first that the verdict accepts,
  whose quote verifies against the Intel collateral in the current entry's evidence release, whose compose,
  OS image, MRTD and RTMR0–3 are those the verdict recorded, whose quote binds its key, the model and the
  nonce, and which carries no `dstack_attestation`; without one it refuses and gives each instance's reason.
- The request says `X-Key-Mode: ephemeral`, and the answer, streamed or not, must carry that key's
  `provider_tee` signature. `ask` names the instance whose key it encrypted to and that signed, and says
  that `forwarding_observable` does not apply to that request; the verdict's route status is unchanged.
- The evidence release is read from GitHub once per entry (`--evidence`), checked against its `SHA256SUMS`
  and kept in `~/.cache/sealed-review/evidence/`; Intel is not contacted.
- `--shared-key` encrypts to the shared model key, as before.
- The line `gate passed` counts reviewed TLS keys and now says so; it called them machines, though all of a
  gateway's instances share one key.

### Tamper runs

- README step 3c changes a released bundle in one place with `jq`: another nonce, another TLS key, an
  edited launcher-log action and three dropped ones. `watcher check` refuses each copy as
  `contraindicated` and names the check it fails; the unchanged copy fails none.

### The public check

- The documents say how often the public check runs: whenever the feed changes, and scheduled four times a
  day, but GitHub starts scheduled runs on a best-effort basis, so usually about once a day. The schedule is
  unchanged.
- `released` also builds `0.3.0` and `0.3.1` and verifies the whole feed with each.

### Compatibility

- Releases `0.1.0` to `0.3.1` and the first mirror ignore `sr_sigs`, `sr_feed.adds` and `sr_feed.drops` and
  keep verifying each entry's ES256 signature and chain; the public check runs `0.1.0`, `0.1.1`, `0.2.0`,
  `0.3.0` and `0.3.1` on every entry.
- Both mirrors take every entry until the first one stops; its verdicts then expire, and its readers refuse.
- Releases `0.1.0` to `0.3.1` ignore a bundle's saved build attestations and have no `image_provenance`.
- Releases `0.3.0` and `0.3.1` encrypt through the gateway to the model key every instance shares.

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
