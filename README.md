# Countersign

> This is `main`, release `0.4.1`: see [Releases](#releases).

Confidential AI asks you to trust that the provider's hardware runs the code it claims, and the provider
usually issues that evidence itself. A receipt proves afterwards what a machine signed; Countersign decides
beforehand whether to send your prompt, on a review signed by someone other than the provider:

- **Held to what was published.** Besides the Intel TDX quote and NVIDIA's GPU attestation (fresh for our
  nonce, though NVIDIA's evidence is not bound to a machine; see
  [METHOD.md](METHOD.md#what-a-verdict-does-not-say)), the watcher recomputes the boot measurements
  (MRTD, RTMR0–2) from the published OS image, so a machine is checked against the image its provider
  published, not only against the event log it reports, and it judges Intel's rating of the platform's
  patch level (TCB status). It also replays the event log and checks the app's compose, the launcher log,
  and the TLS and OHTTP keys.
- **Signed by someone other than the provider.** Each review is an entry in a hash-chained feed, signed by a
  person on a YubiKey that attests it generated the key, and mirrored to a NEAR testnet contract that checks
  every signature itself and has no access keys, so nobody can change it.
- **Acted on before the request.** The gate reads the current verdict from several RPC providers and refuses the
  TLS connection to any machine it did not review, so no request byte reaches one. Through a provider's
  gateway, NEAR AI's for now, it also encrypts the prompt end to end to a reviewed model key.
- **A verdict says why.** Every check that does not pass carries its reason. For a `warning` verdict,
  `watcher ask --accept warning` lists each reason before anything is sent; without the flag the gate refuses.
- **Readable by other contracts.** The mirror answers `hosts` and `latest(host)` with each host's current
  verdict, so a NEAR contract or app can act on the same review.
- **Rerunnable by anyone.** The evidence behind each entry is published with it, and a public check compares
  the feed with its mirror, usually about once a day (GitHub starts scheduled runs on a best-effort basis).
  It fails when a current verdict expires within a day or a reviewed machine now runs another workload: the
  cue for a new review, usually signed within a day.

Countersign is for any provider that runs inference or other workloads in TEEs, and starts with NEAR AI,
the first provider its feed reviews. The watcher reviews any model NEAR AI serves in a TEE through NEAR's
gateway (`--model`), or on a direct endpoint (`--host`); the feed covers one so far, GLM 5.3 Flash, through
the gateway and, while NEAR still serves it, on its direct endpoint. NEAR announced the end of its direct
endpoints for 18 December 2026; when the direct host stops answering, its last entry says so. The checks
follow the links of trust from the hardware to the keys, which every TEE deployment has; another provider's
stack gets its own checks for them, announced in a signed entry like any new method, and other providers
are on the [roadmap](ROADMAP.md). Countersign is not affiliated with or endorsed by NEAR AI or any other
provider it reviews, and no reviewed provider pays for a review or a verdict
([Independence](METHOD.md#independence)).

To check it yourself: [the next section](#check-it-without-an-api-key) checks the signed feed, its NEAR
mirror and the gate in about 7 minutes, with no API key, wallet or NEAR account; steps 2 to 7 check the rest.
For coding agents: [AGENTS.md](AGENTS.md).

A 100-second recording of the gate, the review, the mirror and the public check: [See it run](#see-it-run). What each check requires, how checks become a
verdict, and what a verdict does not cover: [METHOD.md](METHOD.md).

Countersign is the project's name; `sealed-review` is its repository, its NEAR accounts and its policy id.

Licensed under the [Apache License 2.0](LICENSE). Report a vulnerability privately, as
[SECURITY.md](SECURITY.md) says.

## Releases

Every feed entry names the build that drafted it. [CHANGELOG.md](CHANGELOG.md) lists each release in full, and
[ROADMAP.md](ROADMAP.md) what comes next.

- `0.4.1` (29 Dec): a mistake in a signed entry gets a signed correction in one standard form (`watcher
  correct`), and `verify` shows its reason. The launcher log check no longer takes every change of RTMR3 for
  a new boot and warns when more than seven days lie between two logs, and the builds of NEAR's proxy and
  engines are checked too.
- `0.4.0` (28 Dec): entries can carry a second, post-quantum signature, and a second mirror contract checks
  both; neither is in use yet. `ask` encrypts to one reviewed instance's own key, `models` lists NEAR's sealed
  models, and `drift` fails on a machine no verdict covers that the gate would admit. New checks name
  the running services that can get a machine's quotes, read the deployment files and NEAR's build
  attestations, and compare each launcher log with the one behind the previous entry.
- `0.3.1` (21 Dec): a NEAR report that carries `dstack_attestation` (AMD SEV-SNP or Intel TDX evidence that
  only NEAR's SDK verifies) is no longer appraised from its Intel quote: its quote checks stay unknown, so the
  machine cannot pass and `ask` never encrypts to its key; `drift` reports the field as a change.
- `0.3.0` (19 Dec): `watcher ask` speaks NEAR's end-to-end encryption version 4 and shows an answer only
  if the reviewed model key signed it. `drift` reports a new TLS key on a reviewed machine; `gateway check
  --previous` names what changed in the gateway's compose. `verify`, `mirror` and the gate's refusals read as one screen, and the public check runs four
  times a day as separate jobs for a broken feed, a due review and the released builds. Each entry names
  the method it follows (`sr_method`), and a new method is announced in an entry at least 7 days ahead.
- `0.2.0` (11 Dec): NEAR announced that its direct endpoints would end on 18 December 2026, so the feed
  reviews the gateway route alone. A gateway candidate now counts when answers at least 2 hours apart, within 24 hours, list the
  same machine with the same review (`listed_repeatedly`), where it needed a direct sweep before; the
  answers are kept in a directory and released with each entry. `watcher end` signs a host's last entry,
  which the gate, `drift` and the public check respect. `gate` and `ask` default to the gateway route. The
  improvements held back since submission are in too: an `xfam` record for dstack 0.5.15, retries when
  a report request is rate-limited, stricter drafts, and a `drift` that compares boot measurements and
  the gateway machine and says what each change means.
- `0.1.1` (22 Nov): NEAR's gateway lists a machine once for each context group it serves (base and long
  context). The watcher keeps one review of such a machine, only when every listing gives the same review,
  and names the repeat in the route's `candidates` check; when the listings differ, it refuses the answer
  (from `0.4.0`, only when they differ in a fact; see the [changelog](CHANGELOG.md)).
- `0.1.0` (14 Nov): the first release, the tag
  [`submission-2026-11-14`](https://github.com/greenlima/sealed-review/tree/submission-2026-11-14).

## Check it without an API key

Needs Rust 1.92 or later ([rustup](https://rustup.rs)); if `cargo` is not found in a new shell, run
`source ~/.cargo/env`.

```sh
cargo build --release -p watcher
cargo test -p watcher
alias watcher=target/release/watcher
watcher verify --feed feed --key feed-public-a.pem --key feed-public-b.pem
watcher mirror --contract sealed-review-feed.testnet --feed feed --key feed-public-a.pem --key feed-public-b.pem
watcher gate --host cloud-api.near.ai/z-ai/glm-5.3-flash --contract sealed-review-feed.testnet --key feed-public-a.pem --key feed-public-b.pem
cargo test -p watcher nothing_is_sent_to_an_unreviewed_machine
```

See: the build needs crates.io once; the tests and `verify` run without network. `verify` prints the current
verdict per host and fails if one byte of any entry changes. `mirror` and `gate` only read NEAR testnet, from
three public RPC providers, with no account or key: `mirror` ends with `✓ the mirror confirms this feed`, and
`gate` prints the machines a request may go to, or exits with status 1 and `refused: …` giving every reason
and the checks the verdict did not pass, which is the gate working: while the current verdict is `warning`,
it refuses unless you add `--accept warning`. `verify` and `mirror` print their JSON instead when piped, or
with `--json`. The last test starts a local server the verdict did not review and
shows that the gate sends it nothing. Steps 2 to 7 below cover the rest; only `watcher ask` needs a NEAR AI
API key.

Measured on a clean clone (2026-11-09, 4 build jobs on an 8-core machine, crates not yet downloaded): the build
5 min 41 s, the tests 49 s, `mirror` and `gate` about 6.5 s each, `verify` and the last test under a second;
about 7 minutes in all, nearly all of it the first build.

## The cycle

![The verification cycle: NEAR AI machines, the watcher, the YubiKey, the feed, the NEAR testnet mirror and the gate](docs/cycle.svg)

The watcher reviews each machine it reaches, with evidence the provider cannot vouch for alone; a person
signs the result on a hardware key; the signed feed is mirrored to a contract nobody can change; and a client
acts on it on its own machine. Steps 2 to 5 below run each part.

## The route

![The route through NEAR's gateway: TLS ends at the reviewed gateway machine, and the prompt is sealed to a reviewed candidate's key](docs/routes.svg)

TLS ends at the gateway machine, whose key the gate pins, and no client can see where it forwards the
request; so the gate also encrypts the prompt end to end to the model key of a reviewed candidate, and refuses
an answer that does not decrypt or, unless it is streamed, that the model key it was encrypted to did not
sign. The gateway still sees which model is asked, the sizes and the timing. A
candidate counts when gateway answers hours apart list it alike. While NEAR still serves it, the feed also
covers a direct endpoint, where TLS ends at the model machine itself and the gate checks that machine's key.

## Why an independent review

A confidential-AI provider usually runs the hardware and also issues the evidence that the hardware runs
the code it claims, so its users take the provider's word for it. Sweden's data protection authority
describes this in its final report on trusted execution environments ([IMY-2026-5444](https://www.imy.se/en/publications/betrodda-exekveringsmiljoer-for-uppkopplade-fordon/),
section 3.3.1): in conventional cloud set-ups "users of the environment must largely rely on the provider's
own assurances and security guarantees"; the attestation function "could also be organised through an
independent third party", which "could further strengthen the independence of the function"; and "[t]he
more frequently attestations are performed, the more rapidly any deviations affecting the integrity of
the system can be detected". Countersign sets out to be such a third party for providers that run AI in
TEEs, endorsed by none of them; for NEAR AI, the first it reviews, it checks every machine its
repeated fetches reach, publishes the results signed, and lets a client act on them on its own machine.
The report comes from IMY's data protection innovation sandbox with Volvo Group, CanaryBit and Ericsson, on
trucks' camera and sensor data rather than AI, and is guidance, not a ruling; its English text is an
automatic translation, and the Swedish version applies.

## Who it's for

- **Apps that promise their users privacy on a confidential-AI provider (NEAR AI so far):** they can
  refuse to send a prompt unless a current verdict passes, without building and maintaining a verifier of
  their own.
- **Organisations with data-protection duties:** they get evidence about the provider from someone other
  than the provider, as IMY's report suggests.
- **NEAR contracts and agents that act on AI output:** they can read the same verdict onchain with
  `latest(host)` before relying on a provider's answer.
- **Providers that run AI in TEEs:** they can point to an independent review that expires, rather than to
  their own word.

## Findings not yet published

A finding told to a provider privately may stay unpublished while the provider is in contact
([Independence](METHOD.md#independence)). This section says how many there are and what each waits on,
never what they are, and is updated with each release.

- **NEAR AI:** 6, told privately on 2 November, 14 December, 26 December and 27 December 2026, waiting on NEAR's
  answer.

## Related work

Other tools check confidential-AI attestation, NEAR AI's included, and some go further in places. Brave's
[near-verifier](https://github.com/brave/near-verifier) checks the gateway and each model machine against a
reviewed dstack release and rebuilds NEAR's own images from source to check their provenance;
[teep](https://github.com/13rac1/teep) checks measurements against allowlists, judges Intel's TCB status and
binds TLS, for NEAR and other providers. Both tell the person running them whether a provider is fine at that
moment.

[Private Inference Beat](https://github.com/amiller/awesome-private-inference) compares private-inference
routes across providers, NEAR's included, and keeps dated reference values and the evidence behind each
assessment; its assessments are preliminary, award no stage and carry no append-only guarantee. Dstack's
[Private AI Gateway](https://github.com/Dstack-TEE/private-ai-gateway) verifies a fresh report and pins TLS
before each request, as the gate here does, for providers that follow dstack's Attested Confidential
Inference (ACI) specification; whether to accept the software a report names, it leaves to the user.

What Countersign adds is the answer to that last question, given once for every client by someone other than
the provider: a verdict on what each machine runs, with the reason for every check that does not pass, signed
on a hardware key, that expires, kept in a NEAR contract nobody can change, and enforced before a prompt
leaves: the gate refuses the TLS connection to any machine the verdict did not review, and through a
provider's gateway (NEAR AI's for now) encrypts the prompt to a reviewed model key, so the gateway machine
cannot read it. The watcher computes the expected boot measurements from the published OS image itself. A verdict could cite another
tool's result, a rebuild or a recorded reference value for instance, as one of its reasons.

## What you need

- Rust 1.92 or later for the watcher; Rust 1.99.1 for the mirror contracts (pinned in
  `mirror/rust-toolchain.toml` and `mirror2/rust-toolchain.toml`, installed by rustup on first use).
- Network access to NEAR's gateway (`cloud-api.near.ai`), Intel's PCS, NVIDIA's attestation service,
  GitHub (for the dstack OS image, NEAR's deployment files from `raw.githubusercontent.com`, and whether
  their commits are on the default branch and NEAR's images' build attestations, from `api.github.com`) and the
  three NEAR testnet RPC providers named below; for a direct endpoint, the endpoint itself and NEAR's
  endpoint registry (`completions.near.ai`).

## 1. Build and test

```sh
cargo build --release -p watcher
cargo test -p watcher
```

See: the binary at `target/release/watcher`; every test passes without network access.

## 2. Review the route through NEAR's gateway

```sh
alias watcher=target/release/watcher
watcher gateway fetch --model z-ai/glm-5.3-flash --out gateway
```

See: `<TLS key>: N candidate listing(s); saved gateway/answer-<time>.json; 0 earlier answer(s) kept, 0
dropped (24 h old)`. Each answer is kept in `gateway` for 24 hours. A candidate counts only when answers at
least 2 hours apart list it alike, so fetch again two hours or more later:

```sh
watcher gateway fetch --model z-ai/glm-5.3-flash --out gateway
watcher gateway image gateway
watcher gateway check gateway
```

See: `kept: an answer fetched 2.3 h ago, 21.7 h left`, then the OS images of the gateway and of each
candidate, then, per candidate, how its listings counted (`listed with the same review by 2 of 2 answers
over 2.3 h within 24 hours`), then the route's review of the newest answer as JSON: the gateway machine's
checks, each candidate's, and the route's own three checks (`gateway_replicas` names the gateway machine
of each answer and how many answers it gave). Each check has its link of the chain, its status (`pass`,
`warn`, `fail`, `unknown`) and the reason, and each review its `tier` (`affirming`, `warning`,
`contraindicated` or `none`). The route is at most `warning`, because no client can see which machine the
gateway forwards to (`forwarding_observable`). A candidate listed once, or by answers less than 2 hours
apart, warns (`listed_repeatedly`). `--model` names the model's id in the gateway's catalog; another
sealed model (step 2c lists them) gives its own route, in a directory of its own.

To see what changed in the gateway's compose since an earlier gateway entry, give that entry's evidence
(section 3 downloads it):

```sh
watcher gateway check gateway --previous evidence/$seq/gateway
```

See, before the JSON: `✓ the gateway's compose is the previous entry's`, or one line per change: the
compose hash, then each image, service setting, config or other field that differs, as it was `→` as it is
(`absent` for a service added or removed; a value longer than 80 characters as its SHA-256). The JSON gains
`since_previous`, with each change in full.

## 2b. Review a direct endpoint

NEAR announced the end of its direct endpoints for 18 December 2026; while one still answers, and for any
provider that serves a model directly:

```sh
watcher fetch --host glm-5-3-flash.completions.near.ai --out near
watcher image near/machine-1.json
watcher check near/machine-1.json
```

See: one line per machine reached (its TLS key, then `ok` or what is missing), then a summary such as
`1 machine(s) in 5 fetch(es): 1 new, 0 seen again; 0 kept from earlier sweeps, 0 dropped (24 h old); 1 machine(s) in near`.
Fetching stops after 4 fetches in a row reach no new machine. Each machine's evidence is saved as
`near/machine-N.json`; running `fetch` again refreshes the machines it reaches again (`seen again`) and adds
new ones, and evidence 24 hours old drops out. Then the published dstack OS image, checked against the hash
the report declares, and the machine's review as JSON. `--host` names any host NEAR's registry
(`completions.near.ai/endpoints`) lists.

```sh
cp near/machine-1.json near/before.json
watcher fetch --host glm-5-3-flash.completions.near.ai --out near
watcher diff near/before.json near/machine-1.json
```

See: what differs between two saved bundles (facts, check statuses, tier, launcher log) and whether they
are the same instance. Any two bundles of one endpoint work, including bundles from an entry's released
evidence (step 3b).

To see what a saved bundle's launcher log left running at a moment, or what it did between two (times in
UTC):

```sh
watcher at near/machine-1.json --time 2026-11-07T12:00Z
watcher at near/machine-1.json --from 2026-11-06 --to 2026-11-08
```

The log keeps about seven days of actions and the deploy behind each running project, so a moment before
its first action reads `before_log`, and a file started whole then stopped by service name may still be
listed. In the changes, `reviewed` is what ran at `--from` and `now` what ran at `--to`.

## 2c. List NEAR's sealed models

```sh
watcher models --save models.json
watcher models --save models-later.json --previous models.json
```

See: the models NEAR serves on its own machines, grouped by the machine each answer names, each machine
with the deployment files and services its launcher log leaves running (as the answer states it,
unchecked here), then the models left out and why: a third party's attestation, served at the vendor outside a TEE (NEAR's
"Incognito" models), or no machine in the answer. It reads the gateway's catalog and one keyless
attestation answer per model, about 20 seconds; no collateral or GPU verdict is fetched, so this is a
listing, not a review. `--save` keeps everything as received and `--from models.json` lists it again
offline. With `--previous`, it also names the models and machines that came or went since that run, and
exits with an error if any did, so a scheduled run notices a new model. From `0.4.0`, each gateway entry's
evidence release (step 3b) holds the run of its signing session as `models.json`; compare a run of yours
with it, or two entries' runs with each other (`--from` one, `--previous` the other).

## 3. Verify the signed feed

The feed has two public keys, `feed-public-a.pem` and `feed-public-b.pem`, each generated on its own
YubiKey; key A signs, key B is kept offline. Entries are `feed/000001.jwt`, `feed/000002.jwt`, …, each an
EAT Attestation Result (EAR) signed ES256 by one of the keys and chained to the previous entry by its SHA-256.
If a YubiKey is lost, the other key signs an entry that retires its key; entries signed by a retired key
are refused from then on.

Each YubiKey attests its key: a certificate saying the key was generated inside it, signed by a key Yubico
put in the YubiKey at the factory (`feed-attestation-f9-a.pem`), which chains to Yubico's root.

```sh
curl -sSO https://developers.yubico.com/PKI/yubico-ca-1.pem
curl -sSO https://developers.yubico.com/PKI/yubico-intermediate.pem
for k in a b; do
  cat feed-attestation-f9-$k.pem yubico-intermediate.pem > chain-$k.pem
  openssl verify -CAfile yubico-ca-1.pem -untrusted chain-$k.pem feed-attestation-$k.pem
  openssl x509 -in feed-attestation-$k.pem -noout -pubkey | diff - feed-public-$k.pem && echo "key $k: same key"
  openssl asn1parse -in feed-attestation-$k.pem | grep -A1 '41482\.3\.8' | tail -1
done
```

See: `OK` for each attestation, `same key`, and `0302`: the YubiKey asks for the PIN (03) and a touch (02)
before every signature. Each attestation also records its YubiKey's firmware (`41482.3.3`) and serial
number (`41482.3.7`); the two serial numbers differ, so the keys are on two devices.

```sh
watcher verify --feed feed --key feed-public-a.pem --key feed-public-b.pem
```

See: the number of entries verified, the head and both feed keys (and the entry that retired a key, if
any), then one line per host: its current verdict's sequence number, status, machines reviewed, open checks
and expiry, and any correction with its reason. The gateway route is named `cloud-api.near.ai/z-ai/glm-5.3-flash`; its
machines are the gateway and the candidates. A host that stopped serving shows `ended`, with the reason and
its successor, from its signed last entry. Add `--json` for each verdict in full: the gateway route's only
TLS key is the gateway machine's, and its `model_keys` are the candidates' keys a request may be encrypted
to. Changing one byte of any entry makes `verify` fail.

## 3b. Rerun the review behind an entry

An entry that corrects another rests on that entry's evidence, which its own release holds again.

Each entry's evidence is attached to the release `feed-<seq>`, six digits, as the entry's file is named,
with its SHA-256 sums: for a direct entry, the bundles `watcher fetch` saved under `near/`; for a gateway
entry from release 0.2.0 on, the answers it rests on under `gateway/`.

```sh
seq=000001
base=https://github.com/greenlima/sealed-review/releases/download/feed-$seq
curl -sSL -O $base/evidence-$seq.tar.gz -O $base/SHA256SUMS
sha256sum -c SHA256SUMS
mkdir -p evidence/$seq && tar -xzf evidence-$seq.tar.gz -C evidence/$seq
watcher check evidence/$seq/near/machine-1.json | jq '{tier, open: [.checks[] | select(.status != "pass") | .id]}'
jq -R 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | @base64d | fromjson
  | [.submods[] | {nonce: .eat_nonce, fetched_at: .ear_verifier_claims.fetched_at}]' feed/$seq.jwt
jq -c '{nonce, fetched_at}' evidence/$seq/near/machine-*.json
```

See: `OK` for each file; the review of each machine, with the tier and checks the entry records for it;
and every nonce and fetch time in the entry found in a bundle. Intel's signature on the quote covers the
nonce, so the bundle is the evidence the signed entry rests on. For a gateway entry, the entry's nonce and
fetch time are its newest answer's, and `sr_scope.earlier_answers` names the fetch times of the earlier
answers its candidates were counted from:

```sh
watcher gateway check evidence/$seq/gateway
jq -c '{nonce, fetched_at}' evidence/$seq/gateway/answer-*.json
```

From release 0.4.0, `draft` adds `launcher_log_continuous` to each model machine by comparing its log with
the evidence of the host's entry before it; `check` leaves that check out, and its detail in the entry names
that earlier entry, whose evidence is released the same way.

An entry is rerun with the build that drafted it, which it names in `ear_verifier_id.build`. Entries
drafted by `sealed-review-watcher/0.1.0` or `0.1.1` carry `gateway.json` and a direct sweep instead; check
out the tag `submission-2026-11-14` or `maintenance-0.1.1`, build, and run
`watcher gateway check evidence/$seq/gateway.json --direct evidence/$seq/near`.

## 3c. Tamper with the evidence

A copy of a released bundle with one thing changed must be refused. With entry 39's evidence downloaded as
in 3b (`seq=000039`), each `tamper` line writes a changed copy with `jq` and prints its tier and failing
checks:

```sh
m=evidence/000039/near/machine-6.json
tamper() { jq "$1" $m > tampered.json && watcher check tampered.json | jq -c '{tier, fail: [.checks[] | select(.status == "fail") | .id]}'; }
tamper '.'
tamper '.nonce = ("00" * 32)'
tamper '.peer_spki_sha256 = ("11" * 32)'
tamper '.report |= (fromjson | .compose_manager_attestation.actions[1].timestamp |= sub("2026"; "2025") | tojson)'
tamper '.report |= (fromjson | .compose_manager_attestation.actions |= del(.[1:4]) | tojson)'
```

See, in order:

- The copy `jq` rewrote unchanged: `"fail":[]`.
- A replayed report, answering another nonce: `contraindicated`, failing `nonce_fresh`, `launcher_log_bound`
  and `gpu`, since the quote's report data, the log's binding and the GPU evidence each carry the nonce asked.
- Another TLS key on the connection: `contraindicated`, failing `tls_bound`.
- One launcher-log action edited, then three dropped: `contraindicated`, failing `launcher_log_bound` each
  time, since the log no longer recomputes to the hash the quote carries.

## 4. Compare the feed with its NEAR testnet mirror

The mirror is the NEAR testnet contract `sealed-review-feed.testnet`: it accepts an entry only if a feed key
signed it and it follows the last one, and it has no access keys; step 6 checks that the deployed code is this
repository's.

```sh
watcher mirror --contract sealed-review-feed.testnet --feed feed --key feed-public-a.pem --key feed-public-b.pem
```

See: the mirror read from `test.rpc.fastnear.com`, `testnet-rpc.intea.rs` and `api.zan.top/near-testnet`
at one block height, the providers agreeing (at least two must answer, and every answer must agree), the
contract locked (no access keys), holding the feed's two keys, and in sync with `feed/`. `--json` adds the
key ids and the contract's code hash, which step 6 checks. `--rpc <host>`, one each, replaces the providers.

To read the current verdicts from the contract directly, as a NEAR contract or app would, without the watcher,
from the same RPC providers:

```sh
view() { curl -s "$1" -H 'Content-Type: application/json' -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"query\",\"params\":{\"request_type\":\"call_function\",\"finality\":\"final\",\"account_id\":\"sealed-review-feed.testnet\",\"method_name\":\"$2\",\"args_base64\":\"$(printf '%s' "$3" | base64 -w0)\"}}" | jq -c '.result.result | implode | fromjson'; }
for url in https://test.rpc.fastnear.com https://testnet-rpc.intea.rs https://api.zan.top/near-testnet; do
  echo "$url"; view "$url" hosts '{}'
  view "$url" latest '{"host":"cloud-api.near.ai/z-ai/glm-5.3-flash"}'
  view "$url" latest '{"host":"glm-5-3-flash.completions.near.ai"}'
done
```

See: each host's current entry, status and expiry (`exp`, in Unix seconds), identical from every provider.
Once the direct host has ended, its latest entry is the signed end, status `none`; the contract's `entry`
method (`{"seq": N}`) returns that entry itself, whose `sr_scope.ended` gives the reason and the successor.
Every `append` that added an entry is also listed on a block explorer, a third view of the
chain, for example [NearBlocks](https://testnet.nearblocks.io/address/sealed-review-feed.testnet), whose
Access Keys tab is empty.

Steps 3 and 4 also run in public, in `.github/workflows/check.yml`, without secrets: whenever the feed changes,
and scheduled four times a day (GitHub starts scheduled runs on a best-effort basis, so usually about once a day).
They run as three jobs that mean different things:

- `feed` fails when an entry does not verify or the mirror does not confirm the feed: the feed is broken
  (or a testnet RPC provider did not answer, which a rerun tells apart).
- `released` builds the watcher of `0.1.0` (the tag `submission-2026-11-14`), `0.1.1`, `0.2.0`, `0.3.0`
  and `0.3.1`, and verifies the whole feed with each: an entry a released build cannot read fails it.
- `review` runs only after `feed` passes, and fails when a current verdict of a host that has not ended
  expires within 24 hours, or a reviewed machine now runs another workload or boots other code than its
  verdict recorded: the feed is sound, and a new review is due. Until it comes, the gate keeps passing the
  verdict while it is unexpired; `drift` and the expiry say how far to trust it.

That last check is `watcher drift`, which you can run too:

```
watcher drift --feed feed --key feed-public-a.pem --key feed-public-b.pem
```

See: per host, each machine reached, the gateway machine included, as `unchanged`, `changed` (what the
change means, such as "new kernel", then each value as reviewed → now), `unrecorded` (an entry from before
workloads were recorded), `replica` (booted and running exactly like a reviewed machine but for its instance
id), `not_reviewed` (a machine no verdict covers) or `not_reached`. The gate refuses a `not_reviewed` machine
with a TLS key of its own; the gateway's instances share one key, so there it does not, `admitted` is true and
the command fails, as for `changed`: the gateway was redeployed and a new review is due. A reviewed
machine whose launcher log, on the same boot, no longer holds the actions in the entry's released evidence
is `changed` too ("the launcher log lost earlier actions of this boot"); `drift` reads that evidence from the
entry's GitHub release. So is a reviewed machine whose report now attests another TLS key ("new TLS key: a
gate holding this verdict refuses the machine"). Add `--json` for the result as JSON. See its runs under the repository's Actions tab.

## 5. Gate a request

```sh
watcher gate --host cloud-api.near.ai/z-ai/glm-5.3-flash --contract sealed-review-feed.testnet --key feed-public-a.pem --key feed-public-b.pem
```

See: whether a request to the gateway route of GLM 5.3 Flash may be sent, and to which machines. Only an
unexpired `affirming` verdict passes; `--accept warning` also lets `warning` through, and `open` lists every
check of the verdict that did not pass, with its reason (each check id is explained in
[METHOD.md](METHOD.md)). `--host` names the feed's name for the route, `cloud-api.near.ai/<model id>`, or a
direct host; for an ended host, the refusal names the entry that ended it and its successor.

```sh
NEARAI_API_KEY=... watcher ask --host cloud-api.near.ai/z-ai/glm-5.3-flash --contract sealed-review-feed.testnet --key feed-public-a.pem --key feed-public-b.pem --accept warning --prompt "Hello"
```

See: a table of each check the verdict did not pass, with its reason: without `--accept warning`, under
the refusal naming the verdict; with it, before the request is sent; then the TLS key of the gateway machine that
served it, `end-to-end encrypted to model key …`, `signed by model key …`, and the model's answer between
two rules (on stdout, the answer alone; colour only on a terminal, and never with `NO_COLOR` set). The gate checks the server's key
during the TLS handshake, so no request byte reaches a machine the verdict did not review; the prompt
leaves your machine encrypted to a reviewed model key with version 4 of NEAR's encryption, and an answer
that does not authenticate for this request is refused. The answer must also carry NEAR's signature, by
the model key the request was encrypted to, over the exact bytes sent and received; otherwise it is
refused and not shown. With `--stream` the answer is streamed and accepted only once its authenticated
end arrives; a stream is shown with the signature it carries, the model's, checked the same way, or the
gateway's alone, which does not show which model wrote it. `--save <file>` keeps the exact bytes, still
encrypted, with NEAR's signature, to recheck later. What this does and does not hide:
[METHOD.md](METHOD.md#what-passing-the-gate-means). For a direct host, add `--host <host> --model <model
id>`.

## 6. The mirror contract

```sh
cd mirror
cargo test
```

See: the contract's tests pass. The contract accepts an entry from anyone, but only if one of the two feed
keys signed it (low-S), that key is not retired, and the entry follows the current head.

Then check that the contract on testnet is this code. Its account has no keys left, so nobody can change it.
Ask it which commit it was built from, build that commit in the Docker image pinned by digest in
`mirror/Cargo.toml`, and compare the checksum with the deployed one:

```sh
rpc() { curl -s https://test.rpc.fastnear.com -H 'Content-Type: application/json' -d "$1"; }
rpc '{"jsonrpc":"2.0","id":1,"method":"query","params":{"request_type":"call_function","finality":"final","account_id":"sealed-review-feed.testnet","method_name":"contract_source_metadata","args_base64":"e30="}}' \
  | jq '.result.result | implode | fromjson | .build_info'
git checkout <rev from source_code_snapshot>
cargo near build reproducible-wasm
rpc '{"jsonrpc":"2.0","id":1,"method":"query","params":{"request_type":"view_account","finality":"final","account_id":"sealed-review-feed.testnet"}}' \
  | jq -r .result.code_hash
rpc '{"jsonrpc":"2.0","id":1,"method":"query","params":{"request_type":"view_access_key_list","finality":"final","account_id":"sealed-review-feed.testnet"}}' \
  | jq '.result.keys | length'
```

See: `build_info` names the image digest and `git+https://github.com/greenlima/sealed-review.git?rev=…`; the
build prints a `SHA-256 checksum bs58` equal to the deployed `code_hash`; and the account has `0` keys.

### The second mirror

```sh
cd mirror2
cargo test
```

See: the contract's tests pass. `mirror2/` also requires a post-quantum signature: after a checkpoint, the
last entry signed by P-256 alone and pinned by its SHA-256, an entry needs one ES256 signature and one
ML-DSA-65 signature, each by a feed key still in use, and an SLH-DSA-SHA2-128s one too once an entry has
added an SLH-DSA key. It holds the whole chain from entry 1, so up to the
checkpoint it checks ES256 alone, as the first mirror does. It is built and locked the same way; its
account, its ML-DSA-65 keys and the checkpoint are published when it is deployed. The first mirror cannot
change, so it keeps checking ES256 only.

## 7. Side by side with NEAR's own SDK

```sh
cd compare
cargo run -- ../evidence/000001/near/machine-1.json
```

See: NEAR's Rust SDK run on the same evidence as the watcher, on its defaults and on a strict policy, and
for each case whether the two agree. Any direct bundle works, from step 2b or an entry's evidence (step 3b).

## How it was built

Countersign began on 30 October 2026 as an entry in NEAR's hackathon (November 2026); it was not selected
for the final and received no prize, and the code judged is `0.1.0` (see
[Independence](METHOD.md#independence)). All code in this repository was written from that day; no earlier
code of ours is reused. Main libraries: `dcap-qvl` (Intel TDX quote verification), `dstack-mr` and `dstack-types`
(dstack's measurement calculator and types), `rustls` and `reqwest` (TLS with the server's key checked
during the handshake), `ring`, `sha2`, `hkdf`, `chacha20poly1305` and `curve25519-dalek` (signatures,
hashes and NEAR's end-to-end encryption), `x509-cert` and `der` (the TLS certificate's key and NVIDIA's certificates), `near-sdk` (the
mirror contract), and `nearai-inference-sdk` (NEAR's own verifier, in `compare/` only). The full lists are
in each `Cargo.toml`, the exact versions in each `Cargo.lock`.

Written with AI coding assistants (Cursor); every change reviewed and tested by the author.

## See it run

![The gate refusing a prompt to NEAR AI's gateway on a "warning" verdict, then, once the user accepts
warnings, listing each warning, sending the prompt end-to-end encrypted and showing the answer the model key
signed; the review rerun offline, the mirror confirming the feed, drift finding the reviewed machines
unchanged, and a test showing that a machine the verdict did not review gets no request byte](docs/demo.gif)

Recorded on 19 Dec 2026 with release 0.3.0, when the gateway route read `warning`; network waits are
trimmed, and each reason in the tables is cut to its first line. The current gateway entry and its checks
are in [step 3](#3-verify-the-signed-feed).
