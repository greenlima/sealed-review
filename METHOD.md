# Review method

What a Countersign verdict checks, what it means, and what it does not cover. The code in `watcher/`
is the method: where this page and the code differ, the code decides and this page is corrected.

Countersign reviews providers that serve models or run other workloads in TEEs. This version of the method
is written for the first provider reviewed, NEAR AI, whose machines run Intel TDX with NVIDIA GPUs under
dstack. The links of the chain below hold for any TEE; another provider's stack gets its own checks for
them in a later method version, announced in a signed entry at least 7 days ahead.

## What is reviewed

A **host**: one model endpoint a provider serves in a TEE; for NEAR AI, either a route through NEAR's
gateway (below) or a direct endpoint. The watcher takes any route, host or model as an option; the feed
covers GLM 5.3 Flash through NEAR's gateway, `cloud-api.near.ai/z-ai/glm-5.3-flash`. It also covers the
model's direct endpoint, `glm-5-3-flash.completions.near.ai`, while NEAR still serves it: NEAR announced the end of its direct
endpoints for 18 December 2026, and when the direct host stops answering, a last signed entry for it says so
(see "Ending a host").

A **machine** is identified by its instance id, the SHA-256 of its app compose and the TLS key its report
binds, so a machine that changes any of the three counts as a new one. A verdict covers the machines its
evidence shows, all from the last 24 hours, and nothing else: other machines may serve the same model.

On a direct host, each sweep first reads NEAR's endpoint registry (`completions.near.ai/endpoints`), which
names the models each host serves. It then fetches the host's attestation report repeatedly, each time with
a fresh 32-byte nonce, over TLS, and records the key of the TLS certificate that served it.

## The checks, link by link

Each check ends `pass`, `warn`, `fail` or `unknown`, with its reason. The links follow the order in which
trust is built, from the CPU to the keys.

| Link | Check | Passes when |
| --- | --- | --- |
| 1 Hardware root | `quote_signature`* | The TDX quote verifies against Intel's PCK certificate chain and collateral fetched from Intel at fetch time. A report that carries `dstack_attestation`, which NEAR verifies with its SDK only, is not appraised from its quote: this check and every check on a verified quote stay unknown. |
| 2 Patch level | `tcb_status`* | Intel's standard collateral rates the platform `UpToDate`; `SWHardeningNeeded` warns; anything else fails. |
| | `collateral_early` | Intel's early collateral stream gives the same rating; a difference warns, since it announces the next standard rating. |
| | `collateral_second_opinion` | A second collateral source (Phala's cache) gives the same rating; a difference warns. |
| 3 What booted | `td_attributes`* | No debug, profiling or unexpected security attribute is set, reserved bits included. |
| | `xfam` | The enabled CPU features match the value recorded for this OS image; an image without a record warns. |
| | `os_image`* | The declared dstack OS image, fetched from its publisher, matches the hash the report declares. |
| | `measurements`* | MRTD and RTMR0–2 recomputed from that image for the declared VM shape equal the quote's. |
| | `rtmr_replay`* | The event log replays to all four RTMRs in the quote. |
| 4 Binding | `nonce_fresh`* | The quote's report data and the report echo our nonce. |
| | `signer_bound`* | The report's signing key, with the TLS key, is the other half of the quote's report data. |
| | `tls_bound`* | The attested TLS key is the key of the connection that returned the report. |
| | `ohttp_key_bound` | An offered OHTTP key is signed by the bound signing key. Absent when no OHTTP key is offered. |
| 5 Configuration | `config_measured`* | MRCONFIGID carries the SHA-256 of the app compose. |
| | `rtmr3_events`* | Every application event digest recomputes, and the compose and OS image events match the report. |
| | `model_registered`* | On a direct host: the model the report names is one NEAR's registry, read in the same sweep, lists for the host. A host the registry omits fails; a bundle without the registry is `unknown`. The name is the machine's own claim, outside the quote: this catches a host serving another model, not a machine that lies. |
| 6 Image provenance | — | Not checked yet: who built each container image, and from which source. |
| 7 Runtime changes | `launcher_log_bound`* | The launcher's action log recomputes to its hash, carries our nonce and is quoted by the same machine. The verdict records the workload the log leaves running (below). |
| 8 GPUs | `gpu`* | NVIDIA's attestation service affirms every declared GPU with our nonce; its tokens are verified locally against pinned NVIDIA keys and each GPU's claims are read. |
| | `nvswitch` | No NVSwitches are declared. Declared switches without switch evidence warn: in protected PCIe mode NVIDIA attests the switches too. |
| 9 Key release | — | Not judged. Each verdict records the key service the machine measured and the one the compose pins, if any. |

\* Required: a verdict can only be `affirming` if each required check is present once and passes.

### The workload

NEAR's measured compose starts a launcher, which then deploys the model services from files in a public
repository at runtime. A new deployment changes neither the compose nor the TLS key, so the machine keeps its
identity and the gate keeps passing it. Each verdict therefore records, per machine, the workload its launcher
log leaves running: the compose-manager image last started and, for each service started and not stopped
since, its deployment file, that file's SHA-256, and the tag and commit it came from. Services share one
compose project, so a service belongs to the last file that started it; a service the log never stops stays
listed.

`watcher drift` fetches each unexpired verdict's host again, except ended hosts, and compares every machine
it reaches with the machine of the same instance in the verdict, the gateway machine included. A service now running from another file or another file content,
another compose-manager image, another compose, OS image or boot measurement (MRTD, RTMR0–3) is a change,
as is an attested TLS key other than the one the verdict recorded, which the gate refuses, and the command fails: the verdict no longer describes what serves requests, and a new review is due. It
says what each change amounts to, for example "new kernel", or "restarted" when only RTMR3 moved. A new tag
on the same file content is no change. Machines the fetch reaches that no verdict reviewed are listed, and
one that boots and runs exactly like a reviewed machine but for RTMR3, which holds the instance id, is
named as its replica; the gate refuses their TLS keys anyway. The public check's `review` job runs it
from GitHub's runners, whose addresses are known: a change it finds is real, but "unchanged" from there is not
proof, since a provider could answer those addresses differently. Each signing session runs it again from
elsewhere. The gate itself does not yet compare workloads per request.

## From checks to a verdict

Fail-closed, in this order, for each machine:

1. Any `fail`: **`contraindicated`**.
2. A required check missing, duplicated or `unknown`: **`none`** (no verdict).
3. Any `warn` or `unknown`: **`warning`**.
4. Otherwise: **`affirming`**.

The host's status is its worst machine's, ranked `affirming`, `warning`, `none`, `contraindicated`.

## The gateway route

NEAR recommends its gateway, `cloud-api.near.ai`: the client connects to the gateway, which forwards each
request to a model machine it chooses. A route is named `cloud-api.near.ai/<model id>`, for example
`cloud-api.near.ai/z-ai/glm-5.3-flash`. The watcher asks the gateway for its attestation report with a
fresh nonce and no API key. The answer holds the gateway machine's own evidence and evidence for one or more
candidate model machines, each bound to the same nonce.

- **The gateway machine** gets the checks above, links 1–5, with three differences: it has no GPUs, so
  `no_gpus`* passes when none are declared and no GPU evidence is sent; it serves no model, so there is no
  `model_registered`; and it runs no launcher, so `compose_pinned`* (link 7) replaces `launcher_log_bound`:
  every image must be pinned by digest (otherwise it fails), and a service with the Docker socket or
  running privileged warns, since it can start containers that no log records.
- **Each candidate** gets the full review of a directly reached machine, except `tls_bound`: the client has
  no connection to it. Instead `listed_repeatedly`* passes when gateway answers fetched at least 2 hours
  apart, all within 24 hours, list the same machine (instance id, compose and the TLS key its report
  binds) with the same review; a candidate listed by one answer only, or within a shorter span, warns, and
  its detail says how many answers listed it. `model_requested`* passes when the candidate names the
  requested model.
- **The route** is at most `warning`, whatever the machines' results (`forwarding_observable`): a client
  cannot see which machine the gateway forwards a request to, nor check that the candidates are every
  machine it may forward to. On 19 November 2026, for example, the gateway's answers stopped listing a
  machine that still served the same model on NEAR's long-context host; whether the gateway still
  forwarded to it, no client could tell. The route's status is otherwise the worst
  of the gateway's and the candidates', and `none` if the answer has no candidate. `watcher ask` checks
  each answer's response signature (step F below); a verdict does not depend on it.

The answers a gateway entry rests on are released with it, the newest reviewed and the earlier ones
named in `sr_scope.earlier_answers`, so `watcher gateway check` reruns the review offline. Before each
gateway entry, `watcher gateway check --previous` compares the gateway's measured compose with the one in
the previous gateway entry's evidence: each image, service setting and config that changed is reviewed
before the entry is drafted.

### The two routes, step by step

From the client's connection to the answer, as [NEAR's verification
docs](https://docs.near.ai/cloud/verification/cloud-api/gateway-attestation.md) describe the gateway and as
the watcher checks it. The direct route ends with NEAR's direct endpoints, announced for 18 December 2026;
its column stays for the entries that reviewed it.

| Step | Direct (until 18 Dec 2026) | Through the gateway | What a verdict says |
| --- | --- | --- | --- |
| A. The client's connection | TLS ends in the model machine, whose report binds its key | TLS ends in the gateway machine, whose report binds its key; no model machine's | `tls_bound`; the gate pins that key |
| B. The gateway machine | — | its own quote, OS image, measurements and compose | the gateway checks above |
| C. Gateway to model machine | — | the gateway checks a model machine itself and chooses it | not observable by any client; this caps the route at `warning` |
| D. Model machine evidence | the report of the machine on the connection | candidate reports, which no client can check are every machine behind the gateway | full checks; each candidate must be listed alike by answers 2 hours apart |
| E. Who can read the prompt | the model machine | the gateway too, unless the client [encrypts end to end](https://docs.near.ai/cloud/guides/e2ee-chat-completions.md) to a model key | `watcher ask` always encrypts through the gateway, with version 4 (below) |
| F. Who wrote the answer | a [response signature](https://docs.near.ai/cloud/verification/cloud-api/response-signatures.md) by the model's key, which several machines hold: the candidates of one answer give the same key | a model signature, or the gateway's when it changed the bytes it relays, which binds to the gateway only | through the gateway, `watcher ask` checks the Ed25519 signature over the exact request and response bytes and the model named; an answer must be signed by the reviewed model key it was encrypted to, and a stream is shown with the signature it carries; the gateway's own key is not in the verdict |
| G. Where the attested chain ends | the model machine | the model machine for NEAR's own models; NEAR's "Incognito" models run at their provider, outside a TEE | only NEAR's own model machines are reviewed |

### Ending a host

When a host stops serving, its last entry says so: `watcher end` drafts an entry with status `none` that
reviews no machine and carries `sr_scope.ended`, the reason and, if there is one, the host that replaces
it. An end is never corrected; a later verdict for the host replaces it. Ended hosts leave the public
check's expiry step and `drift`, and the gate refuses them, naming the successor.

## What a verdict is

An [EAT Attestation Result](https://datatracker.ietf.org/doc/draft-ietf-rats-ear/) (a JWT), signed ES256
with a key generated and held on a hardware security key, with one section per machine. Each entry carries
its sequence number and the SHA-256 of the previous entry, so removing or changing an entry breaks the
chain. Signatures are low-S, so each entry has exactly one valid encoding.

- **Expiry:** three days after the oldest fetch it reviews. For a gateway entry that is its newest
  answer: the earlier answers only confirm that the candidates were listed, so the oldest evidence behind
  a gateway entry may be up to four days old when it expires. Evidence 24 hours old or older is not used.
  An end entry expires like any other, but its host is no longer checked for expiry.
- **Corrections:** a mistake is corrected by a new signed entry that names the one it corrects; the
  original stays in the feed.
- **Method:** each entry names the version of this page it follows in `sr_method`; an entry without it
  follows version 1. A new version is announced in an ordinary entry at least 7 days before it applies:
  `sr_scope.method_next` names the version, the time from which it applies and the page that describes it,
  and `watcher verify` shows it. From that time every entry must follow the new version, and `verify`
  refuses one that names another. A gate refuses a verdict of a version its build does not know.
- **Keys:** two P-256 keys, each generated on its own YubiKey, which needs its PIN and a touch for every
  signature. Either key may sign; an entry signed by one key may retire the other, never the last one.
- **Mirror:** every entry is appended to a NEAR testnet contract that checks the signature, that the key is
  one of the two and not retired, and the chain itself. The contract has no access keys left, so nobody can change its code. Readers compare
  RPC providers at the same block: at least two must answer, and every answer must agree.

## What passing the gate means

`watcher gate` passes a request only if the host's current verdict, after corrections, is unexpired and
`affirming` (or `warning`, if the caller asks for it), and refuses an ended host. `watcher gate` and
`watcher ask` default to the gateway route of GLM 5.3 Flash. `watcher ask` then sends the request only
over a connection whose server key is one of the machines the verdict reviewed, checked during the TLS handshake,
before any request byte is sent. For a gateway route the only such key is the gateway machine's, since the
client never connects to a candidate, so a gateway route passes only with `warning` accepted.

Through the gateway, `watcher ask` also encrypts the request end to end, with NEAR's encryption version 4
(X25519, HKDF-SHA256, XChaCha20-Poly1305), to the model key of a candidate in the verdict whose key is
bound to its quote (`signer_bound`) and which answers 2 hours apart listed alike (`listed_repeatedly`; in
entries written before 0.2.0, `reached_directly`); without such a candidate the gate refuses. Every request
says version 4 and nothing falls back to an older one. The whole request, its options included, travels in
one padded envelope bound to the endpoint, the model, the client's key, a fresh nonce and the time; the
answer is encrypted with a key derived from that same exchange, so only the model key's holder and the
client can read it, and each frame is bound to the request and to its place in the answer. An answer that
does not authenticate for this request is refused, and a stream is accepted only once its authenticated end
counts every event. This hides the prompt and the answer from the gateway, changed or not, which relays
ciphertext it cannot read, alter, reorder or cut short. A model machine refuses a request it has seen in
the last 11 minutes, but another machine holding the same key would not know it. It does not hide which
model is asked, the token counts NEAR leaves in the clear for billing, the timing, or more than the rough
size; it does not show which machine wrote the answer; and machines of the model share its key, the
candidates of one answer included, so machines the verdict did not review may hold it too.

## What a verdict does not say

- That the hardware resists physical or side-channel attacks. Attestation trusts the CPU and GPU vendors'
  keys and their patch ratings.
- That the containers' code is free of flaws. A machine can run exactly the reviewed software and still be
  exploited through a flaw in it: attestation shows which code runs, not that it is safe.
- That the workload is still the one reviewed. A redeployment keeps the machine's identity; `watcher drift`
  detects it afterwards (above), the gate does not.
- That the recorded workload is complete. It is what the provider's launcher log leaves running, a record
  the provider keeps: the verdict binds the log as served at the fetch, but cannot show that every action
  was written to it or kept.
- Who can obtain the app's keys. The key service releases them to any code its authorisation contract
  admits, and those contracts are not checked.
- That the GPUs are attached to this machine beyond a shared nonce: NVIDIA's evidence is not bound to a
  specific CPU or VM, and [TEE.fail](https://tee.fail/) passed NVIDIA's attestation with genuine GPU evidence
  relayed from another machine. Nor that machines not reached by our fetches are configured the same way.
- That a quote cannot be forged if P-256 can. Intel's attestation certificates, from the Intel SGX Root CA down
  to the machine's PCK certificate, are all ECDSA P-256, which is not post-quantum and which
  [Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/) stops trusting for
  certificate authorities from 15 March 2027. If P-256 signatures can be forged, so can a quote that verifies
  as up to date, and no verifier, ours included, can tell.

## Independence

Countersign is not affiliated with or endorsed by any provider it reviews, NEAR AI included, and no
reviewed provider pays for a review or a verdict. Countersign began as an entry in NEAR's hackathon
(November 2026); it was not selected for the final and received no prize.

Before a provider's first verdict that shows a warning or a failure, the provider is told privately and
given 7 days. If users face a risk they can act on now, the verdict is published at once and the provider
is told at the same time.

A finding told to a provider privately may stay unpublished past those 7 days while the provider is in
contact and users face no risk they can act on now. Verdicts are signed meanwhile, on the evidence as it
stands, and the finding is published later in a release of its own.
