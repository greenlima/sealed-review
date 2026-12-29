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
| 1 Hardware root | `quote_signature`* | The TDX quote verifies against Intel's PCK certificate chain and collateral fetched from Intel at fetch time. A report that carries `dstack_attestation`, which NEAR verifies with its SDK only, is not appraised from its quote: this check and every check on a verified quote stay unknown. Its reason names what dstack's envelope in that field states of itself, unverified: the platform and, for an AMD SEV-SNP report, its launch measurement, firmware and the compose its HOST_DATA binds. |
| 2 Patch level | `tcb_status`* | Intel's standard collateral rates the platform `UpToDate`; `SWHardeningNeeded` warns; anything else fails. |
| | `collateral_early` | Intel's early collateral stream gives the same rating; a difference warns, since it announces the next standard rating. |
| | `collateral_second_opinion` | A second collateral source (Phala's cache) gives the same rating; a difference warns. |
| 3 What booted | `td_attributes`* | No debug, profiling or unexpected security attribute is set, reserved bits included. |
| | `xfam` | The enabled CPU features match the value recorded for this OS image; an image without a record warns. |
| | `os_image`* | The declared dstack OS image, fetched from its publisher, matches the hash the report declares. |
| | `measurements`* | MRTD and RTMR0–2 recomputed from that image for the declared VM shape equal the quote's. |
| | `rtmr_replay`* | The event log taken with the quote replays to all four RTMRs in it. The report's other copy, in `info`, may be an earlier part of that log, which the detail says; any other difference fails. |
| 4 Binding | `nonce_fresh`* | The quote's report data and the report echo our nonce. |
| | `signer_bound`* | The report's signing key, with the TLS key, is the other half of the quote's report data. |
| | `tls_bound`* | The attested TLS key is the key of the connection that returned the report. |
| | `ohttp_key_bound` | An offered OHTTP key is signed by the bound signing key. Absent when no OHTTP key is offered. |
| | `quote_access` | On a model machine: no running service whose image is outside NEAR's namespaces (`nearaidev/`, `nearai/`) can get the machine's quotes, directly or through another service (below). Such a service warns and is named; a deployment file that could not be fetched, or does not match its SHA-256, is `unknown`. |
| | `deployment_images` | On a model machine: each running service's image is pinned by digest. A tag warns and names the service. |
| | `deployment_gpus` | On a model machine: each running service that can use GPUs is on a model's path or is the GPU metrics exporter; another warns and is named. |
| | `deployment_reach` | On a model machine: what a flaw in one running service could reach beyond it, read from its flags. An engine on a model's path that does not turn prefix caching off (`--no-enable-prefix-caching` for vLLM, `--disable-radix-cache` for SGLang; both keep the cache on by default), since a cache shared between callers is a timing side channel; a service started with `--trust-remote-code`, which runs code from the model's repository; weights loaded in PyTorch's bin format (`--load-format pt`); vLLM's development endpoints (`VLLM_SERVER_DEV_MODE=1`) or profiler endpoints (`--profiler-config`). Each warns and names the service. The files do not show whether an engine's model uses the cache, nor whether requests carry vLLM's per-request `cache_salt`. |
| | `deployment_weights` | On a model machine: each engine with GPUs on a model's path loads weights pinned to a revision (a 40-character commit), and none takes its model from a variable. A tokenizer or chat template it names is pinned too: in a commit-pinned snapshot, by `--tokenizer-revision`, written in the compose, or a template file inside an image pinned by digest with no volume over it; one from a variable or a URL is not. One not named comes with the weights. The detail names each engine and the part. |
| | `deployment_sockets` | On a model machine: no running service mounts the Docker socket, and only the proxy mounts the dstack agent's socket; another warns and is named. |
| | `deployment_source` | On a model machine: each running service was started from a commit on the deployment repository's default branch, as GitHub answered at the fetch. One off that branch, a release tag included, or unknown to GitHub warns and is named. Without GitHub's answer, a release tag (`v` and digits) or a commit passes, the branch not confirmed, and another tag, which can move, or no tag warns. |
| | `deployment_health` | On a model machine: each running service's health check probes only loopback hosts, local files or sockets. One that reaches another host, leaves a process running, or installs or runs fetched code warns and is named. |
| 5 Configuration | `config_measured`* | MRCONFIGID carries the SHA-256 of the app compose. |
| | `rtmr3_events`* | Every application event digest recomputes, the compose and OS image events match the report, and the report's `instance_id` and `app_id`, which `drift` and the gateway review match machines by, are the values the `instance-id` and `app-id` events measure. Each of these four events is read only from the boot: it must appear once, before the first `system-ready`, because software started later can add events. |
| | `model_registered`* | On a direct host: the model the report names is one NEAR's registry, read in the same sweep, lists for the host. A host the registry omits fails; a bundle without the registry is `unknown`. The name is the machine's own claim, outside the quote: this catches a host serving another model, not a machine that lies. |
| 6 Image provenance | `image_provenance` | Informational: never `warn` or `fail`. For each image in NEAR's namespaces that the machine runs or its measured compose pins, GitHub's build attestation for the image's digest, saved at the fetch, verifies offline: Rekor's inclusion proof, signed checkpoint and entry timestamp against Sigstore's trusted root pinned in the watcher, the Fulcio certificate chain at the logged time, the signature, a GitHub-hosted runner in the source repository a reviewed table names for the image (`watcher/profiles/provenance.json`), and the SLSA subject equal to the digest. The detail names each image's workflow, ref and commit, or why it has none. `pass` when every such image has one, otherwise `unknown`; other images are upstream and not asked. |
| 7 Runtime changes | `launcher_log_bound`* | The launcher's action log recomputes to its hash, carries our nonce and is quoted by the same machine. The verdict records the workload the log leaves running (below). It warns, naming both images, when the compose-manager the log last started is not the image the measured compose pins. |
| | `launcher_log_continuous` | On the same boot, the log still holds, in order and unchanged, every action of the machine's log in the host's current entry's released evidence; each missing action is named by what explains it. One older than the launcher's seven days of retention, whose service was started again or stopped, aged out and passes; the lost start of a service the earlier log still ran warns, since the workload is read from the log; a start of a whole file counts as running only while one of its services, read from the saved copy of the file, was not started again since; an action changed in place or written among the earlier ones fails, as retention explains neither. The same boot means that RTMR3 still passes through its earlier value when the events taken with the quote are replayed, since a program on the machine may measure further events; otherwise it is a new boot and a new log. More than seven days between the two logs warns, as an action could have been written and dropped in between. Without that evidence the check is `unknown`. |
| | `launcher_settings` | On a model machine: the names the host sets at deployment (`allowed_envs`) are measured by name only, and the host can change their values. Each one given a non-empty default (`${NAME:-default}`) in a service that can start containers (the Docker socket or privileged) warns, named with its default and the service, since it can change what is started without a new compose hash; the other names read there are listed without effect. It warns at most and is not required. |
| 8 GPUs | `gpu`* | NVIDIA's attestation service affirms every declared GPU with our nonce; its tokens are verified locally against pinned NVIDIA keys and each GPU's claims are read. |
| | `nvswitch` | No NVSwitches are declared. Declared switches without switch evidence warn: in protected PCIe mode NVIDIA attests the switches too. |
| 9 Key release | — | Not judged. Each verdict records the key service the machine measured and the one the compose pins, if any. |

\* Required: a verdict can only be `affirming` if each required check is present once and passes.

### The workload

NEAR's measured compose starts a launcher, which then deploys the model services from files in a public
repository at runtime. A new deployment changes neither the compose nor the TLS key, so the machine keeps its
identity and the gate keeps passing it. Each verdict therefore records, per machine, the workload its launcher
log leaves running: the compose-manager image last started and, for each service started and not stopped
since, its deployment file, that file's SHA-256, and the tag and commit it came from. A service started
again belongs to the last file that started it. The launcher deploys with `--remove-orphans`, which removes
the services of the deploy's compose project that its file does not define, so a deploy of a whole file
replaces every earlier service of that file. The log does not name the project (one shared project unless
NEAR's control plane names one per deploy), so a service started before a later deploy of another file stays
listed, marked as one that may have been removed; the checks still count it.

The quote binds the log as served at each fetch, not its history: a log that sheds earlier actions still
recomputes to its hash, and a service whose only start was shed reads as not running while it serves. Each
entry's evidence keeps the log as it stood, so `draft` and `drift` read the current entry's evidence release
from GitHub, check it against its `SHA256SUMS`, use each earlier log only if its own quote checks out, and
compare: on the same boot, the new log must hold the earlier one in order, less what aged out of the
launcher's retention (`launcher_log_continuous`). Where the evidence saved a deployment file, a start of the
whole file is read as the services the copy defines, as the deployment checks read it; the recorded workload,
`watcher models` and `drift` still list it as `*`.

A program that can get a quote over report data of its choosing can make the machine vouch for a key it
holds, so which services can reach the quote matters as much as what booted. At fetch time the watcher
downloads each deployment file the log names from the repository the measured compose names
(`GITHUB_REPO`), at the commit the log names, from `raw.githubusercontent.com`, and keeps it in the bundle
only when its SHA-256 is the one the log records. It also asks GitHub's API (`api.github.com`, keyless), once
per commit, whether each file's commit is on that repository's default branch, and keeps the answer with the
file, so a later check reads it offline. For each image of NEAR's whose source repository the reviewed table
names, it asks the same API once per digest for the image's build attestations, unless the output directory's
earlier evidence holds GitHub's answer, and keeps the answer in the bundle for `image_provenance`. `quote_access` replays the log with each file's services,
so a service stopped by name after its whole file was started no longer counts. A running service can get
quotes when it mounts the dstack agent's socket (`/var/run/dstack.sock`, `/var/run/tappd.sock`) or a
directory above it, maps the TDX guest device, or runs privileged; and through another one that can, when
it mounts a host path that one mounts, as with a socket relay, or that one's volumes. The check sees the
access the files grant, not what a service does with it.

`watcher drift` fetches each unexpired verdict's host again, except ended hosts, and compares every machine
it reaches with the machine of the same instance in the verdict, the gateway machine included. A service now running from another file or another file content,
another compose-manager image, another compose, OS image or boot measurement (MRTD, RTMR0–3) is a change,
as is an attested TLS key other than the one the verdict recorded, which the gate refuses, and the command fails: the verdict no longer describes what serves requests, and a new review is due. It
says what each change amounts to, for example "new kernel", or "restarted" when only RTMR3 moved. For a service now running from another file or content, it fetches the
deployment files the log names and compares the service's resolved definition with the reviewed one:
"restarted, definition unchanged", or the keys that changed; the machine still counts as changed. A new tag
on the same file content is no change. A machine
that boots and runs exactly like a reviewed one but for RTMR3, which holds the instance id, is named as its
replica. Any other machine no verdict reviewed is listed, and the command fails when the gate would admit it:
the gateway's instances share one TLS key, so a gateway redeployed on new instances still passes the gate. A
direct machine with a TLS key of its own does not, and is only listed. The public check's `review` job runs it
from GitHub's runners, whose addresses are known: a change it finds is real, but "unchanged" from there is not
proof, since a provider could answer those addresses differently. Each signing session runs it again from
elsewhere. The gate itself does not yet compare workloads per request.
`watcher at` replays a saved bundle's launcher log, offline, up to a moment or between two: what ran then
and which actions changed it, within the days the log keeps.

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
  its detail says how many of the answers within 24 hours listed it ("by 2 of 2 answers"). `model_requested`* passes when the candidate names the
  requested model. A machine listed more than once in one answer gets one review: its listings must agree on
  every fact (signed measurements, keys, compose, workload), or the answer is refused; where only their checks
  differ, each check keeps its worst result and gives the others, and the route's `candidates` check warns.
- **Each gateway replica.** The gateway runs as several machines of one app, and successive answers often
  come from different ones. `gateway_replicas` reviews the gateway machine of every answer within 24 hours
  as the newest one is reviewed and names each with the number of answers it gave: it passes when all give the same review, warns when one
  differs (its compose, OS image, TLS key or a check), and fails when one fails on its own, which then
  lowers the route as if that replica had answered last.
- **The route** is at most `warning`, whatever the machines' results (`forwarding_observable`): a client
  cannot see which machine the gateway forwards a request to, nor check that the candidates are every
  machine it may forward to. On 19 November 2026, for example, the gateway's answers stopped listing a
  machine that still served the same model on NEAR's long-context host; whether the gateway still
  forwarded to it, no client could tell. A request `watcher ask` encrypts to one instance's own key
  (below) is the exception: only that instance can read it or sign its answer, and `ask` says so beneath
  the verdict; the route's status stays, since it holds for every other client. The route's status is otherwise the worst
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
| E. Who can read the prompt | the model machine | the gateway too, unless the client [encrypts end to end](https://docs.near.ai/cloud/guides/e2ee-chat-completions.md) to a model key | `watcher ask` always encrypts through the gateway, with version 4, to one reviewed instance's own key (below) |
| F. Who wrote the answer | a [response signature](https://docs.near.ai/cloud/verification/cloud-api/response-signatures.md) by the model's key, which several machines hold in NEAR's default mode, or by one instance's own key in its ephemeral mode | a model signature, or the gateway's when it changed the bytes it relays, which binds to the gateway only | through the gateway, `watcher ask` checks the Ed25519 signature over the exact request and response bytes and the model named; an answer, streamed or not, must be signed by the instance's own key it was encrypted to (with `--shared-key`, by the shared key, and a stream is shown with the signature it carries); the gateway's own key is not in the verdict |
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
- **Corrections:** every mistake in an entry, even one of wording only, is corrected by a new signed entry
  that names the one it corrects; the original stays in the feed. The correcting entry reviews the same
  evidence again with a release that has the fix, and keeps the original's expiry. Its reason states what
  the entry said, what is true, whether any result or status changes, and what caused the mistake. A
  verdict found too favourable is first taken back, the same day, by an entry with status `none`.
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
`watcher ask` take the host by name (`--host`), such as the gateway route of GLM 5.3 Flash,
`cloud-api.near.ai/z-ai/glm-5.3-flash`. `watcher ask` then sends the request only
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
size.

By default the request goes to one reviewed instance's own key, in NEAR's ephemeral key mode. `watcher ask`
asks the reviewed gateway machine, on the pinned connection, for the model's instances with a fresh nonce,
and takes the first one that the verdict reviewed and accepts, whose quote verifies against the Intel
collateral in the current entry's evidence release at the time of asking, whose compose, OS image, MRTD and
RTMR0–3 are those the verdict recorded for it, whose quote binds its key, the model and the nonce in NEAR's
ephemeral layout, and which carries no `dstack_attestation`. The request names that key and
`X-Key-Mode: ephemeral`, so the gateway routes it to that instance only, and the answer, streamed or not,
must carry that key's `provider_tee` signature. Intel is not contacted: the evidence release is read from
GitHub once per entry, kept and checked against its `SHA256SUMS`, and its collateral, signed by Intel, is the
one the verdict was drafted on, so a revocation after the review shows only at the next review. The key
lives in one serving process and changes when it restarts; NEAR's measured code, not the quote, says the
key is kept only there. With `--shared-key`, `ask` encrypts to the model key every instance shares instead:
then machines of the model that the verdict did not review may hold it too, and the answer does not show
which machine wrote it.

## What a verdict does not say

- That the hardware resists physical or side-channel attacks. Attestation trusts the CPU and GPU vendors'
  keys and their patch ratings.
- That the containers' code is free of flaws. A machine can run exactly the reviewed software and still be
  exploited through a flaw in it: attestation shows which code runs, not that it is safe.
- That the workload is still the one reviewed. A redeployment keeps the machine's identity, or
  for the gateway its TLS key on new instances; `watcher drift` detects either afterwards (above), the gate
  does not. Until the next entry, a gateway verdict can describe a release its provider has replaced.
- That the recorded workload is complete. It is what the provider's launcher log leaves running, a record
  the provider keeps: the verdict binds the log as served at the fetch, but cannot show that every action
  was written to it or kept.
- That an image's code is what its source repository shows. A build attestation names the workflow, ref and
  commit that built the image on GitHub's runners; the build is not repeated, and the commit's code is not
  read.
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
