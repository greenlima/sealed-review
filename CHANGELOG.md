# Changelog

Each release of the watcher. Every feed entry names the build that drafted it in `ear_verifier_id.build`
(`sealed-review-watcher/<version>`), and is rerun with that release (README step 3b). The code judged in the
NEAR hackathon is `0.1.0`, the tag
[`submission-2026-11-14`](https://github.com/greenlima/sealed-review/tree/submission-2026-11-14).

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
