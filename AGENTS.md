# For coding agents

What this repository claims, where each claim is implemented, and the command or test that shows it.
[METHOD.md](METHOD.md) is the specification; where it and the code differ, the code decides and the page is
corrected. [README.md](README.md) has every command with what it prints. The project is Countersign;
`sealed-review` names its repository, its NEAR accounts (`sealed-review-feed.testnet`), the watcher's user
agent and the policy id in each entry, which the locked contract and the signed entries keep.

## Layout

| Path | What it is |
| --- | --- |
| `watcher/` | The command-line watcher (Rust, the workspace's only member): fetch, check, diff, draft, correct, retire, end, seal, verify, mirror, drift, gate, ask, gateway |
| `mirror/` | The NEAR testnet contract (its own crate, `near-sdk`, toolchain pinned in `mirror/rust-toolchain.toml`) |
| `compare/` | NEAR's own Rust SDK run on the same evidence as the watcher (its own crate) |
| `feed/` | The signed entries `000001.jwt`, `000002.jwt`, … |
| `feed-public-{a,b}.pem` | The feed's two P-256 public keys |
| `feed-attestation-*.pem` | Each YubiKey's attestation of its key, and the certificate that signed it |
| `.github/workflows/check.yml` | The daily public check of the feed and its mirror |

## What each command needs

| Needs | Commands |
| --- | --- |
| crates.io, once | `cargo build --release -p watcher` |
| Nothing | `cargo test -p watcher`; `watcher verify`; `watcher check` and `watcher diff` on a saved bundle, and `watcher gateway check` on saved answers, once `watcher image` or `watcher gateway image` has cached the OS images |
| Read-only NEAR testnet RPC (`test.rpc.fastnear.com`, `archival-rpc.testnet.near.org`) | `watcher mirror`, `watcher gate` |
| NEAR AI's endpoints, Intel PCS, NVIDIA's attestation service and GitHub; no key | `watcher fetch`, `watcher image`, `watcher gateway fetch`, `watcher gateway image` |
| NEAR AI's endpoints only; no key | `watcher drift` |
| rustup (toolchain download) | `cd mirror && cargo test` |
| Docker | `cd mirror && cargo near build reproducible-wasm` |
| A NEAR AI API key in `NEARAI_API_KEY` | `watcher ask` |
| The author's YubiKey and relay account; not needed to review | signing a draft, and the `near` command that appends an entry |

`watcher gateway fetch --model <model id>` reviews another model NEAR AI serves in a TEE; it defaults to GLM
5.3 Flash, the only model this repository's feed covers, and keeps each answer for 24 hours in its `--out`
directory. `watcher fetch --host <model host>` reviews a direct endpoint; it has no default, since NEAR's
direct endpoints end on 18 December 2026. `watcher gate` and `watcher ask` default to the gateway route
`cloud-api.near.ai/z-ai/glm-5.3-flash`.

`watcher draft`, `gateway draft`, `correct`, `retire` and `end` write an unsigned draft into `feed/`;
reviewing does not need them.

## Exit status

- `verify`: 0 with the current verdict per host as JSON; non-zero if any entry fails to verify.
- `mirror`: 0 when the report says `"ok": true`; non-zero when the providers disagree, the contract has
  access keys, holds other keys, or is not in sync with `feed/`.
- `gate`: 0 with the machines a request may go to; 1 with `refused: …` and every reason when the current
  verdict does not pass, for example a `warning` without `--accept warning`, an expired verdict, or a host
  whose last entry ended it. A refusal is the gate working.
- `drift`: 0 with each machine reached per unexpired verdict of a host that has not ended (JSON on stdout
  when redirected or with `--json`); non-zero when a reviewed machine runs another workload or boots
  another compose, OS image or measurement than its verdict recorded, or a fetch fails. Machines no verdict
  covers are listed, not failed.
- `check`: 0 with the review as JSON, whatever the tier. Without the OS image in the cache, `os_image` and
  `measurements` are `unknown`, so the tier is `none`; run `watcher image <bundle>` first.

## Claims, code and evidence

| Claim | Code | Shown by |
| --- | --- | --- |
| A verdict is fail-closed: any fail is `contraindicated`; a required check missing, duplicated or unknown gives `none`; any warn gives `warning` | `watcher/src/verdict.rs` (`tier`) | tests `one_fail_contraindicates`, `missing_required_is_none`, `duplicated_required_is_none`, `unknown_required_is_none`, `warn_lowers_to_warning` |
| The TDX quote is verified with collateral fetched from Intel at fetch time, compared with Intel's early stream and a second source | `watcher/src/quote.rs` | checks `quote_signature`, `tcb_status`, `collateral_early`, `collateral_second_opinion` in `watcher check` |
| MRTD and RTMR0–2 are recomputed from the published OS image, fetched and checked against its declared hash | `watcher/src/image.rs`, `watcher/src/measure.rs` | checks `os_image`, `measurements` |
| The event log replays to all four RTMRs, and every application event recomputes | `watcher/src/events.rs` | checks `rtmr_replay`, `rtmr3_events` |
| No debug or unexpected TD attribute; CPU features match the image's record | `watcher/src/attributes.rs` | checks `td_attributes`, `xfam` |
| The quote binds our nonce, the signing key and the TLS key of the connection that returned the report; MRCONFIGID carries the compose hash | `watcher/src/binding.rs`, `watcher/src/fetch.rs` | checks `nonce_fresh`, `signer_bound`, `tls_bound`, `config_measured` |
| An offered OHTTP key is signed by the bound key | `watcher/src/ohttp.rs` | check `ohttp_key_bound` |
| The launcher's action log recomputes, carries our nonce and is quoted by the same machine | `watcher/src/launcher.rs` | check `launcher_log_bound` |
| Each verdict records the workload the launcher log leaves running and the machine's boot values, and a later change on a reviewed machine, the gateway machine included, is reported with what it means | `watcher/src/launcher.rs` (`workload`, `changes`), `watcher/src/drift.rs` | tests `the_log_replays_to_what_runs`, `a_service_belongs_to_the_last_file_that_started_it`, `changes_name_each_moved_service_but_not_a_new_tag`, `each_machine_is_matched_by_instance`, `a_verdict_records_each_machines_workload`, `a_new_compose_with_the_same_workload_is_a_change`, `a_reboot_is_a_change_even_without_a_launcher`, `a_new_os_image_explains_its_measurements`, `another_instance_booted_alike_is_a_replica`, `the_gateway_machine_is_compared_too`; `watcher drift` |
| NVIDIA's tokens are verified locally against pinned NVIDIA keys, and every declared GPU is affirmed with our nonce | `watcher/src/gpu.rs` | checks `gpu`, `nvswitch` (`no_gpus` for the gateway machine) |
| The model named is one NEAR's registry lists for the host | `watcher/src/registry.rs` | check `model_registered` |
| The gateway route is at most `warning`; each candidate must be listed alike by answers at least 2 hours apart within 24 hours, and warns when seen once; the gateway's compose pins every image | `watcher/src/gateway.rs`, `watcher/src/compose.rs` | checks `forwarding_observable`, `listed_repeatedly`, `model_requested`, `compose_pinned`; tests `route_is_at_most_warning`, `a_machine_listed_hours_apart_with_the_same_review_passes`, `a_machine_seen_once_or_too_briefly_warns`, `a_listing_with_another_review_or_key_does_not_count`, `answers_stay_24_hours_in_their_directory`, `a_gateway_entry_pins_only_the_gateway` |
| A host that stops serving gets a signed last entry; the gate refuses it, naming its successor, and the daily check and `drift` leave it out | `watcher/src/feed.rs` (`end`), `watcher/src/gate.rs` | tests `an_ended_host_keeps_a_signed_last_entry`, `an_end_needs_a_verdict_to_end_and_stays_as_signed`, `an_ended_host_is_refused_with_its_successor` |
| Entries are ES256 EARs, low-S, hash-chained, signed by one of two keys, with retirement, expiry and corrections | `watcher/src/feed.rs` | tests `entries_chain_and_verify`, `a_changed_entry_fails`, `a_removed_entry_breaks_the_chain`, `another_key_is_refused`, `signatures_are_low_s`, `a_retired_key_is_refused`, `a_key_cannot_retire_itself_or_a_stranger`, `old_evidence_is_refused`, `an_old_gateway_answer_is_refused`, `a_stale_draft_is_refused`, `a_correction_replaces_the_status` |
| A sweep waits out a rate limit as asked, within bounds, and keeps going until the machines a saved `drift` reached are seen again | `watcher/src/fetch.rs` | tests `retry_after_seconds_are_capped`, `retry_after_date_or_missing_waits_the_default`, `an_expected_machine_keeps_the_sweep_going`, `an_expected_machine_not_reached_stops_at_max` |
| The contract checks the signature, the key and the chain of every entry itself | `mirror/src/lib.rs` | tests `a_changed_entry_is_refused`, `a_high_s_signature_is_refused`, `a_gap_is_refused`, `a_replayed_entry_is_refused`, `a_retired_key_is_refused`, `watcher_entries_are_accepted` |
| The mirror is read from two providers at one block, and is locked, holds the feed's keys and matches `feed/` | `watcher/src/mirror.rs` | `watcher mirror` fields `agree`, `locked`, `same_keys`, `standing`; test `feed_against_mirror` |
| Other contracts and apps can read each host's current verdict from the mirror | `mirror/src/lib.rs` | views `hosts`, `latest(host)`; tests `entries_chain`, `a_correction_replaces_the_status` |
| The deployed contract is this source | `mirror/Cargo.toml` (reproducible build) | README step 6: the build's checksum equals the deployed `code_hash` |
| The gate checks the server's TLS key during the handshake, so an unreviewed machine receives no request byte | `watcher/src/gate.rs` | tests `nothing_is_sent_to_an_unreviewed_machine`, `a_reviewed_machine_is_asked`, `a_warning_passes_only_when_accepted`, `every_reason_is_given`, `a_passed_warning_carries_its_reasons` |
| Through the gateway, the prompt is encrypted end to end to a reviewed model key and an answer that does not decrypt is refused | `watcher/src/e2ee.rs` | tests `a_request_matches_the_reference`, `an_answer_from_the_reference_opens`, `a_changed_or_plain_answer_is_refused`, `a_bad_model_key_is_refused` |
| Each feed key was generated on its own YubiKey, which needs a PIN and a touch to sign | `feed-attestation-*.pem` | README step 3: `openssl verify` against Yubico's root, and the policy bytes `0302` |
| The evidence behind each entry is published | GitHub release `feed-<seq>` | README step 3b: the nonces and fetch times in the entry are found in the bundles |
| The feed, the mirror and each reviewed machine's workload are checked in public every day | `.github/workflows/check.yml` | the repository's Actions tab |
| What the watcher adds to NEAR's own verifier | `compare/src/main.rs` | README step 7 |

## Not claimed

The limits are in [METHOD.md](METHOD.md#what-a-verdict-does-not-say). In short: who built each container
image is not checked; key release is not judged; response signatures are not checked; a verdict covers only
the machines reached in the last 24 hours; and through the gateway no client can see which machine serves
a request.
