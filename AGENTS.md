# For coding agents

What this repository claims, where each claim is implemented, and the command or test that shows it.
[METHOD.md](METHOD.md) is the specification; where it and the code differ, the code decides and the page is
corrected. [README.md](README.md) has every command with what it prints. The project is Countersign;
`sealed-review` names its repository, its NEAR accounts (`sealed-review-feed.testnet`), the watcher's user
agent and the policy id in each entry, which the locked contract and the signed entries keep. The feed
reviews NEAR AI, the first provider it covers; Countersign is not affiliated with or endorsed by it.

## Layout

| Path | What it is |
| --- | --- |
| `watcher/` | The command-line watcher (Rust, the workspace's only member): fetch, check, diff, draft, correct, retire, end, seal, verify, mirror, drift, gate, ask, gateway |
| `mirror/` | The NEAR testnet contract (its own crate, `near-sdk`, toolchain pinned in `mirror/rust-toolchain.toml`) |
| `compare/` | NEAR's own Rust SDK run on the same evidence as the watcher (its own crate) |
| `feed/` | The signed entries `000001.jwt`, `000002.jwt`, … |
| `feed-public-{a,b}.pem` | The feed's two P-256 public keys |
| `feed-attestation-*.pem` | Each YubiKey's attestation of its key, and the certificate that signed it |
| `.github/workflows/check.yml` | The public check, whenever the feed changes and scheduled four times a day (best-effort on GitHub, usually about once a day): the `feed` job (entries and mirror), the `released` job (the builds of `0.1.0`, `0.1.1`, `0.2.0`, `0.3.0` and `0.3.1` verify the feed) and the `review` job (expiry and drift) |

## What each command needs

| Needs | Commands |
| --- | --- |
| crates.io, once | `cargo build --release -p watcher` |
| Nothing | `cargo test -p watcher`; `watcher verify`; `watcher at` on a saved bundle; `watcher check` and `watcher diff` on a saved bundle, and `watcher gateway check` on saved answers, once `watcher image` or `watcher gateway image` has cached the OS images |
| Read-only NEAR testnet RPC (`test.rpc.fastnear.com`, `testnet-rpc.intea.rs`, `api.zan.top/near-testnet`, or the hosts `--rpc` names) | `watcher mirror`, `watcher gate`, `watcher ask` |
| NEAR AI's endpoints, Intel PCS, NVIDIA's attestation service and GitHub (`api.github.com` once per running commit and once per new image digest, 60 keyless requests an hour); no key | `watcher fetch`, `watcher image`, `watcher gateway fetch`, `watcher gateway image` |
| NEAR AI's endpoints, the current entries' GitHub releases and the running deployment files (`raw.githubusercontent.com`); no key | `watcher drift` |
| The feed's GitHub releases (the current entry's evidence), besides what each draft reads offline | `watcher draft`, `watcher gateway draft` |
| rustup (toolchain download) | `cd mirror && cargo test` |
| Docker | `cd mirror && cargo near build reproducible-wasm` |
| A NEAR AI API key in `NEARAI_API_KEY`, and the current entry's GitHub release (its evidence, once per entry) | `watcher ask` |
| The author's YubiKey and relay account; not needed to review | signing a draft, and the `near` command that appends an entry |

`watcher gateway fetch --model <model id>` reviews a model NEAR AI serves in a TEE (`watcher models` lists
them); GLM 5.3 Flash, `z-ai/glm-5.3-flash`, is the only model this repository's feed covers. It keeps each
answer for 24 hours in its `--out` directory. `watcher fetch --host <model host>` reviews a direct endpoint;
NEAR announced the end of its direct endpoints for 18 December 2026. `watcher gate` and `watcher ask` need `--host`: the gateway
route is `cloud-api.near.ai/z-ai/glm-5.3-flash`.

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
  another compose, OS image or measurement than its verdict recorded, when it reaches a
  machine no verdict covers that the gate would admit (`admitted`: a redeployed gateway), or a fetch fails.
  Other machines no verdict covers are listed, not failed.
- `check`: 0 with the review as JSON, whatever the tier. Without the OS image in the cache, `os_image` and
  `measurements` are `unknown`, so the tier is `none`; run `watcher image <bundle>` first.

## Claims, code and evidence

| Claim | Code | Shown by |
| --- | --- | --- |
| A verdict is fail-closed: any fail is `contraindicated`; a required check missing, duplicated or unknown gives `none`; any warn gives `warning` | `watcher/src/verdict.rs` (`tier`) | tests `one_fail_contraindicates`, `missing_required_is_none`, `duplicated_required_is_none`, `unknown_required_is_none`, `warn_lowers_to_warning` |
| The TDX quote is verified with collateral fetched from Intel at fetch time, compared with Intel's early stream and a second source | `watcher/src/quote.rs` | checks `quote_signature`, `tcb_status`, `collateral_early`, `collateral_second_opinion` in `watcher check`; a report with `dstack_attestation` leaves them unknown (`report.rs`, `review.rs`), its reason naming what dstack's envelope states, unverified (`envelope.rs`, fixture `tests/fixtures/snp/envelope.hex`) |
| MRTD and RTMR0–2 are recomputed from the published OS image, fetched and checked against its declared hash | `watcher/src/image.rs`, `watcher/src/measure.rs` | checks `os_image`, `measurements` |
| The event log replays to all four RTMRs, every application event recomputes, and the report's ids are the ones its events measure | `watcher/src/events.rs` | checks `rtmr_replay`, `rtmr3_events`; tests `each_report_id_must_be_the_one_its_event_measures`, `a_boot_field_added_after_the_boot_or_repeated_fails_rtmr3_events` |
| No debug or unexpected TD attribute; CPU features match the image's record | `watcher/src/attributes.rs`, records in `watcher/profiles/xfam.json` | checks `td_attributes`, `xfam` |
| The quote binds our nonce, the signing key and the TLS key of the connection that returned the report; MRCONFIGID carries the compose hash | `watcher/src/binding.rs`, `watcher/src/fetch.rs` | checks `nonce_fresh`, `signer_bound`, `tls_bound`, `config_measured` |
| An offered OHTTP key is signed by the bound key | `watcher/src/ohttp.rs` | check `ohttp_key_bound` |
| The launcher's action log recomputes, carries our nonce and is quoted by the same machine | `watcher/src/launcher.rs` | check `launcher_log_bound` |
| A name the host sets unmeasured at deployment that a service able to start containers reads with a default is named | `watcher/src/compose.rs` (`settings`) | check `launcher_settings`; tests `settings_with_a_default_reaching_the_launcher_warn_and_the_rest_are_listed`, `defaults_outside_a_service_that_starts_containers_and_escaped_references_pass` |
| A running service outside NEAR's images that can get the machine's quotes, directly or through another service, is named; its deployment files are fetched at the logged commit and kept only when their SHA-256 is the log's | `watcher/src/deploy.rs` | check `quote_access`; tests `a_relayed_socket_names_the_service_behind_it_and_the_relay`, `services_stopped_by_name_after_their_whole_file_started_are_gone`, `a_missing_or_altered_copy_or_service_is_unknown` |
| The running services' deployment files pin each image by digest, keep GPUs on models' paths and pin each engine's weights, tokenizer and template; each service was started from a commit on the default branch, as GitHub answered at the fetch (by a release tag or a commit without its answer); what doesn't is named | `watcher/src/deploy.rs` (`file_checks`) | checks `deployment_images`, `deployment_gpus`, `deployment_weights`, `deployment_source`; tests `pinned_files_with_gpus_only_on_model_paths_pass`, `a_tag_a_variable_model_and_a_gpu_outside_a_path_warn_and_are_named`, `a_model_named_without_a_revision_is_not_pinned`, `a_tokenizer_and_template_are_pinned_by_a_snapshot_the_compose_or_a_digest`, `a_service_started_by_another_tag_or_none_warns_and_is_named`, `a_commit_github_puts_off_the_default_branch_warns_and_one_on_it_passes`, `without_a_log_or_deployment_files_the_file_checks_are_unknown` |
| No running service mounts the Docker socket, only the proxy mounts the dstack socket, and health checks probe only local state; what doesn't is named | `watcher/src/deploy.rs` (`file_checks`) | checks `deployment_sockets`, `deployment_health`; tests `sockets_and_health_checks_beyond_local_probes_warn_and_are_named`, `local_probes_and_redirections_are_not_findings`, `pinned_files_with_gpus_only_on_model_paths_pass` |
| An engine on a model's path that does not turn prefix caching off, a service that runs its model repository's code, weights in PyTorch's bin format and vLLM's development or profiler endpoints are named | `watcher/src/deploy.rs` (`file_checks`) | check `deployment_reach`; tests `shared_caches_remote_code_bin_weights_and_development_endpoints_warn_and_are_named`, `pinned_files_with_gpus_only_on_model_paths_pass` |
| Each NEAR image's build attestation, saved at the fetch, verifies offline against Sigstore's pinned trusted root, from the source repository a reviewed table names, and names the workflow, ref and commit; informational, never a warning | `watcher/src/provenance.rs`, `watcher/profiles/provenance.json`, `watcher/profiles/sigstore.json` | check `image_provenance`; tests `every_saved_attestation_verifies_from_its_reviewed_repository`, `a_changed_byte_anywhere_refuses_the_attestation`, `image_provenance_passes_when_every_provider_image_names_its_build`, `image_provenance_is_unknown_and_never_warns_without_a_verified_build`; `watcher provenance` |
| Each verdict records the workload the launcher log leaves running (a whole-file deploy replacing its file's earlier services, a service another file's later deploy may have removed marked) and the machine's boot values, and a later change on a reviewed machine, the gateway machine included, is reported with what it means, a service started again with the same definition told apart from a changed one | `watcher/src/launcher.rs` (`workload`, `changes`), `watcher/src/drift.rs`, `watcher/src/deploy.rs` (`moved`) | tests `the_log_replays_to_what_runs`, `a_service_belongs_to_the_last_file_that_started_it`, `a_whole_file_deploy_replaces_its_files_entries_and_marks_what_another_may_have_removed`, `changes_name_each_moved_service_but_not_a_new_tag`, `each_machine_is_matched_by_instance`, `a_verdict_records_each_machines_workload`, `a_new_compose_with_the_same_workload_is_a_change`, `a_reboot_is_a_change_even_without_a_launcher`, `a_new_os_image_explains_its_measurements`, `another_instance_booted_alike_is_a_replica`, `the_gateway_machine_is_compared_too`, `another_tls_key_on_the_same_instance_is_a_change`, `a_restart_with_the_same_definition_is_told_apart_from_a_change`; `watcher drift` |
| A saved bundle's launcher log replays to what ran at a moment, or to the actions and changes between two, in UTC; before the log's first action nothing is claimed | `watcher/src/moment.rs` | tests `moments_are_utc_times_padded_to_compare_as_text`, `a_log_replays_up_to_a_moment_and_between_two`; `watcher at` |
| On the same boot, a launcher log must still hold every action of its log in the current entry's evidence: an action past the launcher's seven days of retention whose service no longer rests on it ages out and passes, the lost start of a running service warns, a changed or inserted action fails, each named; an event measured after the boot is no new boot, a new boot starts a new log; more than seven days between the two logs warns | `watcher/src/history.rs` | tests `a_log_that_only_grew_passes`, `a_lost_start_of_a_running_service_warns_and_is_named_however_old`, `retention_explains_only_actions_older_than_seven_days`, `a_start_superseded_by_a_later_one_ages_out`, `a_whole_file_start_whose_services_all_started_again_ages_out_once_its_copy_is_read`, `a_changed_action_fails_and_is_named`, `an_action_written_among_the_earlier_ones_fails_even_beside_an_aged_one`, `a_reboot_starts_a_new_log_and_is_reported`, `an_event_measured_after_the_boot_is_no_new_boot`, `gpu03s_new_events_between_entries_33_and_37_are_no_new_boot`, `more_than_the_retention_between_two_logs_warns_and_hides_no_failure`, `a_log_that_only_aged_out_is_no_change_but_a_lost_running_start_is`, `without_the_earlier_evidence_the_check_is_unknown`, `an_archive_must_match_its_checksum_line`; check `launcher_log_continuous` |
| NVIDIA's tokens are verified locally against pinned NVIDIA keys, and every declared GPU is affirmed with our nonce | `watcher/src/gpu.rs` | checks `gpu`, `nvswitch` (`no_gpus` for the gateway machine) |
| The model named is one NEAR's registry lists for the host | `watcher/src/registry.rs` | check `model_registered` |
| The gateway route is at most `warning`; each candidate must be listed alike by answers at least 2 hours apart within 24 hours, and warns when seen once; the gateway's compose pins every image | `watcher/src/gateway.rs`, `watcher/src/compose.rs` | checks `forwarding_observable`, `listed_repeatedly`, `model_requested`, `compose_pinned`; tests `route_is_at_most_warning`, `a_machine_listed_hours_apart_with_the_same_review_passes`, `a_machine_seen_once_or_too_briefly_warns`, `a_listing_with_another_review_or_key_does_not_count`, `answers_stay_24_hours_in_their_directory`, `a_gateway_entry_pins_only_the_gateway` |
| A host that stops serving gets a signed last entry; the gate refuses it, naming its successor, and the public check and `drift` leave it out | `watcher/src/feed.rs` (`end`), `watcher/src/gate.rs` | tests `an_ended_host_keeps_a_signed_last_entry`, `an_end_needs_a_verdict_to_end_and_stays_as_signed`, `an_ended_host_is_refused_with_its_successor` |
| Entries are ES256 EARs, low-S, hash-chained, signed by one of two keys, with retirement, expiry and corrections | `watcher/src/feed.rs` | tests `entries_chain_and_verify`, `a_changed_entry_fails`, `a_removed_entry_breaks_the_chain`, `another_key_is_refused`, `signatures_are_low_s`, `a_retired_key_is_refused`, `a_key_cannot_retire_itself_or_a_stranger`, `old_evidence_is_refused`, `an_old_gateway_answer_is_refused`, `a_stale_draft_is_refused`, `a_correction_replaces_the_status` |
| Each entry names the method it follows; a new method is announced in an entry at least 7 days before it applies, from then every entry must follow it, and a gate refuses a verdict of a method its build does not know | `watcher/src/feed.rs` (`check_method`, `announce`), `watcher/src/gate.rs` | tests `every_entry_names_its_method_and_older_ones_read_as_method_1`, `a_method_is_announced_at_least_seven_days_ahead`, `from_the_announced_time_every_entry_follows_the_new_method`, `a_correction_does_not_repeat_an_announcement`, `a_verdict_of_a_method_this_build_does_not_know_is_refused` |
| A sweep waits out a rate limit as asked, within bounds, and keeps going until the machines a saved `drift` reached are seen again | `watcher/src/fetch.rs` | tests `retry_after_seconds_are_capped`, `retry_after_date_or_missing_waits_the_default`, `an_expected_machine_keeps_the_sweep_going`, `an_expected_machine_not_reached_stops_at_max` |
| The contract checks the signature, the key and the chain of every entry itself | `mirror/src/lib.rs` | tests `a_changed_entry_is_refused`, `a_high_s_signature_is_refused`, `a_gap_is_refused`, `a_replayed_entry_is_refused`, `a_retired_key_is_refused`, `watcher_entries_are_accepted` |
| The mirror is read at one block from several providers, at least two answering and all alike, and is locked, holds the feed's keys and matches `feed/` | `watcher/src/mirror.rs` | `watcher mirror` fields `agree`, `locked`, `same_keys`, `standing`; tests `feed_against_mirror`, `two_answers_alike_are_needed_and_none_may_differ`, `rpc_replaces_the_providers` |
| Other contracts and apps can read each host's current verdict from the mirror | `mirror/src/lib.rs` | views `hosts`, `latest(host)`; tests `entries_chain`, `a_correction_replaces_the_status` |
| The deployed contract is this source | `mirror/Cargo.toml` (reproducible build) | README step 6: the build's checksum equals the deployed `code_hash` |
| The gate checks the server's TLS key during the handshake, so an unreviewed machine receives no request byte | `watcher/src/gate.rs` | tests `nothing_is_sent_to_an_unreviewed_machine`, `a_reviewed_machine_is_asked`, `a_warning_passes_only_when_accepted`, `every_reason_is_given`, `a_passed_warning_carries_its_reasons` |
| Through the gateway, the request is encrypted end to end with NEAR's encryption version 4 to a reviewed model key, every request says version 4 with no fallback, and an answer or stream that does not authenticate for this request, or a stream without its authenticated end, is refused | `watcher/src/e2ee.rs`, `watcher/src/gate.rs` | tests `padding_matches_the_vectors`, `near_requests_open_with_our_framing`, `our_requests_open_on_the_model_side`, `near_answers_open`, `unauthenticated_or_incomplete_answers_are_refused`, `every_request_says_version_4`, `bad_keys_are_refused`, `a_stream_is_read_up_to_done` (NEAR's shared vectors, `watcher/tests/fixtures/e2ee-v4.json`) |
| Through the gateway, `watcher ask` encrypts to one reviewed instance's own key: its quote verified against the Intel collateral in the current entry's evidence, booted as the verdict recorded, binding the key, the model and a fresh nonce; any other instance, a `dstack_attestation` or a default-mode report is refused, and the answer must be signed by that key | `watcher/src/instance.rs`, `watcher/src/gate.rs`, `watcher/src/e2ee.rs` | tests `each_reviewed_instance_s_own_key_checks_out`, `the_binding_covers_the_model_and_the_nonce`, `another_instance_s_key_is_refused`, `an_instance_the_verdict_did_not_accept_is_refused`, `a_restarted_or_unrecorded_machine_is_refused`, `collateral_past_its_validity_or_missing_is_refused`, `only_an_ephemeral_ed25519_report_without_dstack_attestation_counts`, `only_accepted_candidates_are_offered_for_their_own_keys`, `an_instance_s_own_key_is_named_as_ephemeral` (NEAR's ephemeral answer of 21 Dec 2026 and entry 52's evidence, `watcher/tests/fixtures/ephemeral/`) |
| Through the gateway, an answer is shown only with NEAR's Ed25519 signature over the exact request and response bytes and the model, by the reviewed model key it was encrypted to; a stream is shown with the signature it carries, the model's checked the same way or the gateway's named as such, and refused if it does not verify | `watcher/src/gate.rs`, `watcher/src/main.rs` | tests `a_model_signature_must_cover_these_bytes_by_the_reviewed_key`, `a_gateway_signature_is_named_as_such`, `a_signature_that_does_not_verify_or_name_its_kind_is_refused`, `a_signature_not_yet_recorded_is_asked_for_again`, `a_signature_id_is_the_answer_or_first_event`, `answers_recorded_from_near_verify_byte_for_byte` (two answers recorded from NEAR, `watcher/tests/fixtures/signed-*.json`) |
| Each feed key was generated on its own YubiKey, which needs a PIN and a touch to sign | `feed-attestation-*.pem` | README step 3: `openssl verify` against Yubico's root, and the policy bytes `0302` |
| The evidence behind each entry is published | GitHub release `feed-<seq>` | README step 3b: the nonces and fetch times in the entry are found in the bundles |
| A released bundle changed in one place is refused: another nonce, another TLS key, an edited or dropped launcher-log action | entry 39's evidence | README step 3c: each copy `contraindicated`, failing `nonce_fresh`, `tls_bound` or `launcher_log_bound` |
| The feed and the mirror are checked in public, usually about once a day, and apart from them whether a new review is due (expiry, each reviewed machine's workload) | `.github/workflows/check.yml` | the repository's Actions tab |
| What the watcher adds to NEAR's own verifier | `compare/src/main.rs` | README step 7 |

## Not claimed

The limits are in [METHOD.md](METHOD.md#what-a-verdict-does-not-say). In short: who built each container
image is not checked; key release is not judged; response signatures are checked by `watcher ask` through
the gateway only, and a gateway signature's key is not reviewed; a verdict covers only
the machines reached in the last 24 hours; and through the gateway no client can see which machine serves
a request.
