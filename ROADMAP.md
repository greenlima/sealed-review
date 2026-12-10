# Roadmap

What the next releases add, in order. Releases after 0.3.0 depend on changes NEAR has announced, so they
carry no dates; each release lists its changes in [CHANGELOG.md](CHANGELOG.md) when it ships, and every
feed entry names the release that drafted it.

## Next: encryption version 4 (NEAR's gateway accepts it since 6 December 2026)

- `watcher ask` speaks NEAR's end-to-end encryption version 4: the whole request in one authenticated
  envelope, a stream accepted only after its authenticated end, no fallback to an older version; tested
  against NEAR's vectors both ways.
- `ask` checks a non-streamed answer's signature against the model key the verdict reviewed, requires a
  model-signed answer and names the key that signed; a streamed answer is reported as signed by the
  gateway only.

## 0.3.0

- `watcher gateway check --previous` compares the gateway's compose with the previous gateway entry's
  evidence (image digests, configs, services) before a draft.
- Shorter output: `verify` as a summary with the full view behind `--full`, `append` printing the sequence
  and transaction only, `ask`'s refusal naming the open checks, `mirror` in one screen.
- The public check tells "a review is due" (expiry, drift) from "the feed is broken" (verify, mirror), and
  runs four times a day.
- The public check also builds the submitted tag and verifies the feed with it.

## 0.4.0: an enforceable verdict (when NEAR ships per-instance model keys)

- `gate` and `ask` encrypt only to the key of a machine the verdict reviewed, so a machine nobody reviewed
  cannot read the request, wherever the gateway forwards it; two machines presenting one key warn.
- The gate reads the gateway machine's report once per new connection and refuses a boot value or compose
  that differs from the verdict's.
- Recall: an entry that withdraws a reviewed file or image before the verdicts naming it expire, obeyed by
  every gate.

## 0.5.0: ahead of NEAR's releases

- Staging images reviewed before they reach production, and each production digest compared with the
  one previewed.
- `drift` compares each moved service's resolved definition, and reports "restarted, unchanged" apart from
  "changed".
- Method version 2 begins: every entry names the method it follows, and a change of method is announced in
  a signed entry before it applies.

## Later, in this order: method version 2

- The deployment files each launcher runs reviewed as checks, with tamper fixtures runnable from the
  README.
- Images and weights: every image's provenance checked offline, reproducible rebuilds, other verifiers'
  reference values compared, known vulnerabilities, and model
  weights pinned and recorded.
- Key release judged, and answer signatures checked on every route.
- Many models: the sealed models of NEAR's gateway catalog, grouped by machine, with per-machine profiles as
  data and coverage per model.
- A verdict class per entry, and our own client built reproducibly with signed provenance.
- `1.0.0`: method version 2 published, announced in an entry signed on a YubiKey, with README, METHOD.md
  and the demo updated.
