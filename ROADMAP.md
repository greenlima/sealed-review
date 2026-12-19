# Roadmap

Countersign starts with NEAR AI, the first provider its feed reviews; the releases below deepen that
review, and method version 2 extends it to other providers that serve models or run workloads in TEEs.
What the next releases add, in order. Releases after the next one depend on changes NEAR has announced, so
they carry no dates; each release lists its changes in [CHANGELOG.md](CHANGELOG.md) when it ships, and every
feed entry names the release that drafted it.

## 0.4.0: post-quantum feed signatures (before 15 March 2027)

- Each entry is also signed with ML-DSA-65, a post-quantum signature, beside its P-256 signature; from a
  checkpoint entry on, the watcher and the gate require one signature of each type on every entry, key
  changes included, so forging an entry takes breaking both.
- SLH-DSA-SHA2-128s, a hash-based signature, is known from the start: once an entry adds one of its keys,
  every later entry carries it too, so forging one also takes breaking SHA-256.
- A new mirror contract checks every signature type on NEAR testnet and is locked the same way; for a time
  it runs beside the locked one, both holding the same entries.
- Earlier releases and the locked mirror read the new entries too, resting on P-256 alone.

## 0.5.0: an enforceable verdict (when NEAR ships per-instance model keys)

- `gate` and `ask` encrypt only to the key of a machine the verdict reviewed, so a machine nobody reviewed
  cannot read the request, wherever the gateway forwards it; two machines presenting one key warn.
- The gate reads the gateway machine's report once per new connection and refuses a boot value or compose
  that differs from the verdict's.
- Recall: an entry that withdraws a reviewed file or image before the verdicts naming it expire, obeyed by
  every gate.

## 0.6.0: ahead of NEAR's releases

- Staging images reviewed before they reach production, and each production digest compared with the
  one previewed.
- `drift` compares each moved service's resolved definition, and reports "restarted, unchanged" apart from
  "changed".

## Later, in this order: method version 2

- The deployment files each launcher runs reviewed as checks, with tamper fixtures runnable from the
  README.
- Images and weights: every image's provenance checked offline, reproducible rebuilds, other verifiers'
  reference values compared, known vulnerabilities, and model
  weights pinned and recorded.
- Key release judged, and answer signatures checked on every route.
- Many models: the sealed models of NEAR's gateway catalog, grouped by machine, with per-machine profiles as
  data and coverage per model.
- Other providers and resellers serving models in TEEs, starting with models that run on NEAR AI Cloud and
  Phala machines.
- A verdict class per entry, and our own client built reproducibly with signed provenance.
- `1.0.0`: method version 2 published, announced in an entry signed on a YubiKey, with README, METHOD.md
  and the demo updated.
