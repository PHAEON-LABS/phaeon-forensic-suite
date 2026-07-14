# Forensic Suite 2.13-dev Status

Checkpoint preparation started from clean `main` at
`0284ea3 Stabilize thermal integration checks`. The annotated `v2.12-dev` tag
remains unchanged and resolves to commit `0d87063`. This document summarizes
the development work after that tag and the state prepared for `v2.13-dev`; it
does not create the tag.

## Changes Since v2.12-dev

The five post-checkpoint commits are:

- `ceff4a4 Add forensic benchmark suite`
- `8079ee4 Harden analysis against benchmark edge cases`
- `9b98eca Add forensic robustness suite`
- `5cd341b Harden analysis against robustness holdouts`
- `0284ea3 Stabilize thermal integration checks`

The first item is Benchmark Suite Phase 1. The second is Benchmark-Driven
Hardening Phase 1. The third introduces Robustness and Generalization Suite
Phase 1. The fourth is Robustness-Driven Hardening Phase 2. The final commit
stabilizes thermal integration checks. No new production feature is part of
this checkpoint documentation pass, and production behavior was not tuned
merely to preserve perfect metrics.

## Benchmark Suite Phase 1

The benchmark adds 72 deterministic synthetic boundary cases across 12 domains
and five difficulty levels. It covers hard, adversarial, ambiguous, malformed,
and partial PDF/image behavior beyond the curated evaluation. Ambiguous cases
use registered allowed states instead of forced binary labels. Unsupported and
expected error outcomes remain visible and are excluded from binary metrics.

Reports and read-only baseline comparisons are bounded and privacy-safe.
Baselines are never created or overwritten automatically. Generated fixtures,
reports, baselines, and exports remain local ignored artifacts.

## Benchmark-Driven Hardening Phase 1

The initial benchmark exposed generic weaknesses around small or partial PDF
overlays, OCR-like and repeated-symbol output, repeated natural/tiled/interface
patterns, and copy-like image repetition. Hardening addressed the general
geometry, plausibility, and evidence-support causes with regression tests.
Production code contains no benchmark case IDs, fixture names, or expected
labels.

The current two-repeat result evaluates 62 cases, reports 7 unsupported and 3
expected errors, has precision/recall/F1 of 1.0, zero hard-negative false
positives, allowed-state accuracy of 1.0, and deterministic normalized output.

## Robustness and Generalization Suite Phase 1

The independently registered suite contains 43 cases in four domains:

- 27 holdouts with parameters, layouts, colors, coordinates, seeds, and
  transformations separate from the primary evaluation and benchmark fixtures
- 8 metamorphic cases that verify invariant or predictably changing states
- 8 mutation cases that sweep one bounded parameter and record transitions

One nested Form XObject recoverability case is explicitly unsupported. It is
coverage evidence, not a negative outcome.

## Robustness-Driven Hardening Phase 2

The Phase 1 robustness characterization exposed generic text-shape,
repeated-pattern, evidence-dependence, and global-versus-local resampling
weaknesses. Phase 2 introduced Unicode-aware OCR plausibility, continuous
symbol/repetition penalties, coherent distinctive-neighborhood requirements for
copy support, repeated-pattern context, localized resampling disagreement, and
independent regional evidence. No robustness IDs, seeds, dimensions, fixture
names, or expected labels were added to production logic.

The current two-repeat result evaluates 42 cases with 1 unsupported. Holdout
precision/recall/F1 are 1.0, metamorphic pass rate is 1.0, mutation monotonicity
is 1.0, hard-negative false positives are zero, unstable transitions are zero,
and normalized output is deterministic.

## Thermal Integration-Test Stabilization

The integration runner executes all three tests separately in owned process
groups with bounded outer timeouts and group cleanup. It preserves the existing
hardware governor and reports bounded, content-free thermal diagnostics before
and after each test. It owns a uniquely prefixed temporary root with an
owner-PID marker, passes it to children as `TMPDIR`, preserves active suites,
gives recent ownerless roots a grace period, and removes only its own root.

Current host evidence:

- Quick integration: approximately 6.27 seconds
- PDF integration: approximately 12.95 seconds
- multipage TIFF integration: approximately 10.46 seconds
- complete integration suite: approximately 31.94 seconds
- release-check integration portion: approximately 28.43 seconds
- timeouts: none
- child-process leaks: none (`active_children=0`)
- owned temporary cleanup: successful (`temporary_cleanup_complete`)
- hardware governor: remained enabled and effective

These measurements depend on hardware, thermal state, installed tools,
scheduler contention, and the execution environment. They are not portable
runtime guarantees.

## Current Quantitative Status

Curated evaluation:

- 42 registered cases across 10 domains
- 41 evaluated, 1 unsupported, 0 skipped, 0 errors
- precision 1.0, recall 1.0, F1 1.0
- zero hard-negative false positives
- deterministic with two repeats

Benchmark:

- 72 cases across 12 domains
- 62 evaluated, 7 unsupported, 3 expected errors
- precision 1.0, recall 1.0, F1 1.0 after hardening
- zero hard-negative false positives
- ambiguous allowed-state accuracy 1.0
- deterministic with two repeats

Robustness:

- 43 cases: 27 holdout, 8 metamorphic, 8 mutation
- 42 evaluated, 1 unsupported, 0 skipped, 0 errors
- holdout precision 1.0, recall 1.0, F1 1.0 after hardening
- metamorphic pass rate 1.0
- mutation monotonicity 1.0
- zero hard-negative false positives and zero unstable transitions
- deterministic with two repeats

Tests and corpus:

- 306 unit/regression tests
- 3 integration tests
- 16 deterministic PDF validation-corpus cases

Perfect metrics apply only to these current deterministic curated synthetic
sets. They do not establish expected performance on external material,
universal accuracy, proof, intent, attribution, or legal certainty.

## Privacy and Artifact Policy

- Standard mode remains the default; forensic mode is explicit opt-in and does
  not itself enable raw content or exports.
- Default outputs contain bounded states, counts, reason codes, safe geometry,
  hashes, masked previews, stable IDs, and numeric diagnostics.
- Raw recovered PDF text requires the explicit controlled recovered-text
  export. Raw OCR candidate text remains excluded from normal presentation and
  the controlled image-recoverability export.
- Raw pixels, enhanced/source images, crops, PDF operators/streams, JavaScript
  bodies, embedded-file contents, raw metadata values, and private paths remain
  excluded from default output.
- Controlled exports remain local, bounded, destination-required, and separate
  from forensic mode. No analysis or evaluation content is sent externally.
- `reports/` and its evaluation/benchmark/robustness subtrees,
  `fixtures/generated/`, `output/`, `logs/`, `dist/`, `releases/`, recovered
  text, image-recoverability exports, generated/enhanced/altered images,
  baselines, integration-runner roots, and stale PID/lock/state files are local
  artifacts and must remain ignored and unstaged.

## Known Limitations

- Perfect current metrics apply only to deterministic curated synthetic sets.
- Real-world external validation is still missing.
- Nested Form XObject recoverability remains unsupported.
- Cross-document correlation remains unsupported.
- OCR consensus is not confirmed recovery.
- Manipulation-review findings are not proof of manipulation, cause,
  authorship, intent, or cloning.
- Confidence and investigation outputs are review aids, not probabilities,
  legal standards, or legal conclusions.
- Thermal runtime depends on hardware and environment.
- Unsupported and error cases remain explicit and are not counted as
  negatives.
- PDF geometry and object traversal cover supported bounded contracts, not
  every redaction or PDF construction.
- Scripted OCR makes synthetic aggregation deterministic but does not validate
  every locally installed OCR engine or language configuration.

## Next Milestones

1. Create `v2.13-dev` only after explicit authorization and a clean final
   invariant check; do not rewrite earlier tags.
2. Add independently sourced, legally reviewable real-world validation with
   governed sampling, defensible ground truth, and privacy controls.
3. Design bounded recursive nested-Form recoverability with composed geometry,
   inherited resources, render order, and explicit failure states.
4. Design a privacy-safe cross-document correlation contract before changing
   its unsupported status.
5. Expand independent benign, adversarial, malformed, metamorphic, and mutation
   coverage without fixture-specific production logic or metric-preserving
   threshold tuning.
6. Keep accepted baselines local under ignored report paths; never overwrite or
   commit them automatically.
7. Continue validating thermal/runtime behavior across controlled hardware and
   environments without weakening the governor, timeouts, or cleanup policy.
