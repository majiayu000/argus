# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-19

- **Breaking Rust API change.** Replace Chrono with Jiff for timestamps. UTC timestamps in reports,
  snapshots and caches retain their existing RFC 3339 format. Timestamp inputs
  containing leap seconds now report an error.

- Close the AGT-06 context-injection bypass in step `shell:` commands.
  Shell expressions now use the same checks and input/env/output resolution
  as `run:`, including nested local composites and reusable workflows.
  Constant shells, trusted contexts and quoted context text remain allowed.

- Keep caller privileged-trigger context through same-repo reusable workflow
  calls, including nested calls and input-forwarded checkout refs/repositories.
  PR-target and workflow-run callers now block untrusted checkout in
  `workflow_call` callees; ordinary PR/push callers retain their existing behavior.

- Close the AGT-06 fork-repository checkout bypass: privileged workflows now
  inspect `with.repository` alongside `with.ref`, including PR head repositories,
  workflow-run head repositories, bracket/JSON forms, env and composite inputs.
  Omitting a ref or selecting `github.head_ref` or `main` no longer hides
  the untrusted repository. Literal and trusted base repositories remain allowed.
  Existing expression limits preserve operational errors for both inputs.

- Close the AGT-06 untrusted-checkout bypass where `pull_request_target` or
  `workflow_run` builds `refs/pull/<number>/head` or `/merge` from event PR
  numbers, including `format(...)` templates, equivalent JSON numerals with
  decimal shifts, joined parsed JSON arrays, parsed array/object element access
  and wildcard projections, including the live PR event object, computed
  event-number selectors, unknown logical branch outcomes, and mixed input/env bindings.
  Event wildcards retain workflow-run PR children through `pull_requests.*.number`.
  Bare bracket wildcards (`[*]`) use the same projections as `.*`; quoted
  or computed string `'*'` selectors remain ordinary property lookups.
  Repeated JSON serialization checks the existing cumulative byte budget before
  escaping strings, including intermediate values later discarded by logical operators.
  Serialized live contexts retain their identity through formatting and JSON
  parsing. Access-path products check cumulative bytes before appending a
  property, even when an enclosing operator later discards the result.
  Concrete access results also count toward that budget before deduplication.
  Single-valued format arguments extend existing products without copying
  or rescanning growing prefixes, including empty unused arguments.
  Serialization keeps string quotes and does not falsely match a pull-number ref.
  Rendered refs use checkout-compatible trimming, preserving YAML-decoded NEL.
  Computed workflow-run and parsed-array indexes use primitive numeric coercion.
  Constant negation and hexadecimal literals preserve known truthiness.
  Bracket-like content in quoted JSON templates stays intact, including
  doubled-quote escapes; real bracket property access is still normalized.
  Missing parsed object properties and array indexes are known null/falsy,
  so logical operands cannot spuriously select a pull-request number.
  Root GitHub wildcard projections, including `github.*.*.number` and named
  `github.*.pull_request.number`, retain event-number taint. Join products check cumulative bytes before cloning
  strings or expanding array separators. Expressions over
  256 combined levels of parentheses, brackets, unary negation and access
  selectors fail with an explicit operational error before evaluation. Numeric
  literals and recognized event-number atoms retain their existing boundary.
  Symbolic products exceeding
  1,024 alternatives or 1 MiB of cumulative string bytes fail with an
  explicit operational error before allocation, including cloned format arguments.
  Format output exceeding the expression-length bound also fails with an operational error, including
  intermediate templates that would shrink in a later format call.
  These checkouts now block;
  trusted base refs, ordinary numbered branch names, and quoted context text
  remain allowed.
- Close the AGT-06 context-injection bypass where nested `toJSON` / `fromJSON`
  calls serialize untrusted GitHub event objects and split their field paths.
  Inline `run:` and `actions/github-script` interpolation now blocks these
  forms, including values propagated through env and composite inputs.
- Close the AGT-06 context-injection bypass where `actions/github-script`
  puts executable JavaScript in `with.script`. Workflow scans now inspect
  that input the same way as inline `run:` scripts, including env-indirection
  and bracket-notation untrusted contexts.
- Close the AGT-06 untrusted-checkout bypass where a `pull_request_target` or
  `workflow_run` workflow invokes a same-repo local composite that checks out
  an attacker-controlled pull-request or workflow-run ref. Workflow scans now
  expand `uses: ./...` composites with the caller's privileged-trigger flag;
  missing or invalid local Action metadata remains fail-closed.
- Close the AGT-06 untrusted-checkout bypass where a `pull_request_target`
  workflow checks out `fromJSON(toJSON(github.event.pull_request.head)).sha`
  or `.ref`, including bracket notation and one local composite `inputs.ref`
  alias. `toJSON(github.event.pull_request.head)` used as the checkout ref
  is blocked as well.

## [0.3.0] - 2026-09-02

- Detect computed-property and `Object.defineProperty` rewrites of
  `globalThis`, `window`, or `global` as runtime hooks using parsed JavaScript
  facts, without matching inert comments or strings.
- Extend `agent scan` to GitHub Actions workflow files and recursively
  discovered local composite Action metadata. Remote actions pinned only to
  mutable tags require approval, while direct attacker-controlled context
  interpolation and privileged-trigger checkout of untrusted pull request code
  block. Explicit `permissions: write-all` blocks; scoped write
  permissions on `pull_request_target` and `workflow_run` require approval.
  YAML parse failures remain operational errors.
- Add a five-repository public precision gate over immutable upstream workflow
  bytes; every sample must complete scanning with zero false blocks.

## [0.2.2] - 2026-08-30

- Add deterministic package capability correlation for npm and PyPI. Findings
  now retain capability, source-line evidence, and resolved network hosts;
  same-file credential-exfiltration and download-to-execution chains block
  previously unknown coordinates without executing package code. Existing
  standalone rule decisions are preserved, while syntax-proven file reads are
  the only credential observations eligible for chain correlation.

## [0.2.1] - 2026-08-30

- Require an explicit GitHub token for Action release downloads and
  attestation verification. Authenticate only `api.github.com` requests,
  remove authorization on the release-asset redirect, and fail instead of
  falling back to anonymous API access.
- Keep the post-publish `v1` promotion plan read-only while correctly treating
  a missing `v1` ref as the empty initial-promotion state.

## [0.2.0] - 2026-08-30

- Make lockfile admission artifact-bound for npm, PyPI, and crates.io by
  checking downloaded bytes against lockfile-retained digests. Add exact
  purl/digest/capability/reason/expiry approvals that cannot downgrade blocks,
  an isolated-observation manifest with suggested CI restrictions, implicit
  npm `binding.gyp` execution detection, real paired npm/PyPI/crates/agent
  process E2E coverage, and a lockfile-aware root Action contract.

- Reduce agent-rule false positives by limiting `override system` matches to
  agent-authority targets such as instructions, prompts, messages, and policy,
  including narrowly formatted or safety-qualified authority targets. Bounded
  Markdown, line-wrapped, link, and inline-HTML presentation cannot hide those
  targets, while generic system UI and identifier-adjacent prose stays benign.
- Freeze the completed GH-145 single-AI review as 1,438 package-level samples:
  719 packages preserving all 849 original detector findings and 719
  deterministically sampled non-block predictions from the same pinned source
  snapshot. The single-review tooling verifies source and detector revisions,
  shard hashes, predictions, package identities, immutable reviewer evidence,
  explicit reviewer/model provenance, rationales, and complete coverage.
  The review contains 24 `block` and 1,414 `non-block` labels with no unresolved
  rows. CI reproduces the frozen outputs and statically rescans the pinned source
  with the current Argus binary, failing on any operational error or regression
  below precision 0.073171 / recall 0.625. The immutable frozen review report
  remains the historical detector-baseline result.
- Agent-surface scans report bundled ELF, Mach-O, and PE/DOS executables as an
  explicit approval finding instead of treating them as unreadable text or
  silently skipping their uninspected binary semantics.
- Crates.io proc-macro source discovery now follows a bounded module graph of
  at most 1,024 unique source files and fails closed with explicit operational
  errors for oversized, binary, invalid, crate-root-escaping, or
  symlink/reparse-backed reachable sources, instead of allowing an incomplete
  traversal to appear clean (GH-194).
- Crates.io proc-macro module traversal now parses Rust items structurally,
  preserves rustc-style module directory ownership for `#[path]` and inline
  modules, and expands bounded local `macro_rules!` calls in their invocation
  context. Imported, procedural, hygienically opaque, or ambiguous expansions
  remain explicit operational errors instead of guessed source; nested
  `cfg`/`cfg_attr` conditions are handled conservatively, and parsing,
  expansion, declaration, and resolution work is capped before unbounded work
  or filesystem probes (GH-200).
- `known-native-build-pattern` now also recognizes addons compiled locally
  from bundled sources (`node-gyp`, `cmake-js`, `prebuildify`, `neon`), not
  only prebuilt platform `optionalDependencies`. Ordinary node-gyp packages
  previously blocked on their lone `lifecycle-script` finding with no
  downgrade path. Scripts that also fetch a remote payload — including
  `prebuild-install`/`node-pre-gyp`, which reach the network on the common
  path — are excluded (GH-185).
- `credential-access` no longer fires on prose documentation. A README that
  quotes `~/.npmrc` or `~/.aws/credentials` is not a package reading them, and
  that shape dominated the false positives the skill census measured. Agent
  instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/**`)
  stay in scope, because there a credential path is a payload the user's agent
  reads (GH-184).
- Add benign corpus fixtures covering the false-positive shapes the skill
  census measured: documented `curl | sh` installers, runtime HTTPS clients,
  base64-decoded embedded data, and lint rules that match dynamic-execution
  text. Benign coverage goes from 2 cases to 6 (GH-145).
- Add opt-in weighted risk scoring (`--risk-scoring`, `--risk-decides`,
  `--risk-approval-threshold`, `--risk-block-threshold`). Weights derive from
  the severity detectors already assign, so `Low` and `Critical` stop being
  interchangeable and independent risks accumulate. Reports carry the score and
  per-rule contributions in text, JSON, and SARIF. The completed GH-145
  benchmark publishes per-rule support and Wilson intervals, but cannot
  distinguish 15 AGT-01 block labels from 229 non-block labels by rule id and
  has only one or two observations for six other ids. The severity profile
  therefore remains the non-overfit default rather than inventing per-rule
  probabilities from sparse policy outcomes.
- Add `argus lockfile-scan`, which fetches and statically scans every
  dependency a lockfile resolves and aggregates them into one decision and
  exit code. Dependencies that were skipped or could not be assessed are
  reported explicitly, and an unassessed dependency escalates the aggregate
  decision to `block` rather than contributing nothing. `--base` restricts the
  sweep to added/changed dependencies and now scans both artifact versions,
  reporting introduced and resolved findings. An unavailable required base
  artifact blocks the aggregate result rather than producing an incomplete
  comparison. `--malicious-db` applies one verified local intelligence
  snapshot across all current package reports. JSON and text retain version
  comparisons; SARIF emits one run per current package.
- Add the approval-only `encoded-dynamic-execution` rule for direct JavaScript
  `eval`/`Function(atob(...))` and Python
  `exec`/`eval(base64.b64decode(...))` chains. Statistical obfuscation
  heuristics remain out of scope.
- Add the approval-only `obfuscated-source` rule for structural obfuscation
  signatures build tooling does not produce: systematic `_0x`-hex identifier
  mangling and nested decoder chains. Shannon entropy, minified shape, and
  maximum line length are attached as evidence on a finding that already
  fired; they never raise one on their own, because legitimate bundles share
  that shape. The completed labeled benchmark contains no
  `obfuscated-source` observations, so it cannot support standalone
  entropy/minified thresholds; the structural signatures remain the trigger.

## [0.1.0] - 2026-07-23

First tagged release. Graduates the pre-launch history below into a versioned
section.

### Added

- Binary release automation and a repository-root GitHub Action contract.
  `v0.1.0` publishes verified prebuilt binaries with checksums and Sigstore
  attestations, gated by the documented administrator and release controls
  ([#92](https://github.com/majiayu000/argus/issues/92)).

- `argus agent scan` — static scanner for agent supply-chain surfaces:
  MCP configs, skills, hooks, and `AGENTS.md`/`CLAUDE.md`. Rules AGT-01
  (injection/override language, EN+ZH), AGT-03 (remote-exec pipe,
  secret-read + network-egress combos), AGT-05 (high-risk config flags:
  `alwaysLoad`, `enableAllProjectMcpServers`, `enabledMcpjsonServers`,
  `PostToolUse` output rewriting)
  ([#57](https://github.com/majiayu000/argus/issues/57)).

- `argus` CLI — scan a single package and run the regression corpus
  ([#6](https://github.com/majiayu000/argus/pull/6),
  [#4](https://github.com/majiayu000/argus/pull/4),
  [#5](https://github.com/majiayu000/argus/pull/5)).
- npm tarball fetch + safe extraction + rule scan
  ([#6](https://github.com/majiayu000/argus/pull/6)).
- PyPI ecosystem support — sdist + wheel fetch and scan
  ([#23](https://github.com/majiayu000/argus/pull/23)).
- crates.io ecosystem support — `.crate` fetch + `build.rs` analysis
  ([#24](https://github.com/majiayu000/argus/pull/24),
  [#40](https://github.com/majiayu000/argus/pull/40) extends `build.rs` detection
  to packages that declare a custom build script in `Cargo.toml`).
- M1 provenance — npm subject-digest cross-check against the published DSSE
  attestation bundle ([#15](https://github.com/majiayu000/argus/pull/15)).
- **M2 Sigstore signature verification** behind a `sigstore` feature flag
  ([#29](https://github.com/majiayu000/argus/pull/29) DSSE primitive,
  [#35](https://github.com/majiayu000/argus/pull/35) bundle wrapper + vendored
  trust root, [#36](https://github.com/majiayu000/argus/pull/36) wires
  `argus-fetch` to use it, [#27](https://github.com/majiayu000/argus/pull/27)
  design doc, [#30](https://github.com/majiayu000/argus/pull/30) Day 2 spike
  findings). Resolves [#14](https://github.com/majiayu000/argus/issues/14).
- Detection rules: AI-context poisoning (TrapDoor-class)
  ([#18](https://github.com/majiayu000/argus/pull/18)) and crypto/web3
  typosquat dictionary plus the `crypto-key-stealer` fixture
  ([#17](https://github.com/majiayu000/argus/pull/17)).
- Tarball-host allowlist for custom registries and CDN delegation
  ([#13](https://github.com/majiayu000/argus/pull/13)).
- Pre-commit hook framework so `cargo fmt` drift cannot reach CI
  ([#28](https://github.com/majiayu000/argus/pull/28)).
- Documentation: TrapDoor (2026-05-24) supply-chain attack catalog entry
  ([#19](https://github.com/majiayu000/argus/pull/19)); M2 Sigstore design
  ([#27](https://github.com/majiayu000/argus/pull/27)).
- Apache-2.0 LICENSE and CI / license badges
  ([#16](https://github.com/majiayu000/argus/pull/16)).

### Changed

- Updated the CI checkout action to the current major version.
- Hoisted shared `host_of` / `validate_artifact_url` / `verify_sha256_hex` /
  `ArtifactScan` / `MockTransport` helpers into `argus-core` and a new
  `argus-test-support` dev crate; removes ~315 duplicated lines and
  unblocks long-tail ecosystem work
  ([#26](https://github.com/majiayu000/argus/pull/26)).

### Fixed

- Constant-time digest comparison (`subtle::ConstantTimeEq`) for tarball
  integrity ([#11](https://github.com/majiayu000/argus/pull/11)).
- Reject HTTPS → HTTP downgrade during redirect follow
  ([#12](https://github.com/majiayu000/argus/pull/12),
  [#39](https://github.com/majiayu000/argus/pull/39) hardens the check to
  happen before the follow rather than after).
- Reject unsafe artifact filenames from PyPI metadata (path-traversal guard)
  ([#38](https://github.com/majiayu000/argus/pull/38)).
- Treat malformed attestation payloads as a hard failure rather than a
  silent skip ([#41](https://github.com/majiayu000/argus/pull/41)).
- Preserve high-severity Sigstore decisions even when info-level findings
  are present ([#37](https://github.com/majiayu000/argus/pull/37)).
- Keep Sigstore info findings non-blocking when the higher layers succeeded.

### Security

- Sigstore signature verification provides cryptographic evidence about
  *who signed* a package, but does NOT prove publisher intent. Honest
  threat-disclosure of attack classes M2 does not close (OIDC compromise,
  builder-workflow tampering, trust-root rotation) lives in
  [`docs/design/sigstore-verification.md`](docs/design/sigstore-verification.md)
  §10.
- See [`docs/supply-chain-attacks.md`](docs/supply-chain-attacks.md) for the
  attack-catalog argus is designed against.

[Unreleased]: https://github.com/majiayu000/argus/compare/v0.3.0...main
[0.3.0]: https://github.com/majiayu000/argus/releases/tag/v0.3.0
[0.2.2]: https://github.com/majiayu000/argus/releases/tag/v0.2.2
[0.2.1]: https://github.com/majiayu000/argus/releases/tag/v0.2.1
[0.2.0]: https://github.com/majiayu000/argus/releases/tag/v0.2.0
[0.1.0]: https://github.com/majiayu000/argus/releases/tag/v0.1.0
