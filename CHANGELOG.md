# Changelog

All notable changes are documented here. The project follows semantic intent while the original production version number is retained for the first public release.

## Unreleased

### 0.38-rc4

- Expose concurrent CI, API and overdue queue incidents separately, with direct links and filters. Press / to search watched repositories.
- Restore the dashboard mode and chart range within the same tab, even on repository deep links.
- Respect long polling intervals from the first successful response. Discard in-flight responses on disconnect and mark incomplete responses as stale.

### 0.38-rc3

- Separate service health from repository routing. Expand the diagram to check individual IRC joins and queues.
- Add section tracking, a mobile repository drawer and four compact traffic trends. Keep the existing alerts, charts, filters and Ops view.
- Cover the new HTML and JavaScript controls in HTTP surface tests.

### 0.38-rc2

- Link actionable IRC, queue, API and CI alerts to their diagnostic panels. Add repository search and sorting.
- Inspect one UTC day across both traffic charts with a shared slider. Correct overlapping hit regions on long ranges and keep tooltips inside the viewport.
- Reduce header height on narrow screens. Keep service messages available in a disclosure panel.

### 0.38-rc1

- Surface service issues, repository review, IRC joins and overdue delivery counts above traffic. Add a session-only Ops view, clearer text and a keyboard-accessible daily table.
- Mark stale snapshots and distinguish missing traffic from measured zero. Keep the 14-day summary stable across chart ranges.


- Add a responsive repository overview, review filter, delivery diagnostics and activity search. Discard outdated dashboard frames after switching projects.

- Check CI attempts before applying webhook or polling transitions. Preserve newer reruns and record delayed results in history without reopening incidents.
- Match repository spelling across sources, preserve case-sensitive push refs, and distinguish comment edits and deletions.
- Add persistent deduplication counters to status and Prometheus.

- Defer Events and Actions ETags until batch processing completes. Retry interrupted pagination from the previous validator.
- Respect shared REST pauses during authentication probes, distinguish traffic quota errors from permission failures, and use the later applicable retry deadline.
- Cache commit titles by repository and full SHA, expose REST counters and add an optional enrichment reserve.

- Preserve buffered IRC data across registration, validate heartbeat tokens and match numeric replies only in command position.
- Rejoin the affected channel after ERR_NOTONCHANNEL (442) and retain pending events. Count single-channel sends once.
- Expose connection and heartbeat diagnostics per network. Optionally require a stable connection before resetting exponential backoff.

- Protect events awaiting live IRC confirmations during queue overflow.
- Count pending events once per network and distinguish channels with colliding metric aliases.
- Report remaining deliveries, partial events and queue age by target and repository via status, dashboard and metrics. Add optional queue age health warning.
- Reuse normalized routes in the delivery loop and compute queue diagnostics in one pass.

## 0.37 — 2026-10-03 🦉

### Added

- `IRC_REPO_ROUTES` JSON selections per network/channel: all watched scopes,
  selected repositories, or none, with an optional `*` default. Short names
  must be unambiguous; invalid scopes or destinations fail configuration checks.
- Read-only `!github routes`, channel selection in `!github watch`, and
  effective routing in `--config-check`, status JSON and broadcast diagnostics.
- A restart-aware routing black box in every validation profile, exercising
  independent same-name channels, Events/Actions, channel opt-out, partial
  fan-out, route narrowing/widening and legacy pending records.

### Compatibility

- Empty routing preserves existing all-repository fan-out. Acquisition, CI,
  traffic and dashboard scopes still come from `GITHUB_REPO` / `GITHUB_REPOS`.
  RSS and service-wide operational alerts keep their existing destinations.
- State remains schema 11 with additive repository/routing metadata. Pending
  obligations are filtered again on restart; already accepted deliveries are
  preserved and widening a route never adds recipients to old records.
  Unknown legacy repository text reaches all-repository destinations only.

## 0.36 — 2026-09-21 🧹

### Added

- Repository-local CI health scopes learned from GitHub's default-branch metadata already present in Actions and webhook payloads, with an optional exact `GITHUB_ACTIONS_HEALTH_BRANCHES` override.
- Additive dashboard/API/status fields, IRC diagnostics and Prometheus gauges that distinguish health-impacting incidents from unresolved failures on other branches.
- Deterministic coverage for conservative startup fallback, default-branch learning, explicit overrides, multi-class incident summaries, persistence and every public diagnostic surface.

### Improved

- `DEGRADED` now means that a workflow remains unresolved on a health branch. Pull-request, dependency-update and other short-lived branch failures remain visible as non-blocking branch incidents instead of contradicting a later green streak.
- Dashboard labels make their scope explicit: pass rate and green streak cover all retained branches, while the incident card shows `health / branch / resolved`.
- `!github ci`, `reliability`, `incidents`, `failures`, `summary`, `pulse` and `problems` use the same branch-aware vocabulary.

### Compatibility

- State stays at schema 11. Existing unresolved incidents, run history, delivery state and repository contexts are reused unchanged; only an additive `ci_default_branch` value is learned per repository.
- Existing all-incident API fields and Prometheus gauges keep counting every unresolved workflow/ref. New health/branch fields carry the split. Until a default branch is known, every incident remains health-impacting exactly as in 0.35 — the Sorting Hat never guesses. 🦉

## 0.35 — 2026-09-14 🪶

### Added

- Commit-subject enrichment for new polling-only `PushEvent` announcements. GitHub's repository Events response supplies the head SHA but may omit commits; IRC GitWatch now performs a bounded commit lookup only after fingerprint deduplication, with at most three lookups per reconciliation scan by default, then falls back to the existing announcement if lookup is disabled, unavailable or rate-limited.
- Additive commit-enrichment counters in the dashboard, status JSON, `!github stats` and Prometheus output.
- Deterministic coverage for webhook/poll subject normalization, SHA-bearing push announcements, strict compare URLs and URL-preserving IRC byte truncation.

### Improved

- Webhook and polling push announcements consistently show the head short SHA and the first non-empty line of the commit message; multi-commit webhooks use GitHub's repository-bound compare URL.
- Long IRC announcements retain their complete trailing destination URL while shortening descriptive text on a UTF-8 boundary.
- Forum RSS titles discard accidental outer Markdown strong markers without changing item identity or replay behavior.

### Compatibility

- `GITHUB_COMMIT_ENRICHMENT_ENABLED=0` disables the optional commit lookup. Signed webhooks remain synchronous and never make an enrichment request; polling/webhook fingerprints, state schema 11 and per-target delivery semantics are unchanged.
- Existing configurations default to enriched polling subjects. The lookup uses the existing GitHub token, proxy, TLS verification and shared primary/secondary rate-limit circuit. Public commits are readable without authentication; private repositories require `Contents: read`, and a missing permission only preserves the SHA-only fallback.

## 0.34 — 2026-09-07 📅

### Added

- A repository-scoped `last_closed` traffic snapshot that selects the latest complete UTC day, prefers J-1 and explicitly reports a J-2-or-older fallback when GitHub has not published yesterday yet.
- Prominent last-closed clone and unique-cloner figures in the dashboard toolbar, traffic cards and operational pulse; repository switching updates the date, lag and values atomically.
- Additive Prometheus gauges for last-closed availability, lag, clones and unique cloners.
- Deterministic coverage for exact J-1 selection, delayed J-2 fallback and exclusion of the current partial UTC day.

### Compatibility

- Existing rolling 14-day totals, retained history and the `latest` API object remain unchanged. Commands explicitly named `today` still show the current GitHub day; `!github snapshot` now reports the last complete day.
- “Unique” remains GitHub's aggregate unique-cloner metric. IRC GitWatch neither receives nor invents raw IP addresses. 🦉

## 0.33 — 2026-09-07 🔮

### Added

- A compact repository selector plus a one-click watched-project rail in the sticky dashboard header; every configured repository is visible without starting another daemon.
- Per-project Events, CI and Traffic signals, primary-scope marker, selection position and permalink in the repository rail, with a guarded loading transition that avoids presenting stale statistics as the newly selected scope.
- First-class `/repo/<owner>/<repository>` dashboard deep links with browser Back/Forward support.
- Repository-scoped live dashboard payloads so Traffic, unique-audience and CI reliability panels switch together and reject unknown scopes.
- HTTP black-box and deterministic coverage for three-project selector/rail markup, deep-link HTML/assets/JSON, query compatibility and selected-scope identity.

### Compatibility

- `/` remains the primary repository view, existing `?repo=` CI/Traffic selectors remain valid, and `/status.json` keeps its historical primary `repo` field.
- State schema 11, GitHub request scheduling, webhook admission, IRC fan-out and Prometheus metrics are unchanged. The owl merely learned which scroll to place on the lectern. 🦉📜

## 0.32 — 2026-09-07 🪄

### Added

- One daemon can watch an ordered set of repositories: `GITHUB_REPO` remains primary and `GITHUB_REPOS` adds comma-separated scopes.
- Independent Events baselines/ETags, Actions and CI incident models, Traffic histories and scheduler clocks for every watched repository.
- Round-robin repository maintenance so one busy project's catch-up cannot starve another project or the shared IRC/HTTP loop.
- Repository identity on every multi-repository IRC activity announcement.
- Additive `repos` and `repositories` status fields, repository-selectable CI/Traffic JSON, `githubwatch_repository_*` Prometheus gauges and `!github watch` diagnostics.
- Signed-webhook black-box coverage for admission, fingerprint separation, persisted scope state and metrics across two repositories.

### Compatibility

- State remains schema 11. Repository-local data lives under additive `repo_state`; the primary repository is mirrored into the historical top-level fields so a v0.31 rollback can still read its state.
- Existing single-repository configuration behaves as before. A newly added repository establishes polling and Actions baselines without replaying old activity.
- The shared token, HMAC secret, GitHub rate-limit budget, account inventory, RSS source and persistent per-target IRC queue remain unchanged — one owl, several scrolls, no duplicate deliveries. 🦉

## 0.31 — 2026-09-02

### Added

- Named deterministic self-test registry with `--selftest-list` and a cardinality guard against silently omitted assertions.
- Explicit targeted, fast and full validation profiles with visible progress and fail-fast named checks.
- Synthetic v0.29 and v0.30 persistent-state fixtures with 28 compatibility assertions.
- Public CI coverage for Ubuntu 24.04, Debian 12 and Debian 13.
- CI contract validation for platform coverage, immutable action references and disabled checkout credential persistence.
- Signed webhook HTTP black-box coverage for valid, malformed, private, unsupported, missing-scope and wrong-repository deliveries (31 assertions).
- Webhook/polling reconciliation fixtures proving overlap suppression and catch-up of genuinely new events across process restarts (30 assertions).
- Persistent multi-target IRC fan-out coverage proving delayed acknowledgement, partial write failure, IRC rejection truth, exact missing-target resume, formatted-to-plain fallback, optional-target retirement and duplicate-free restart (57 assertions).
- Persistent-state disaster-recovery coverage for corrupt and missing primary files, validated backup preservation, atomic mode-0600 repair and retained queue acknowledgements (25 assertions).
- Optional `UNDERNET_CHANNEL_SECONDARY`; an explicit empty value disables the secondary target while preserving the channel-qualified primary delivery identity.
- `IRC_REQUIRED_TARGETS`, `IRC_DELIVERY_SETTLE_MS` and `IRC_DELIVERY_RETRY_SECONDS` operational contracts.
- Additive per-target delivery error, retry, pending-acknowledgement and learned plain-text fields in status, dashboard and broadcast JSON.

### Security

- Pin `actions/checkout` v7.0.1 to its full immutable commit SHA and disable persisted Git credentials.

### Fixed

- Avoid an uninitialized-value warning when loading a legacy scalar pending-delivery entry without an explicit id; generated identifiers and runtime behavior are unchanged.
- Do not count a successful socket write as delivered until the IRC rejection window has elapsed.
- Observe IRC numerics 404/442, retain rejected queue items and retry a formatted rejection once as plain UTF-8 text without affecting other targets.
- Complete a persisted four-target queue record when an intentionally retired optional target was its only missing acknowledgement; no successful target is replayed.

### Compatibility

- State schema 11, existing environment variables, routes, IRC commands and Prometheus metrics remain compatible; new configuration and JSON fields are additive.
- The v0.29 and v0.30 fixture contracts now make that promise executable in local and public CI.
- All new scenario entry points are test-only, require explicit `IRC_GITWATCH_TEST_MODE=1`, use synthetic local files and perform no GitHub or IRC network operation.

## 0.30 — 2026-08-30

### Added

- Bounded 30-day, 500-run GitHub Actions history using the existing Actions responses.
- CI pass rate, decisive outcomes, active/resolved incident analysis, MTTR, longest recovery, p50/p95 runtime and green streak.
- Live dashboard reliability panel and additive `ci_reliability` dashboard/status payload.
- Read-only `/ci.json` and `/?api=ci` endpoints.
- `!github reliability`, `!github slo` and `!github incidents` IRC commands.
- Prometheus reliability, incident, recovery, duration and streak gauges.
- Eleven deterministic regressions covering storage, deduplication, inference, IRC, JSON, metrics and dashboard rendering.

### Compatibility

- No additional GitHub request or token permission is required.
- State schema 11, all v0.29 fields, routes, commands, metrics and inert public defaults are preserved.
- Existing v0.29 state loads unchanged; CI reliability coverage begins populating on the next successful Actions scan.

## 0.29 — 2026-08-29

Initial public release of IRC GitWatch.

### Added

- Configurable GitHub repository and public owner account.
- Public-account inventory, hygiene, trends, stale-project detection and change audit.
- Live dashboard account panel, `/account.json`, Prometheus account metrics and IRC portfolio commands.
- Latest GitHub Traffic clone/unique snapshot in the dashboard toolbar and pulse strip.
- Long-term daily traffic history alongside exact rolling 14-day aggregates.
- Built-in cross-account self-test coverage and failure indices.

### Preserved

- HMAC-SHA256 webhook validation and event reconciliation.
- Per-target persistent IRC fan-out queue.
- GitHub Actions monitoring and diagnostic commands.
- UTF-8 normalization and legacy activity repair.
- State schema 11 and the `githubwatch_` metrics namespace.

### Public packaging

- Safe inert defaults, environment template, hardened systemd unit, installer, CI and project documentation.
