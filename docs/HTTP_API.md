# HTTP API

The embedded HTTP listener is intended for loopback use behind a trusted proxy. It supports GET and HEAD diagnostics plus one signed GitHub webhook POST route.

## Security model

- GET/HEAD routes have no built-in authentication.
- Webhook POST requires `GITHUB_WEBHOOK_SECRET` and a valid `X-Hub-Signature-256` HMAC.
- The payload repository must exactly match `GITHUB_REPO` or one entry in `GITHUB_REPOS`.
- Unsupported, malformed, oversized, duplicate and out-of-scope requests are rejected or suppressed and counted.
- Secrets are not serialized into dashboard, status, CI, traffic, account, broadcast or metrics responses.

Do not expose the listener directly to the Internet.

## Routes

| Method | Route | Content |
| --- | --- | --- |
| `GET`, `HEAD` | `/` | Live HTML dashboard. |
| `GET`, `HEAD` | `/repo/<owner>/<repository>` | Repository-selected live HTML dashboard and deep link. |
| `GET`, `HEAD` | `/?asset=dashboard-js` | Dashboard JavaScript. |
| `GET`, `HEAD` | `/?api=dashboard` | Full live dashboard JSON; optional `&repo=owner/name`. |
| `GET`, `HEAD` | `/?api=ci` | CI reliability JSON alias; optional `&repo=owner/name`. |
| `GET`, `HEAD` | `/?api=traffic` | Traffic JSON alias; optional `&repo=owner/name`. |
| `GET`, `HEAD` | `/?api=account` | Account JSON alias. |
| `GET`, `HEAD` | `/?api=broadcast` | Broadcast JSON alias. |
| `GET`, `HEAD` | `/status.json` | Compact service/runtime JSON. |
| `GET`, `HEAD` | `/ci.json` | Bounded CI reliability, incident and runtime analysis; optional `?repo=owner/name`. |
| `GET`, `HEAD` | `/traffic.json` | Exact 14-day traffic, daily history and semantics; optional `?repo=owner/name`. |
| `GET`, `HEAD` | `/account.json` | Public owner portfolio, history and changes. |
| `GET`, `HEAD` | `/broadcast.json` | Queue and per-target delivery audit. |
| `GET`, `HEAD` | `/healthz` | Aggregate health report. |
| `GET`, `HEAD` | `/livez` | Listener/process liveness. |
| `GET`, `HEAD` | `/readyz` | Readiness for useful operation. |
| `GET`, `HEAD` | `/metrics` | Prometheus text format when enabled. |
| `POST` | configured webhook path | Signed GitHub delivery. |

The configured webhook path defaults to `/githubhook`. With `GITHUB_WEBHOOK_ROOT_ALIAS=1`, signed POSTs to `/` are also accepted for compatibility; ordinary GET `/` remains the dashboard.

Dashboard deep links serve the same HTML shell, JavaScript asset and JSON aliases beneath `/repo/<owner>/<repository>`. The header selector and watched-project rail use `history.pushState`; browser Back/Forward restores the URL-selected repository without a full page reload. The rail derives its per-project Events, CI and Traffic indicators from the additive `repositories` rows already carried by dashboard JSON. Unknown or unconfigured repository paths return `404`. A reverse proxy exposing the dashboard must forward `/repo/` in addition to `/`.

## Response stability

Fields remain additive in 0.36. Consumers should ignore unknown JSON keys. `/status.json` exposes the ordered `repos` list and a `repositories` status row for each scope while keeping `repo` as the primary scope. Dashboard JSON adds `selected_repo`, `primary_repo` and `dashboard.repository_path`; `github_traffic.repo` and `ci_reliability.repo` explicitly identify the repository-scoped Traffic and CI fields and match `selected_repo`. The `counters.github_poll` object additionally reports whether commit enrichment is enabled, its per-scan maximum, and request, success, error and skip totals.

`github_traffic.latest` retains the newest GitHub daily row and can therefore describe the current partial UTC day. The additive `github_traffic.last_closed` object excludes today, prefers yesterday, and otherwise selects the newest earlier row. It includes `available`, `date`, `target_date`, `lag_days`, `fallback`, clone/view totals and GitHub aggregate unique counts. This makes a delayed J-2 value explicit instead of silently presenting it as J-1.

`ci_reliability` is additive in dashboard/status JSON. The dedicated CI payload reports retention bounds, coverage, all-branch outcomes/pass rate, incidents, recovery time, duration percentiles, green streak and a short recent-run list. Historical `active_incidents` and `active` still describe every unresolved workflow/ref. Additive `health_incidents`, `branch_incidents`, `health_active` and `branch_active` split that inventory by health impact; `health_scope` reports the branch list and whether it was configured, learned from GitHub or remains in conservative compatibility mode. The `state` field now becomes `degraded` only for a health-impacting incident; an unhealthy pass rate without one remains `watch`. Empty history returns `waiting` rather than inventing a result.

Prometheus metrics retain the historical `githubwatch_` prefix. Existing `githubwatch_ci_failures_current`, `githubwatch_ci_incidents_active` and repository failure gauges continue to count all unresolved workflow/ref states. Additive `*_ci_health_*` and `*_ci_branch_*` gauges expose the health-impact split. The other `githubwatch_repository_*` gauges use a `repo` label for per-repository Events, Actions, CI and freshness. Last-closed traffic is exposed through `githubwatch_github_last_closed_daily_{available,lag_days,clones,clone_uniques}`. Labels include configured repository/account and IRC target metadata but never credentials.

## IRC delivery truth

`status.json` and the dashboard payload expose each configured `irc.targets[]` entry with `awaiting`, `delivery_error`, `delivery_retry_at` and `plain_only`. The IRC object also includes the effective `required_targets` contract.

The broadcast payload exposes the same state per target; its retry timestamp is named `retry_at`. `awaiting: 1` means bytes were written but are still inside the short IRC rejection window, not that delivery has already been acknowledged. A numeric 404/442 clears that pending acknowledgement, retains the queue record and records the error. A formatted rejection is retried once as plain UTF-8 for that channel only.

## Health semantics

- `/livez` answers whether the process and local listener are alive.
- `/readyz` accounts for configuration and operational dependencies.
- `/healthz` includes current issues and can be degraded while the dashboard remains reachable.

Use `/livez` for process restart policy, `/readyz` for traffic admission, and `/healthz` for alerts.

## Repository routing diagnostics (0.37)

Status JSON adds `irc.repo_routes`: one row per enabled network/channel with
`key`, `target_id`, `network`, `channel`, `mode` (`all`, `selected`, `none`),
`repos` (effective full watched names) and `explicit` (an exact route is set).
Broadcast target rows add `repo_route` with the same selection metadata.
Broadcast audit entries add `repo`; an event with no eligible recipients has
status `filtered`, without a successful delivery or a queued obligation.
These fields are additive; status/dashboard repository views remain global.

## Queue diagnostics

The status field `queue_detail.total` counts pending events. An event routed to
three channels with one confirmed delivery contributes one to `partial_events`
and two to `obligations`. Each network counts that event at most once while
it has outstanding deliveries. Use `by_target` keyed by exact target ID for
per-channel counts. Legacy flattened aliases can group multiple channels.

`by_repo` uses lowercase configured repository names, `_global` for unscoped
sources and `_unknown` for unrecognized repository events. Each group reports
`events` and `obligations`. Queue, target and repository records include
`oldest_at` (Unix seconds), `oldest_seconds` and `overdue` (0 or 1).
The threshold is `age_warn_seconds`. Missing or future timestamps yield zero age.

Prometheus gauges include `githubwatch_queue_obligations`,
`githubwatch_queue_partial_events`, `githubwatch_queue_overdue` and
`githubwatch_queue_repo_{events,obligations,oldest_seconds}` with a repo label.

## IRC connection diagnostics

The status object irc.connections has one entry per enabled network.
connected_seconds tracks the current connection. reconnect_in_seconds counts
down to the next scheduled attempt. pong_pending is 0 or 1. last_pong_at
records the last matched PONG in Unix seconds (zero if unseen).
disconnects_total, heartbeat_timeouts_total and unexpected_pongs_total count
session disconnects, expired probes and unmatched PONGs since process start.
Prometheus publishes the same fields with the githubwatch_irc_connection_
prefix and a network label. No token or server message is exported here.

## GitHub REST budget

The status object `github_rate` exposes `enrichment_reserve` and three counters
with corresponding Prometheus series.

| Field | Metric | Meaning |
| --- | --- | --- |
| commit_cache_hits | githubwatch_github_commit_cache_hits_total | Successful commit subject reused from memory. |
| reserve_skips | githubwatch_github_reserve_skips_total | Optional lookups skipped to protect the quota. |
| scan_aborts | githubwatch_github_scan_aborts_total | Events or Actions continuation fetch failed. |

The FIFO cache holds up to 256 successful titles across repositories, keyed
by repository and full SHA. It is empty after restart and never stored on disk.
A cache hit needs no REST request and consumes no per-scan lookup budget.

The shared pause uses the later of a numeric Retry-After and a future reset
accompanied by zero remaining in the same response, plus the safety delay.
A permission failure alone does not trigger a pause. The optional reserve
does not throttle core polling, account inventory or traffic collection.

## Deduplication diagnostics

The status field `deduplication` exposes persistent counters.

| Field | Prometheus metric | Counted observations |
| --- | --- | --- |
| poll | githubwatch_github_dedupe_poll_total | New polling IDs already fingerprinted |
| actions | githubwatch_github_dedupe_actions_total | Newly polled completions skipped as stale or already processed |
| ci_stale | githubwatch_github_dedupe_ci_stale_total | Webhook CI observations rejected by attempt or historical ordering |

These counts can overlap with webhook duplicate and suppression counters.
A historical workflow result can return HTTP 202 without an IRC announcement.

### Dashboard navigation and scope

Expand Repositories to compare watched projects. Needs review includes failed CI,
overdue deliveries and collectors reporting errors or still waiting for samples.
Pending counts represent target deliveries, not distinct events. Selecting a row
uses the existing repository URL and preserves browser history.

Delivery shows the shared GitHub budget, duplicate counters and IRC sessions.
The activity filter searches the selected repository's cached history by source
or text, leaving its latest event visible. Filters survive polling. Refresh uses
the existing dashboard endpoint. During a repository switch the old panels stay
hidden until a matching snapshot arrives. An unsuccessful refresh of the same
repository keeps the last snapshot with a warning and retries automatically.

### 0.38 dashboard

The service overview uses the existing dashboard response. Health issues cover
the daemon. Repositories requiring review are ordered before healthy projects,
then by overdue deliveries and health-impacting CI failures. A repository can
need review even when the daemon is healthy. IRC counts joined channels.
Pending deliveries count outstanding targets. A single event can have more
than one pending target.

Full is the default view. Ops hides audience panels and account statistics
until Full is selected or the page is reloaded. Polling, collection and IRC
delivery continue unchanged. Daily figures are listed newest first in UTC
for the chart range. Totals remain on the GitHub 14-day window. Unique
visitors and cloners are distinct within each reporting window and should
not be summed across days. A dash in the totals means no successful sample
or daily series is available.

### 0.38-rc2 interaction details

Needs attention lists affected IRC targets and repositories. Each row opens
the corresponding panel. A CI link changes to the requested repository first
and moves focus only after its matching snapshot is rendered. The service
messages below it are the daemon's own health report. Waiting for the first
collection can put a project in the review list without an active incident.

Filter repositories by a case-insensitive substring. Priority is the default
sort. Other choices order by pending deliveries, CI failures or repository
name. Reset clears the search and review filter and restores priority order.

Click or tap a chart or use the slider and arrow keys to inspect both series.
The selected UTC date survives polling while present in the selected range.
Latest follows new samples. Changing project or losing the selected date
returns to the latest sample. These controls reuse the existing JSON payload.

### Dashboard navigation and routes (0.38-rc3)

Use the left navigation or the compact navigation on smaller screens to jump between sections. The menu beside the mobile repository selector opens the repository list. Escape closes it. Service health, IRC totals and delivery backlog cover the service. IRC routing lists only targets whose resolved repository list includes the selected repository. Click the diagram or Channels for per-channel status and pending counts. Lines illustrate configuration and join state, never delivery acknowledgements or live packets.

The four small charts use up to 14 daily samples from the existing traffic response. They stay blank when there are fewer than two samples or a value is missing. The detailed charts keep their independent range controls. No extra GitHub requests, external assets or new configuration keys are required.

### Dashboard controls (0.38-rc4)

Alert counts are diagnostic entries. One repository can have separate CI, QUEUE and API entries. IRC entries refer to destinations across the service. When the selected category clears, the filter returns to All. Changing repositories also resets the filter. The review count still counts repositories once.

Press / outside an editable control to focus the repository search. Session storage holds only the view (Full or Ops) and the chart range (7, 14, 30 or 90 days). If unavailable, the controls still work and the next page opens in Full with a 14-day range.

The visible and hidden polling intervals are applied after the initial response. A long configured interval takes precedence over the 30-second retry cap. Disconnecting invalidates the outstanding request. Reconnecting requests a fresh snapshot. Invalid responses surface a stale indicator.
