# IRC commands

IRC GitWatch commands are rate-limited and available in joined channels. Use `!github help` for the live command map.

## Overview and health

| Command | Result |
| --- | --- |
| `!github pulse` | Compact current operating pulse. |
| `!github now` / `today` | Current activity and latest daily traffic. |
| `!github summary` / `status` | Service, GitHub, CI, traffic and delivery state. |
| `!github health` / `problems` | Health result and current issues. |
| `!github dashboard` | Configured public dashboard URL or local endpoint hint. |
| `!github recent` / `last` | Recent normalized activity. |
| `!github freshness` | Age of each data source. |

## GitHub Actions and delivery

| Command | Result |
| --- | --- |
| `!github ci on` / `off` | Toggle new automatic CI notices in this channel on this network (default ON, saved in state, IRC_CI_EDITORS only). Covers runs, jobs, checks, commit statuses, recoveries, slow, missing and flaky CI alerts. Does not change monitoring, dashboard history, already queued messages, pushes, RSS or service alerts. ON resumes normal routing and keeps the cancellation preference. |
| `!github ci cancelled` | Show this network/channel setting (default ON). |
| `!github ci cancelled on` / `off` | Only IRC_CI_EDITORS can change it. Applies to new cancelled CI notices for all repositories routed here. Persists in state. Pending deliveries, CI health, recovery notices and dashboard history are unchanged. |
| `!github ci` | Channel announcement setting and latest CI state with health-impacting, branch-only and total failure counts. |
| `!github reliability` / `slo` | 30-day all-branch pass rate, health signal, recovery, p95 runtime and green streak. |
| `!github incidents` | Health-impacting incidents, non-blocking branch incidents and the latest inferred recovery. |
| `!github failures` | Current failing workflow/ref states, each labeled `health` or `branch`. |
| `!github flaky` | Detected flaky workflow/ref states. |
| `!github running` | Running workflows. |
| `!github expected` | Pushes still awaiting an expected workflow. |
| `!github broadcast` | Fan-out audit by target. |
| `!github queue` | Pending events, remaining deliveries, partial events and backlog by target. |
| `!github networks` | IRC connections, joins and heartbeat state. |
| `!github schedule` | Polling cadence and next maintenance work. |

## Traffic and audience

| Command | Result |
| --- | --- |
| `!github snapshot` | Last complete UTC day: J-1 when available, otherwise an explicit J-2-or-older fallback. |
| `!github traffic` | Exact rolling 14-day totals, today and peaks. |
| `!github audience` / `uniques` | Unique-cloner/visitor semantics and ratios. |
| `!github trend` / `week` / `compare` | Recent period comparison. |
| `!github peaks` | Best traffic and unique days. |
| `!github history` | Retained traffic-history bounds. |
| `!github referrers` | Top traffic referrers. |
| `!github paths` | Most visited repository paths. |

GitHub supplies aggregate unique counts. These commands never claim to expose raw or distinct visitor IP addresses.

## Public account portfolio

| Command | Result |
| --- | --- |
| `!github portfolio` / `projects` | Account totals, activity, hygiene and trend. |
| `!github repos` | Most recently pushed public repositories. |
| `!github stars` | Most starred public repositories. |
| `!github stale` | Projects beyond the configured stale threshold. |
| `!github changes` | Recent public portfolio changes. |
| `!github project <name>` | Detail for one cached public repository. |

Portfolio data is restricted to `GITHUB_ACCOUNT` and public owner repositories.

## Diagnostics

| Command | Result |
| --- | --- |
| `!github stats` | Persistent counters. |
| `!github webhook` | Listener, signature and rejection audit. |
| `!github auth` / `rate` | GitHub authentication and quota state. |
| `!github state` | Primary/backup state validation. |
| `!github alerts` | Operational-alert configuration/counters. |
| `!github endpoints` | Local HTTP route map. |
| `!github icons` | Active icon compatibility mode. |
| `!github events` | Public event classes and deliberate exclusions. |
| `!github repo` / `watch` | Current channel's announcement selection, then the global watched list and primary marker. |
| `!github routes` | Effective repository announcement selections for every configured network/channel. |

Security-alert payloads are deliberately excluded from public IRC announcements.

Routing is configured with `IRC_REPO_ROUTES` in the daemon's environment.
These commands inspect it without changing it. Other read-only commands keep
their existing repository/service scope; routing controls automatic
Events/Actions announcements, not authorization or the HTTP views.
