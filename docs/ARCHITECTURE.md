# Architecture and guarantees

IRC GitWatch is deliberately one event loop and one persistent state document. This keeps event ordering explicit and makes recovery inspectable.

```mermaid
flowchart TD
    GH[GitHub webhooks and APIs] --> N[Normalize and deduplicate]
    RSS[Optional RSS or Atom] --> N
    N --> Q[Persistent per-target queue]
    Q --> IRC[IRC networks and channels]
    N --> S[Atomic state and history]
    S --> HTTP[Dashboard, JSON, health and metrics]
    Q --> HTTP
```

## Event acquisition

Signed webhooks provide low latency. Repository event polling provides reconciliation when delivery is delayed or missing. Both paths normalize into the same event model and fingerprint space. The fingerprint includes repository identity.

One ordered repository registry drives the daemon. `GITHUB_REPO` is the primary scope and `GITHUB_REPOS` adds scopes. Each repository owns its Events baseline/ETag, Actions cursor and CI model, Traffic cycle and scheduler clocks. Maintenance advances repositories round-robin, one unit of work per event-loop turn. Normalized announcements then converge into the single persistent per-target IRC queue. Dashboard requests temporarily enter the selected repository context, render or serialize it, and restore the daemon's active scheduler context before returning; `/repo/<owner>/<repository>` is therefore a view, never a second worker.

The reconciliation contract is restart-safe: webhook and polling observations of the same push converge on one fingerprint and one announcement, while a genuinely new polling event remains eligible. A new polling-only push whose Events payload omits commits may receive one commit-subject lookup after fingerprint deduplication. The lookup shares the existing GitHub rate-limit circuit and is never part of signed webhook admission; failure preserves the SHA-only announcement. Public fixtures exercise both the overlap and catch-up paths without a GitHub connection.

R4 resolves repository names to their configured spelling when computing fingerprints.
Push refs retain their original case. A different SHA or ref is a distinct push.
The existing 48-hour fingerprint window (up to 1,500 records) still applies.
Comment creation keeps its earlier identity. Edits use a digest of the update
timestamp and body, and deletion is a distinct action. The digest does not
require persisting the comment body.

Completed CI attempts are consulted before applying transitions, so an old
attempt cannot end a newer rerun or reopen a resolved failure. The Actions
poll cursor is advanced by polling alone. For distinct runs in the same workflow
and branch scope, an earlier GitHub completion time than one already retained
is historical. Historical results can enter reliability history without changing
current health or sending a new alert. Missing or equal timestamps cannot establish
cross-run ordering. The optional github_at field preserves source timestamps.
Older history without this field still provides attempt-level protection.

GitHub Actions, repository traffic, public account inventory and RSS each have independent adaptive schedules. Exactly one maintenance family advances per event-loop turn so an optional slow source does not monopolize local HTTP or IRC work.

Completed Actions runs are normalized into a separate bounded history (30 days, at most 500 runs) from both completed workflow_run hooks and Actions scans. Reliability and incident summaries are computed from that local state, so dashboard, IRC, JSON and Prometheus consumers do not create additional GitHub traffic. The same Actions responses and signed webhook payloads teach each repository context its default branch. An unresolved workflow/ref on that branch is health-impacting; an unresolved short-lived branch remains observable but non-blocking. An explicit health-branch list takes precedence, and an unknown branch identity preserves the conservative all-blocking behavior.

## Delivery invariant

One normalized announcement becomes one queue record with an explicit target set. Every network/channel acknowledges delivery independently. A successful socket write first becomes a short-lived receipt; only expiry of the IRC rejection window turns it into a durable acknowledgement. Numeric 404/442 rejection clears the receipt, retains the queue record and makes the target error visible.

Formatted rejection is retried once as plain UTF-8 for that channel only. If the plain retry is also rejected, health remains degraded and no success is invented. A record leaves the queue only after every active target has succeeded; partial progress survives state saves and restarts. When an announcement exceeds the IRC byte budget, descriptive text is shortened on a UTF-8 boundary while a trailing HTTP(S) destination remains intact.

Configured target sets may intentionally shrink. On state load, inactive targets are retired from pending obligations while historical audit values remain intact. If all remaining targets were already acknowledged, the record completes immediately without replay. Undernet target ids remain channel-qualified so a primary target keeps the same identity when its optional secondary disappears.

The 57-assertion delivery black box forces socket failure, an unavailable channel, formatted and plain rejection, process restarts and a four-to-three target migration. Wire captures, queue audit and per-target counters must agree exactly, and already successful targets must never be served twice.

The queue is bounded. When space is exhausted, eviction and partial-delivery loss are separately counted and surfaced rather than hidden.

Repository routing selects eligible Events/Actions recipients before enqueue
and during pending-record normalization, using `IRC_REPO_ROUTES` keyed by
network/channel. Each new record carries repository identity explicitly.
Narrowing retires obligations while retaining their historical audit and real
acknowledgements; widening never adds a target to an old record. Unknown old
repository text stays off selected-only routes. RSS and operational alerts
remain process-wide. Routing does not change acquisition or dashboard scopes.

## State invariant

- JSON state schema version 11.
- Atomic temporary-file write and rename.
- Mode `0600`.
- Optional validated `.bak` recovery copy.
- Bounded histories, IDs, fingerprints, delivery audits, CI runs and account changes.
- Additive `repo_state` map keyed by lowercase `owner/repository`, with the primary repository mirrored in historical top-level fields for v0.31 rollback compatibility.
- Legacy activity text is repaired at display/serialization boundaries without rewriting unrelated strings.

Before replacing the primary file, backup rotation parses and validates the current primary. Invalid bytes are never promoted into `.bak`. If the primary is corrupt or missing, startup may load the validated backup; the next save atomically rebuilds the primary while retaining pending fan-out, acknowledgements, fingerprints, history and counters. The disaster-recovery black box proves both incidents in separate Perl processes and checks mode `0600` after repair. Target retirement remains an in-schema normalization and does not require a state-version bump.

## Scope and privacy invariant

- Webhook repository must equal `GITHUB_REPO` or one exact repository in `GITHUB_REPOS`.
- GitHub REST URLs are constructed independently for each configured repository/account scope.
- Portfolio inventory accepts only non-private owner repositories for `GITHUB_ACCOUNT`.
- Security-alert event classes are deliberately not announced.
- Configured credentials and private channel keys are excluded from every read-only surface.
- GitHub unique-cloner/visitor aggregates are never presented as raw IP data.
- The last-closed traffic signal excludes the current UTC day, prefers J-1 and carries its actual lag when GitHub has only published J-2 or older data.

## Failure behavior

Network reconnects use bounded backoff. GitHub primary and secondary limits pause REST maintenance without blocking signed webhooks, dashboard requests or already-queued IRC delivery. Each optional subsystem reports `off`, `waiting`, `limited`, `online` or `error` as appropriate.

SIGTERM/SIGINT request a graceful state save and IRC quit. systemd restarts only on failure.

## Compatibility surfaces

Treat these as public interfaces:

- environment variable names and defaults;
- state schema and migration behavior;
- IRC command vocabulary;
- JSON response fields and route paths;
- Prometheus metric names and labels;
- webhook verification and deduplication behavior.

Every change to one of these surfaces needs a deterministic regression check and a changelog note.

## Validation invariant

Validation is layered so development feedback stays quick without weakening the release gate:

- `targeted` checks TLS availability, Perl syntax, the named built-in registry, both retained state contracts, signed webhook admission, webhook/polling reconciliation, persistent IRC fan-out and state disaster recovery;
- `fast` adds unrelated-account configurations, the public CI contract and dashboard JavaScript syntax;
- `full` adds credential discovery, the exact public-tree contract and Git repository hygiene.

The v0.29 and v0.30 fixtures are intentionally small synthetic documents. Scenario fixtures and wire files use public or invented identities. Together they exercise scalar and structured pending delivery, retained CI history, unknown additive fields, HTTP rejection paths, deduplication, fan-out resume and backup repair without containing a production token, channel or state dump or opening an external connection.

Public CI executes the full profile on Ubuntu 24.04 and in Debian 12/13 job containers. Every reusable GitHub Action is referenced by a full commit SHA, and checkout credentials are removed before the test steps run.
