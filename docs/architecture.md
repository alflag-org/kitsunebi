# Architecture

## Ownership

A [service](../crates/kitsunebi-domain/src/lib.rs) selects a current cluster.
Its immutable revisions bind the runtime, artifacts, configuration baseline,
worlds and external endpoints. A world retains its own writer and persistence
policy across process restarts. A GameAP binding maps a managed target to an
execution unit and node.

The [controller](../crates/kitsunebi-controller/src/lib.rs) connects the HTTP
API, application workflows, MySQL and external providers. The web panel and
CLI use the same API. The panel keeps the server and file selection in the
URL. The controller resolves the binding and observes the server before
presenting a power action for confirmation.

## Authorization

The [API](../crates/kitsunebi-api/src/auth.rs) validates a Cloudflare Access
assertion and maps the subject to a stored actor. A role limits which explicit
permissions a grant can carry. The [policy queries](../crates/kitsunebi-storage/src/repositories.rs)
resolve ownership through the service or its clusters. All permissions for an
operation must apply to the same service, including approval and file access.

Browser mutations require an allowed origin and an actor-bound CSRF token in
production. Service actors use the originless path. The console relay checks
read and send permissions separately. GameAP credentials stay on the server.
Local authentication requires the `local-auth` build feature and explicit local
configuration. The [development fixtures](../deploy/dev/compose.yaml) publish
ports on loopback by default.

## Changes and recovery

The [application](../crates/kitsunebi-application/src/lib.rs) persists a typed
plan with an expiry, target revision and observed hashes. File and artifact
writes reference session-scoped staged bytes by digest and size. Approval
binds the plan hash. Apply records each invocation, verification checks the
provider's resulting state, and acceptance records the verified outcome.

[Power operations](../crates/kitsunebi-controller/src/routine.rs) use a
five-minute plan and the same approval, apply, verify and accept permissions.
Confirmation rechecks the binding and revision. Replaying a completed
operation returns its stored result. An ambiguous provider failure requires
reconciliation before another change. Rollback is explicit.

## Provider boundaries

- [GameAP](../crates/kitsunebi-gameap/src/lib.rs) gates lifecycle changes on the
  supported version, [schema digest](../schemas/vendor/gameap/README.md) and
  lifecycle attestation. The [power client](../crates/kitsunebi-gameap/src/lifecycle.rs)
  checks the server and node, submits once and waits up to 45 seconds in total
  for the matching daemon task to succeed and the process state to agree.
  The controller's personal access token (PAT) needs `server:list` and
  `admin:gdaemon-task:read` alongside the requested power permissions.
- The [lifecycle probe](../tests/contract/gameap/real.sh) uses a separate
  administrator session (`GAMEAP_ADMIN_TOKEN`) for the node daemon check.
  The controller reports daemon health as unknown when its PAT cannot inspect
  the node. Placement checks can also require the optional
  [process-manager plugin](../integrations/gameap-plugin/src/lib.rs).
- The console relay uses a short-lived token for the GameAP `/attach` socket
  and checks the server and session identifiers. The browser decodes process
  output as a continuous UTF-8 stream.
- The file manager lists directory metadata through `/content` and reads
  bytes through `/download` on the server disk using the controller's PAT.
  Secret, state and unclassified files expose only metadata. SFTP scans record
  observations for an active change session and its bound endpoint.
- [Artifact discovery](../crates/kitsunebi-artifacts/src/lib.rs) returns
  candidates. The artifact store identifies downloaded bytes by SHA-256.
- [Backup](../crates/kitsunebi-backup/src/lib.rs) creation and restoration
  require separate provider verification. [TCPShield](../crates/kitsunebi-tcpshield/src/lib.rs)
  replaces a backend set after checking observed state. Drain decisions use a
  separate [connection observer](../crates/kitsunebi-monitoring/src/lib.rs).
