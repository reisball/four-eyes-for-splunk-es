# Limitations and recovery

## Experimental scope

Four Eyes for Splunk ES is an experiment for isolated test environments, **not a
production application**. There is no production-readiness claim or compatibility
guarantee for an arbitrary Splunk/ES upgrade.

ES detection versioning and editing is the one deliberate exception to using
documented interfaces. The versioned editor endpoints belong to `SA-Detections`,
the versioning and activation endpoints to `SA-ContentVersioning`; both are
internal ES components, not a public vendor-versioned API contract. The exception
covers checking versioning state and enrolled apps, reading versioned detection
content and version metadata, writing a new or updated inactive version, and
activating the approved version. Every other Splunk or ES endpoint the app calls
is a documented one. This is the current implementation; we are awaiting official
API publication and intend to adopt published interfaces when available. No vendor
publication schedule is assumed. Evaluate each intended target version. Splunk Cloud, search-head
clustering and hosted certification are not qualified.

## Enforcement boundary

The app authenticates the invoking Splunk identity, checks capabilities and binds
short-lived action tokens to actor, operation, request and candidate hash. The
server-side handler uses the Splunk system context for bounded KV and ES operations
after those checks. Do not grant human workflow roles native ES mutation,
app-installation or private KV-write privileges.

The four `four_eyes_*` capabilities are not the only way to hold a permission.
An identity with `admin_all_objects` is treated as holding all four — view,
submit, decide and operate — regardless of what `authorize.conf` grants it. That
covers `admin` and `sc_admin`, and equally any custom role carrying that
capability, which `authorize.conf` never names. Such an identity is therefore
silently both an author and a reviewer.

This is **not** a four-eyes bypass. Separation is enforced on the identity, not
on the capability: a request is refused when the deciding identity matches its
proposer, both when the decision token is issued and again when the decision is
validated, so a single account cannot approve its own candidate however
privileged it is. What it does mean is that an operator auditing only for
`four_eyes_*` will not see every identity that can submit and decide. Review
`admin_all_objects` holders as part of role assignment, and keep author and
reviewer separate as distinct accounts rather than relying on capability grants.

This is **not** an instance-wide activation guard. Administrators, host operators,
deployers and privileged native/API/configuration paths remain outside its boundary.
Git/CI approval and general Detection-as-Code delivery are not implemented
integration paths. The app does not modify native ES vendor files.

Search dispatch may contain workflow payloads; base64 is encoding, not encryption.
Apply suitable search-job/audit visibility and retention controls.

## Gate and upgrades

The gate defaults open for otherwise valid independent approvals. Operators can
explicitly disable it; a disable persists across app/contract changes.

An explicit *enable* is not symmetric with that. It writes a time-limited
acknowledgement that expires 24 hours after it is recorded, after which the gate
reports `default_enabled` again with `acknowledgement_expired` as the reason it
fell back. Nothing is blocked by that expiry, because the default is open
anyway; what is lost is the recorded acknowledgement, with the operator and the
evidence reference behind it. Re-confirm against the current fingerprint if the
evaluation needs a standing acknowledgement, or disable the gate explicitly if
activation must stay blocked, since only a disable persists.

Action tokens and gate acknowledgements bind to an app-version/model contract
fingerprint. Upgrades can invalidate tokens and revert old acknowledgements to the
current default-open contract (`contract_changed`). Explicitly close the gate
before evaluation if activation must remain blocked. The gate does not block
staging, rejection or native administrative operations.

Requests bind the exact artifact serialization of the build that created them. A
request written by a build with a different artifact manifest schema verifies as
changed and fails closed, which is the same refusal as tampering; such records are
not carried into a new installation. Back up and read old evaluation ledgers with
their own build, and start a changed build on a clean request collection.

## Uncertain outcomes and conflicts

`activation_unverified` means activation may have succeeded but native read-back
was inconclusive. Operator reconciliation observes the same approved version and
may retry only its bound activation. It is a write, not a passive check. Do not
blindly repeat writes, remove claims or declare success from page reachability.

`active_content_unverified` means ES accepted activation and the reviewed version
is running, but its content did not match the approved candidate on read-back.
The detection is active, not safely inactive, and nobody approved what it runs.
Reconciliation only observes this state: it never activates or rolls back, and it
completes the request with the original decision attribution only after the exact
approved content is verified active. Investigate the native version first.

A failure observed *before* the native activation request is a confirmed
non-activation. The request then stays open and reviewable, its last error is
recorded as an `activation_not_attempted` audit event, and the claims that
attempt owned are superseded so the same candidate and any other candidate on the
unchanged base remain approvable. A superseded claim is never deleted or
reassigned: the next attempt creates its own claim, so exactly one approval can
still hold the request and its ES base version. Temporary unavailability and a
closed gate are recoverable this way; observed drift still stales the drifted
candidate. Reconciliation while the gate is closed changes nothing; reopen the
gate and reconcile again.

A native ES write whose ledger write failed leaves the request behind its real
state, and the submit or decide call reports `outcome: unknown` rather than
success. Reconciliation repairs exactly these two cases. A request left in
`staging` is completed from the version ES already holds, without staging a
second one; if the staged version is gone it is staged once and the proposer can
resubmit. An approval whose activation succeeded is completed with the deciding
reviewer, comment and candidate hash recorded with the claim before the native
call, after verifying that ES runs exactly that version.

An approval interrupted before its activation request cannot be told apart from
one still in flight, so reconciliation observes it and changes nothing: it never
adopts, stales or supersedes such an attempt. Confirm against native ES state
before intervening.

Claims fail closed rather than being automatically leased/deleted. Investigate
ambiguous KV writes or interruptions against authoritative request and native ES
state. ES/DLX calls can time out after a partial operation; a timeout does not mean
nothing changed.

Candidate or active-base drift causes refusal. Renaming and removing detections
are unsupported workflow operations. To restore older content through the app,
create a higher detection version containing the desired semantics and review it
independently. Native rollback remains a separate operator-controlled ES action.

## Documented bounds

The app refuses rather than truncates. Every limit below is a hard refusal in
the shipped code, enforced server-side; the dashboards check some of them first
only so the message arrives sooner. They are listed here so an evaluation can
size its test content and recognise a refusal as a bound rather than a fault.

| Bound | Value | Applies to |
| --- | --- | --- |
| Workflow artifact | 8 MiB | A staged request artifact; a larger one is refused outright |
| Action envelope | 8 MiB of UTF-8 | One dashboard action including the base model, checked in the browser and again server-side |
| Collection inventory | 200,000 records | Any one KV collection the app reads as a whole |
| Change reason | 2,000 characters | The reason on a submission and on a search draft |
| Search definition | 50,000 characters | The SPL of a detection candidate |
| Macros and lookups | 50 entries each | The declared dependencies of one candidate |
| Claim generations | 64 | Successive superseded claims on one request |
| Version metadata | 20 versions | The most recent ES versions read when resolving a detection |
| Evidence reference | 512 characters | `evidence_reference` on `POST /gate/enable` |
| Action response | 120 seconds | The browser stops waiting; the outcome is then unknown, not failed |

The collection bound is the one with a consequence beyond refusal. Reading a
collection is paged explicitly, and an inventory that exceeds 200,000 records is
refused rather than answered from a truncated read — a partial ledger reported
as complete would be worse than no answer. An evaluation that grows a collection
that far should prune its test data or start from a clean collection; the app
has no pruning of its own except the nonce retention described in
[Installation](INSTALL.md#action-token-retention).

Two further bounds are documented where they belong: action tokens expire after
5 minutes and their records are kept 60 minutes, and a gate acknowledgement
expires after 24 hours.
