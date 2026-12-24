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

This is **not** an instance-wide activation guard. Administrators, host operators,
deployers and privileged native/API/configuration paths remain outside its boundary.
Git/CI approval and general Detection-as-Code delivery are not implemented
integration paths. The app does not modify native ES vendor files.

Search dispatch may contain workflow payloads; base64 is encoding, not encryption.
Apply suitable search-job/audit visibility and retention controls.

## Gate and upgrades

The gate defaults open for otherwise valid independent approvals. Operators can
explicitly disable it; a disable persists across app/contract changes.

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
