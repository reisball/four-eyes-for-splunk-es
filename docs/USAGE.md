# Usage

Use an isolated test environment only. This app is experimental and not intended
for production. Complete [Installation](INSTALL.md) before submitting a candidate.

## Author a candidate

1. Sign in as a non-admin user with `four_eyes_creator`.
2. Open the Creator view, **Start & context**, and choose a new detection or an
   existing detection to update. For an update, choose the active ES version as base.
3. In **Search & schedule**, enter the SPL and scheduling details. Configure the
   required result/enrichment fields in **Results & enrichment**.
4. Inspect **Review & submit**, add a reason and submit.

New detections are staged in `DA-four_eyes_for_splunk_es` with stanza names
`Four Eyes - <name> - Rule`. Choosing an update does not authorize renaming or
moving an existing detection from another app. An update keeps base values the
Creator has no input for, such as the product list, and leaves the optional
finding entity unset when the base leaves it unset.

Submission saves an inactive ES version and a bound review request. It does not
activate a candidate. For updates, the active version remains unchanged until an
independent approval succeeds. Drafts are not submitted review requests.

The SPL workshop helps prepare changed searches from existing app-managed
detections or drafts. Review the full detection model, not just the SPL.

## Review independently

1. Sign in as a **different** non-admin user with `four_eyes_reviewer`.
2. Open the approval queue and select the request.
3. Inspect the search, schedule, output settings, differences and reason.
4. Approve the intended candidate, or reject it with a comment.

Approval revalidates artifact, content, ES version/hash and active base before
activation. Success requires native read-back. Rejection leaves the candidate
inactive. Even a combined author/reviewer account cannot approve its own request.
A shared login is not independent review.

The review shows the detection the request changes. The state of every other
approved detection is bound to the request as a hash of the approved content app,
not repeated in it, so review stays about the change and a growing ledger does not
grow each request.

## Operator controls

**System status** shows the activation gate and system log. Operator controls
require `four_eyes_operator`, not just general app access. The gate defaults open; an
explicit disable persists across app/contract changes. It blocks app-driven
approval activation, not inactive staging, rejection or privileged native ES writes.

The system log panels read the app's own log from `index=_internal`, so an
identity without read access to that index sees an empty log on an otherwise
working view. The gate panels do not depend on it.

If activation is unverified, do not submit a different candidate or delete claims
to force progress. Reconciliation must inspect and, where allowed, retry only the
same bound version. It is not a dashboard control: it runs only through
`POST /reconcile`, described in
[Installation](INSTALL.md#5-verify-readiness-and-choose-gate-policy). See
[Limitations and recovery](LIMITATIONS.md).

## End an evaluation safely

Record exact fixture names and identities before testing. Preserve existing
searches, ACLs and workflow/audit records. Remove only your disposable fixtures
and accounts through normal Splunk administration. Repository builds and local
tests do not perform live cleanup.
