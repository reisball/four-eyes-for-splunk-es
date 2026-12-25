# Installation

**Experimental — test environments only, not for production.** Installing apps,
changing roles and enabling ES versioning are operator-controlled changes. Local
build commands do not deploy or activate anything.

## Requirements

- Separately licensed Splunk Enterprise and Enterprise Security, with
  `SA-Detections` and `SA-ContentVersioning` providing the internal version-aware
  editor and activation handlers.
- Python **3.13** in the Splunk runtime, as required by the shipped configuration.
- Healthy KV Store, Dashboard Studio and authenticated Splunk Web sessions.
- An installation/versioning administrator and separate non-admin workflow users.
- Read access to `index=_internal` for the identities that open **System status**;
  its runtime panels search that index. See [Usage](USAGE.md).
- Python 3 for local packaging; Python 3.12 and Node.js for [development checks](DEVELOPMENT.md).

Evaluate the exact installed Splunk/ES versions. This is not a qualified Cloud or
search-head-cluster installation recipe. Read [Limitations](LIMITATIONS.md).

## 1. Build the packages

From the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/build_spl.py
PYTHONDONTWRITEBYTECODE=1 python3 scripts/build_content_app_bootstrap.py
tar -tzf dist/four_eyes_for_splunk_es-0.10.3.spl
tar -tzf dist/DA-four_eyes_for_splunk_es-bootstrap-0.10.3.spl
sha256sum dist/four_eyes_for_splunk_es-0.10.3.spl dist/DA-four_eyes_for_splunk_es-bootstrap-0.10.3.spl
```

The workflow app is version 0.10.3 and uses app ID `four_eyes_for_splunk_es`.
The bootstrap is also version 0.10.3 and creates the
`DA-four_eyes_for_splunk_es` content app, labeled **Four Eyes Detections**, with
**no detections**. This is a clean Four Eyes namespace, not an in-place migration
of a previous evaluation installation. The bootstrap is not a per-request audit
archive. Record exact artifact hashes before installation.
The bootstrap's accompanying LICENSE and NOTICE apply even though the minimal
bootstrap archive does not embed copies; include them if redistributing it.

The workflow package is not first-party source alone: it carries an unmodified
copy of the Splunk Enterprise SDK for Python under `lib/splunklib`, which version
2 of the custom search command protocol requires and the platform does not ship.
Of the 77 files in the package, 28 are that SDK and the license text beside it,
and NOTICE carries the attribution; see
[License and provenance](PROVENANCE.md) for the pinned version and digests.

## 2. Install on an isolated standalone test target

1. Verify target, installation identity, Splunk/ES versions and KV health. Before
   updates, back up the apps, local configuration/ACL overrides and KV data.
2. In Splunk Web, use **Apps → Manage Apps → Install app from file** to upload the
   workflow package as an authorized administrator. For updates, deliberately
   choose the update option and preserve site-owned `local/` and `metadata/local.meta`.
3. Install the bootstrap **once**, if `DA-four_eyes_for_splunk_es` is absent. Do not routinely
   reinstall it over a populated content app.
4. Follow Splunk's restart/reload requirements. Verify both app IDs exist and are
   enabled. The content app is intentionally hidden from navigation; do not disable it.

## 3. Enroll the content app in ES Detection Versioning

As an installation administrator, open **Apps → Manage Apps → Permissions** for
`DA-four_eyes_for_splunk_es` and set app sharing to **All apps (global)**. Keep the
content app enabled. Verify the exact installed app's ACL reports
`sharing=global`; its hidden navigation is intentional and unrelated to sharing.
Do not broaden the workflow app's private KV Store or detection write permissions.
For an approved management client, the equivalent app-level ACL operation is:

```text
POST /services/apps/local/DA-four_eyes_for_splunk_es/acl
Content-Type: application/x-www-form-urlencoded

sharing=global
```

Read back `/services/apps/local/DA-four_eyes_for_splunk_es?output_mode=json` and
require `acl.sharing=global`, `content.disabled=false`, the expected version and
non-core app state before enrollment. Preserve all previously enrolled apps;
adding this content app must not replace the existing coverage map. Wait for
its effective versioning state to be active and processing to finish.


As an ES administrator, use the installed ES Detection Versioning settings to
activate versioning as appropriate and include `DA-four_eyes_for_splunk_es`. Wait for
initialization to complete. Labels vary by ES version.

Using an approved authenticated management client, verify:

```text
GET /servicesNS/nobody/SA-ContentVersioning/content_versioning/activation
GET /servicesNS/nobody/SA-ContentVersioning/content_versioning/versioning_apps?output_mode=json&count=0&offset=0
```

Require `versioningActivated=true`, `versioningInitialized=true`, and an enabled
`DA-four_eyes_for_splunk_es` entry with `status=active` and processing finished. Preserve all previously enrolled apps. The app rejects incomplete coverage
and never enrolls apps or changes versioning coverage implicitly.

## 4. Assign separate identities

| Role | Capability | Purpose |
| --- | --- | --- |
| `four_eyes_viewer` | `four_eyes_view` | Read workflow views |
| `four_eyes_creator` | `four_eyes_submit` | Submit inactive candidates |
| `four_eyes_reviewer` | `four_eyes_decide` | Review another identity's candidate |
| `four_eyes_operator` | `four_eyes_operate` | Gate controls and reconciliation |

Viewer inherits `ess_user`; other workflow roles inherit viewer. Assign creator
and reviewer to different authenticated users. Inspect effective inherited roles,
capabilities and site ACL overrides. Do not grant native ES mutation, installation
or private KV-write access. `admin` and `sc_admin` already have all app capabilities
and are not least-privilege test identities. Never assign `splunk-system-role` to
humans to imitate the handler's server-side system context.

Auditing for the four `four_eyes_*` capabilities alone is not enough: any role
holding `admin_all_objects` is treated as holding all four, whatever
`authorize.conf` grants it. Review that capability as part of this step. It does
not weaken independent review — see
[Limitations](LIMITATIONS.md#enforcement-boundary).

## 5. Verify readiness and choose gate policy

First inspect the read-only runtime identity route as an authenticated user,
**before** invoking health or other workflow operations:

```text
GET /servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/
```

Require `content_app_id=DA-four_eyes_for_splunk_es`,
`content_app_version=0.10.3` and the six `four_eyes_*` collection names listed
below. If these fields are missing or stale after an update, reload/restart the
persistent runtime using the approved maintenance procedure before any health
call; stale health code can create retired collection definitions.
`content_app_version` is the expected content contract version, not a read of
the installed content app. Verify the installed version separately via app
metadata. The workflow package carries an incremented `[install] build` for
static-cache invalidation; verify an existing browser session loads the new
JavaScript as well as testing a fresh session.

Then inspect the app health route as an authenticated user:

```text
GET /servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval/health
```

Require `ok=true`, version 0.10.3 and readiness of the six collections:
`four_eyes_requests`, `four_eyes_events`, `four_eyes_nonces`, `four_eyes_claims`,
`four_eyes_control` and `four_eyes_search_drafts`. This read
can create missing app-owned collection definitions; it is not side-effect-free
and does not establish native ES eligibility.

The activation gate is **open by default**. If target qualification must precede
activation, explicitly disable it before allowing approvals. Operator routes under
`/servicesNS/nobody/four_eyes_for_splunk_es/four_eyes_approval`:

```text
GET  /gate/contract
GET  /gate/status
POST /gate/disable    {"reason":"Test target qualification pending"}
POST /gate/enable     {"fingerprint":"<current contract fingerprint>","evidence_reference":"<your evaluation reference>"}
POST /reconcile       {"request_id":"<request key>"}
```

All five require `four_eyes_operate`. `POST /gate/enable` rejects an empty
`evidence_reference` and one longer than 512 characters, and the fingerprint must
be the one `GET /gate/contract` reports at that moment. An explicit disable
persists across app/contract changes; an explicit enable does not, because the
acknowledgement it writes expires — see
[Limitations](LIMITATIONS.md#gate-and-upgrades). The gate controls only
app-driven activation, not native/admin writes.

`POST /reconcile` is the only way to run the recovery that
[Limitations](LIMITATIONS.md#uncertain-outcomes-and-conflicts) describes. It
takes the `_key` of one request, is a write rather than a passive check, and no
dashboard offers a control for it. Read that section before calling it: for most
states reconciliation deliberately observes and changes nothing.

See [Usage](USAGE.md) for a first separate-identity evaluation, and
[Limitations](LIMITATIONS.md) before recovery.

## REST endpoints the app registers

The app registers two persistent REST handlers. Both require an authenticated
Splunk session.

| Endpoint | Methods | Purpose |
| --- | --- | --- |
| `four_eyes_approval` | GET, POST | Readiness, identity, gate control, reconciliation and the routes the views read |
| `four_eyes_approval_action` | POST | Executes one token-bound action: `/submit`, `/decide`, `/draft/save`, `/builder/submit` |

Only the routes listed in this guide are meant to be called directly. The rest
carry the dashboards: `four_eyes_approval_action` is reached exclusively through
the `foureyesaction` search command, which forwards the signed-in user's own
session, and the remaining `four_eyes_approval` routes serve the Studio views.
An operator inventorying or restricting the installed REST surface should expect
both names.

## Action-token retention

`four_eyes_nonces` holds the short-lived one-time tokens that bind a dashboard
action to a signed-in identity. Each token expires 5 minutes after it is issued,
and its record is kept for a further 60 minutes of post-expiry evidence. When the
app issues new tokens, it first deletes the nonce records whose own expiry is
older than that retention boundary, so the collection stays bounded by the tokens
minted during one retention window instead of growing with every dashboard
refresh. No scheduled search and no additional endpoint is involved; pruning
happens on the two authenticated token routes the app already uses — the carrier
route that mints submit tokens, and the decision-token route the approval queue
reads. On the carrier route it runs only for identities that may submit, since
only those are issued tokens there; a reviewer prunes through the decision-token
route instead.

Pruning never removes decision evidence. A spent token is recorded by a
create-once claim in `four_eyes_claims` and by the audit events in
`four_eyes_events`; those collections are never pruned, and the claim — not the
nonce record — is what makes a token unusable a second time. A token whose record
has been retired is rejected like an expired one.

Read-only views (overview, operations, system status) refresh through the same
carrier route in a status-only mode that reports the gate and never mints a
token, so repeated status loads add no records at all.

## Existing evaluation installations

Back up previous evaluation apps, configuration, ACLs, KV data and ES detection
version history separately before installing. Those backups are not product app
IDs, active collections or compatibility aliases in the new namespace. No old
requests, claims, tokens or gate acknowledgements are silently imported.

Install and enroll `DA-four_eyes_for_splunk_es` for this product. Do not rename an
existing content app or blindly rename, move, overwrite or recreate existing
detections to make them appear to belong to Four Eyes. Existing detections and
their version history remain separate; any migration requires an explicitly
planned and independently verified procedure. This installation guide does not
provide an automatic migration. Preserve old audit/export artifacts unchanged.
