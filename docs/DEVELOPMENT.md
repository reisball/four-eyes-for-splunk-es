# Development

Run from the repository root using Python 3.12 and Node.js. Core tests use
`unittest` and Node built-ins; they do not require Splunk credentials. The shipped
Splunk commands and REST handlers separately require Python 3.13.

## Checks

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
python3 scripts/check_public_source.py
find app/four_eyes_for_splunk_es/appserver/static scripts tests -type f \( -name '*.js' -o -name '*.cjs' \) -print0 | xargs -0 -n1 node --check
git diff --check
```

These are synthetic local tests, not installed ES qualification. Optional browser
harnesses require separately available browser tooling and must use disposable
synthetic fixtures, not a live/personal browser session. AppInspect is a separate
static tool and does not certify Cloud compatibility.

## Measure ledger scaling

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/measure_scaling.py --detections 20,60,500
PYTHONDONTWRITEBYTECODE=1 python3 scripts/measure_scaling.py --detections 500 --revisions 2
```

The harness approves detections against an in-memory KV Store and ES stand-in and
reports stored bytes, REST calls and latency per request as the ledger grows. It
never contacts a Splunk instance and says nothing about installed Splunk latency
or any vendor payload limit. `tests/test_ledger_scaling.py` runs a bounded version
of the same harness; keep it passing when changing request storage, artifact
serialization, KV lookups or builder verification.

## Build reproducibly

```sh
PYTHONDONTWRITEBYTECODE=1 python3 scripts/build_spl.py --output /tmp/four-eyes-one.spl
PYTHONDONTWRITEBYTECODE=1 python3 scripts/build_spl.py --output /tmp/four-eyes-two.spl
cmp /tmp/four-eyes-one.spl /tmp/four-eyes-two.spl
PYTHONDONTWRITEBYTECODE=1 python3 scripts/build_content_app_bootstrap.py
```

Use unused output paths. The builder normalizes tar/gzip metadata and rejects
caches, compiled Python and development dependencies. `PYTHONDONTWRITEBYTECODE=1`
does not remove pre-existing caches. Inspect before removing known generated files.
Keep package validation output and environment-specific evidence outside release
source. The installable app and bootstrap are separate from immutable per-request
audit/export artifacts; do not change their serialization casually.

A per-request artifact contains the reviewed detection, not every approved one.
The complete approved content app, before and after the change, is bound by the
`content_base_sha256` and `content_models_sha256` commitment in the artifact
manifest, which the request's own hashes and immutable key carry. The artifact is
deterministic from the stored record alone, so it is never stored beside its own
inputs, and no unchanged detection is copied into another request.

## Code layout

- `app/four_eyes_for_splunk_es/bin/`: model validation, workflow, claims, gate,
  native ES delivery and authenticated REST/search-command transport.
- `app/four_eyes_for_splunk_es/lib/`: the vendored Splunk Enterprise SDK for Python,
  which version 2 of the custom search command protocol needs; see
  [docs/PROVENANCE.md](PROVENANCE.md). Keep it unmodified and keep `bin/` first-party.
- `app/four_eyes_for_splunk_es/default/`: configuration, roles and Studio views.
- `app/four_eyes_for_splunk_es/metadata/`: object and collection ACLs.
- `app/four_eyes_for_splunk_es/appserver/static/`: Studio visualizations.
- `scripts/`: package builders, editor sources and auxiliary tools.
- `tests/`: synthetic Python/Node regressions and browser fixtures.

## Browser asset identities

Studio visualization resources use versioned type IDs ending in `_v0103` for this
release. Keep each folder, `visualizations.conf` stanza, metadata stanza and Studio
type reference aligned. For a later release that changes a visualization, use a
new resource ID and update those references together. Splunk Web can cache these
assets for a year under URLs keyed to the platform build; changing only the app
build does not guarantee a different resource URL. Verify the emitted native URLs
and returned source in a browser with cached previous resources.

Any change under `app/four_eyes_for_splunk_es/appserver/static/` must raise
`[install] build` in `default/app.conf` in the same commit, because that value is
what [Installation](INSTALL.md) promises for static-cache invalidation.
`tests/test_release_contract.py` pins the shipped build next to a digest of those
assets, so a changed asset fails the suite until the build, `STATIC_ASSET_BUILD`
and `STATIC_ASSET_SHA256` all move together. The guard fires on the change, not
on the release: it cannot tell a re-pin from a bump, so raise the build rather
than only refreshing the digest.

Edit shared SPL editor source in `scripts/spl_editor.js`, then regenerate embedded
copies with `python3 scripts/sync_spl_editor.py` and review both diffs. Do not run
that rewriting command merely to inspect the source.

`scripts/verify_systemstatus.py` is an optional live operator tool, **not** a local
check. It needs `requests`, explicit `--url`, `--expected-user`, `--output` outside
the repository, and `SPLUNK_API_TOKEN`. It dispatches real searches and produces
private output. Never invoke it automatically as CI or to prove an offline pass.

Use workflow app ID `four_eyes_for_splunk_es` and content-app ID
`DA-four_eyes_for_splunk_es`, both version 0.10.3. The bootstrap output is
`dist/DA-four_eyes_for_splunk_es-bootstrap-0.10.3.spl`; the workflow output is
`dist/four_eyes_for_splunk_es-0.10.3.spl`.

Use `four_eyes_` for shipped role, capability and KV names. Registered commands
are `foureyescarrier`, `foureyesnonce`, `foureyesbuilder` and `foureyesaction`;
new detection stanzas use `Four Eyes - <name> - Rule`. Do not introduce old
product namespace aliases or silently import previous evaluation state. Changes
to hash, claim or serialization contracts require focused regression coverage.
See [Contributing](../CONTRIBUTING.md).
