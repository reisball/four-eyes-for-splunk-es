# Contributing

Contributions are welcome. Keep changes small, reviewable, and tied to a
tracked problem. Four Eyes for Splunk ES mediates privileged ES writes;
changes to identity, approval, version binding, or recovery need explicit
reasoning and focused regression coverage.

## Workflow

This GitHub repository is the canonical home for source, issues, and pull requests.

1. Search existing issues before opening a new one.
2. Create or agree on an issue before implementation. Describe the problem,
   scope, non-goals, and observable acceptance criteria.
3. Work on an issue branch, for example `fix/42-version-readback`.
4. Add focused tests and update the relevant [documentation](docs/README.md).
5. Run the local checks in [Development](docs/DEVELOPMENT.md). Include actual
   commands and results, not only a statement that checks passed.
6. Open a pull request referencing the issue. Explain behavior, risks,
   verification, compatibility assumptions, and any untested paths.

Use concise commits such as:

```text
fix(workflow): Validate exact version read-back. Refs #42
docs(install): Clarify content-app enrollment. Refs #42
```

Use `Closes #42` only when the pull request is intended and approved to close
the issue. Separate packaging/static results from installed runtime evidence;
local static results do not establish installed runtime compatibility.

## Review boundaries

Preserve authenticated proposer/reviewer separation, exact candidate and active
base binding, disabled staging, and fail-closed drift checks. Do not replace
ES-version-aware delivery with direct saved-search writes. Explain changes to
default-open activation-gate semantics and persistent claims explicitly.

A local test run must not install apps, contact live Splunk, enroll apps in ES
versioning, change roles, activate detections, or delete workflow records.
Live acceptance requires a separately agreed target, identities, fixtures,
cleanup, and preservation plan. Do not widen native ES mutation permissions
for creators or reviewers to make a test pass.

## Security and test data

Never submit passwords, tokens, private keys, session cookies, real detection
exports, raw production responses, or private environment files. Use synthetic
fixtures, reserved domains, and documentation address ranges. Review generated
reports and packages before sharing them.

Report vulnerabilities through [SECURITY.md](SECURITY.md), not through public
issues or pull requests. Known privileged-admin bypass and platform
qualification limits are documented boundaries, not claims of global
enforcement.
