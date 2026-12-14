# Security

Four Eyes for Splunk ES is **experimental and not for production use**. It handles
detection content and privileged ES operations inside an isolated evaluation
workflow. Read [Limitations](docs/LIMITATIONS.md) for its enforcement boundary,
default-open gate, upgrade behavior and recovery limitations.

## Reporting vulnerabilities

Do not put vulnerability details, credentials, production detection content or
private environment information in issues, pull requests or discussions.

In this GitHub repository, use **Security → Report a vulnerability** when
available. Sign in to GitHub to submit the report privately. If the button is
unavailable, open an issue only to ask for a private contact channel. Do not
include any vulnerability details or reproduction in that issue. No
response-time guarantee is implied by this policy.

A private report should include the affected version/commit, impact and minimal
synthetic reproduction. Security fixes target the current development branch;
there is no separate backport or maintenance promise for older versions.

## Operator responsibilities

Protect Splunk sessions, privileged accounts, inherited roles, app/KV ACLs,
backups and deployment access. Keep creator and reviewer identities separate.
The app does not enforce separation against administrators, host operators or
privileged native deployment paths. Payload encoding is not encryption; apply
appropriate search-job and audit visibility/retention controls.
