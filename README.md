# Four Eyes for Splunk ES

> **Experimental — not for production use**
>
> This project explores ideas for a four-eyes approval workflow in Splunk
> Enterprise Security. It is under active development and intended for evaluation
> in isolated test environments only. It is not production-ready; features and
> behavior may change.

Create a detection, have a second person review it, and activate only the version
that was approved. Four Eyes for Splunk ES separates authoring and approval for
versioned Splunk Enterprise Security detections.

## What it does

- Stages a new detection version as **inactive** for review.
- Keeps the current active version running while an update awaits approval.
- Binds the review to the exact candidate content, ES version and hashes.
- Lets a different authenticated Splunk user approve or reject the candidate.
- Provides Dashboard Studio views for authoring, an SPL workshop, a review queue,
  audit information and operator status.

Submission alone does not activate a detection. Approval rechecks the candidate
and active base before activating the reviewed version. Rejection leaves it inactive.

## Before you try it

You need separately licensed Splunk Enterprise and Enterprise Security, Dashboard
Studio, a working KV Store and Python 3.13 for the shipped Splunk commands and REST
handlers. ES Detection Versioning must cover `DA-four_eyes_for_splunk_es`, the
Four Eyes Detections content app. The user interface and validation messages are
in English.

The integration makes one deliberate exception to using documented interfaces: the
**internal ES detection versioning and editor APIs** of `SA-Detections` and
`SA-ContentVersioning`, which it uses to read versioned detection content and
version state, to create and update detection versions, and to activate approved
versions. Every other Splunk or ES endpoint the app calls is a documented one.
This describes the current implementation. We are awaiting official publication of
these APIs and intend to move to officially published interfaces when they become
available; no vendor release date is assumed.
Evaluate the app for your exact Splunk/ES versions. Splunk Cloud and search-head clustering are not qualified.
This is not an instance-wide guard against administrators, host operators or other
privileged deployment paths. Read [Limitations](docs/LIMITATIONS.md).

The activation gate is **open by default** for otherwise valid independent
approvals. An operator can explicitly close it. This does not block native Splunk
administration outside the app.

## Getting started

1. Follow [Installation](docs/INSTALL.md) to build both app packages and install
   them in an isolated test environment.
2. Enroll the content app in ES Detection Versioning.
3. Assign separate non-admin author and reviewer identities and follow [Usage](docs/USAGE.md).

**Version: 0.10.3.** Both packages use the Four Eyes product namespace:

| Component | App ID | Package |
| --- | --- | --- |
| Workflow | `four_eyes_for_splunk_es` | `four_eyes_for_splunk_es-0.10.3.spl` |
| Four Eyes Detections | `DA-four_eyes_for_splunk_es` | `DA-four_eyes_for_splunk_es-bootstrap-0.10.3.spl` |

Shipped roles, capabilities and KV collections use the `four_eyes_` prefix.
Search commands are `foureyescarrier`, `foureyesnonce`, `foureyesbuilder` and
`foureyesaction`. New detection stanzas use `Four Eyes - <name> - Rule`.
Previous evaluation installations and data are separate backups, not identities
or state reused by this product. Existing detections are never blindly renamed
or migrated; see [Installation](docs/INSTALL.md).

## Documentation and contributions

[Documentation](docs/README.md) · [Development](docs/DEVELOPMENT.md) ·
[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

This GitHub repository is the canonical home of Four Eyes for Splunk ES. Use
GitHub Issues for bugs or ideas. Do not include credentials, production detections
or private environment data. For vulnerabilities, follow [Security](SECURITY.md).

## License

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and
[provenance](docs/PROVENANCE.md). Splunk software is not included. This is an
independent community experiment, not a Splunk-supported or endorsed product.
