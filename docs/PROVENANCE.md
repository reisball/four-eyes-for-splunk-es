# License and provenance

First-party Four Eyes for Splunk ES source is distributed under Apache-2.0; the root LICENSE and NOTICE
are also shipped with the workflow app. This does not relicense Splunk or any
separately installed dependency.

## Referenced projects and runtime contracts

- The internal detection-model shape was informed by
  [splunk/security_content](https://github.com/splunk/security_content/tree/a02c60b2c7f132dda85c7e65b898317d1e9b97a9)
  (Apache-2.0). Four Eyes does not distribute that project's detection catalog or promise
  compatibility with its current schema. The reference and attribution are retained
  in NOTICE and the source.
- The internal Splunk Python package (`splunk`), Dashboard Studio modules and ES APIs
  are provided by the operator's separately licensed Splunk installation, not vendored
  here. Native module references document integration research; no proprietary Splunk
  module is shipped by this repository.
- The Splunk Enterprise SDK for Python (`splunklib`) is the single exception. Version 2
  of the custom search command protocol requires it and the Splunk platform does not
  ship it, so an unmodified copy of `splunklib` 2.1.1 is vendored at
  `app/four_eyes_for_splunk_es/lib/splunklib`. It comes from the `splunk-sdk` 2.1.1
  source distribution
  (sha256 `46300d52f09e0aed7e5962ce2ba08ef54421ffb3a538c6af6164dcbf9f075faa`,
  [splunk/splunk-sdk-python](https://github.com/splunk/splunk-sdk-python)) and is
  licensed under the Apache License, Version 2.0. Its license text ships beside it as
  `lib/LICENSE-splunk-sdk-python.txt` and NOTICE carries the attribution. The vendored
  tree hashes to
  `48a9d1b298f939afa5baa47d81d3df19b9d77fd9b6f34e5f1a8bbf815c75905f`, which
  `tests/test_package_layout.py` recomputes so that local edits to it cannot pass
  unnoticed.
- Four Eyes visualization JavaScript is project source, not a bundled external editor
  or SDK. Python workflow tests use the standard library. Some optional browser and
  operator checks require external packages; see the development guide.
- Splunk AppInspect is a separately installed validation tool. Its report output
  is evidence about named artifacts, not a license grant or Cloud certification.

The Splunk Enterprise SDK for Python is the only third-party runtime dependency
bundled with the app; no other one is.
When adding copied or transformed third-party material, retain its license and
notices, document origin/modifications, and include required notices in every
standalone package containing that material.
