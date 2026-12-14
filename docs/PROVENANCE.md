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
- Splunk Python modules (`splunk`, `splunklib` where referenced), Dashboard Studio
  modules and ES APIs are provided by the operator's separately licensed Splunk
  installation, not vendored here. Native module references document integration
  research; no proprietary Splunk module is shipped by this repository.
- Four Eyes visualization JavaScript is project source, not a bundled external editor
  or SDK. Python workflow tests use the standard library. Some optional browser and
  operator checks require external packages; see the development guide.
- Splunk AppInspect is a separately installed validation tool. Its report output
  is evidence about named artifacts, not a license grant or Cloud certification.

Third-party runtime dependencies are not bundled with the app.
When adding copied or transformed third-party material, retain its license and
notices, document origin/modifications, and include required notices in every
standalone package containing that material.
