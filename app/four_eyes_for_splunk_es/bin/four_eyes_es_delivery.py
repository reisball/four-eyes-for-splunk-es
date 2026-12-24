"""Version-aware Enterprise Security delivery for reviewed Four Eyes candidates."""

import hashlib
import json
from urllib.parse import quote

try:
    import splunk.rest as splunk_rest
except ImportError:  # Allows pure unit tests outside Splunk.
    splunk_rest = None

from four_eyes_dac import CONTENT_APP_ID, _conf_value, canonical_json, serialize_savedsearch, stanza_name


EDITOR_BASE = "/servicesNS/nobody/SA-Detections/detection_editor"
VERSIONING_BASE = "/servicesNS/nobody/SA-ContentVersioning/content_versioning"
MANAGED_EXCLUSIONS = {"action.correlationsearch.metadata", "disabled", "name"}
OPTIONAL_MANAGED_FIELDS = {
    "alert_type", "alert_comparator", "alert_threshold",
    "alert.suppress", "alert.suppress.period", "alert.suppress.fields",
    "schedule_priority",
}
OMITTED_MANAGED_DEFAULTS = {
    "action.notable": "0",
    "action.risk": "0",
    "action.risk.param._risk_score": "0",
    "alert.digest_mode": "1",
    "schedule_window": "0",
    # ES 8.7 omits this native default from versioned editor responses.
    # Non-default expected priorities still hash differently and fail closed.
    "schedule_priority": "default",
}
OMITTED_MANAGED_ALIASES = {
    "alert_type": "counttype",
    "alert_comparator": "relation",
    "alert_threshold": "quantity",
}


class ESDeliveryError(ValueError):
    """Base class for fail-closed ES delivery failures."""


class ESDeliveryConflict(ESDeliveryError):
    """The reviewed candidate no longer matches ES state."""


class ESDeliveryUnavailable(ESDeliveryError):
    """The ES API could not provide a trustworthy answer."""


class ESPostActivationConflict(ESDeliveryError):
    """ES accepted activation, but the running content could not be verified.

    Raised only after the native activation request, so the reviewed version may
    already be running. It is never a pre-activation refusal.
    """


def _json(value):
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value or "{}")
    except (TypeError, ValueError) as exc:
        raise ESDeliveryUnavailable("ES returned malformed JSON.") from exc


def _entry_content(body):
    entries = body.get("entry") if isinstance(body, dict) else None
    if not isinstance(entries, list) or len(entries) != 1:
        raise ESDeliveryUnavailable("ES did not return exactly one detection.")
    content = entries[0].get("content")
    if not isinstance(content, dict):
        raise ESDeliveryUnavailable("ES detection content is missing.")
    return content


def _metadata(content):
    value = content.get("action.correlationsearch.metadata")
    if isinstance(value, dict):
        metadata = value
    else:
        try:
            metadata = json.loads(value or "{}")
        except (TypeError, ValueError) as exc:
            raise ESDeliveryConflict("ES detection metadata is malformed.") from exc
    if not isinstance(metadata, dict):
        raise ESDeliveryConflict("ES detection metadata is not an object.")
    return metadata


def _boolean(value):
    if value is True or str(value).strip().lower() in {"1", "true"}:
        return True
    if value is False or str(value).strip().lower() in {"0", "false"}:
        return False
    raise ESDeliveryConflict("ES returned an invalid disabled state.")


def _normalized(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return canonical_json(value)
    return str(value).strip()


def parse_savedsearch_fields(model):
    """Invert Four Eyes's own deterministic one-stanza serializer."""
    conf = serialize_savedsearch(model)
    # str.splitlines() would also break on U+0085, U+2028 and U+2029, which a
    # reviewed value may legitimately contain; the serializer only emits "\n".
    lines = conf[:-1].split("\n")
    if not lines or lines[0] != "[%s]" % stanza_name(model):
        raise ESDeliveryConflict("Four Eyes generated an unexpected saved-search stanza.")
    fields = {}
    current = ""
    continued = False
    for line in lines[1:]:
        if continued:
            # Continuations carry the serializer's own four-space indent; the
            # rest of the line is value content, including further indentation.
            if not line.startswith("    "):
                raise ESDeliveryConflict("Four Eyes generated an orphan CONF continuation.")
            value, append = line[4:], True
        elif " = " in line:
            current, value = line.split(" = ", 1)
            append = False
        else:
            raise ESDeliveryConflict("Four Eyes generated malformed saved-search CONF.")
        continued = value.endswith(" \\")
        if continued:
            value = value[:-2]
        fields[current] = fields[current] + "\n" + value if append else value
    if continued:
        raise ESDeliveryConflict("Four Eyes generated a dangling CONF continuation.")
    # Fail closed unless the parsed fields reproduce the reviewed CONF exactly,
    # so a conversion defect cannot stay invisible to the managed hashes.
    rebuilt = "\n".join(
        ["[%s]" % stanza_name(model)]
        + ["%s = %s" % (key, _conf_value(value)) for key, value in fields.items()]
    ) + "\n"
    if rebuilt != conf:
        raise ESDeliveryConflict("Four Eyes could not reproduce the reviewed saved-search CONF.")
    return fields


def managed_projection(content, expected_fields):
    projection = {}
    for key in sorted(set(expected_fields) - MANAGED_EXCLUSIONS):
        if key not in content:
            alias = OMITTED_MANAGED_ALIASES.get(key)
            if alias and alias in content:
                projection[key] = _normalized(content[alias])
            elif key in OMITTED_MANAGED_DEFAULTS:
                projection[key] = OMITTED_MANAGED_DEFAULTS[key]
            else:
                raise ESDeliveryConflict("ES version is missing reviewed field %s." % key)
        else:
            projection[key] = _normalized(content[key])
        # ES 8.7 represents a Finding without an entity by this exact sentinel.
        # Only an explicitly reviewed empty entity list may compare equal to it;
        # an actual entity, other score, or additional keys must still differ.
        if key == "action.notable.param._entities" and _normalized(expected_fields[key]) == "[]":
            try:
                entities = json.loads(projection[key])
            except (ValueError, TypeError):
                entities = None
            if canonical_json(entities) == canonical_json([{"risk_object_field": "N/A", "risk_object_type": "N/A", "risk_score": 0}]):
                projection[key] = "[]"
    return projection


def managed_hash(content, expected_fields):
    encoded = (canonical_json(managed_projection(content, expected_fields)) + "\n").encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _version_tuple(value):
    try:
        return tuple(int(part) for part in str(value).split("."))
    except ValueError as exc:
        raise ESDeliveryConflict("ES returned an invalid detection version.") from exc


def _walk_dicts(value):
    if isinstance(value, dict):
        yield value
        for nested in value.values():
            yield from _walk_dicts(nested)
    elif isinstance(value, list):
        for nested in value:
            yield from _walk_dicts(nested)


class SplunkESVersionDelivery:
    """Stage inactive ES versions and activate only the exact reviewed version."""

    def __init__(self, session_key, app_name=CONTENT_APP_ID, requester=None):
        self.session_key = session_key
        self.app_name = app_name
        self.requester = requester or self._splunk_request

    def _splunk_request(self, path, method="GET", getargs=None, payload=None):
        if splunk_rest is None:
            raise ESDeliveryUnavailable("Splunk REST runtime is unavailable.")
        request_args = {
            "sessionKey": self.session_key,
            "method": method,
            "getargs": getargs or {"output_mode": "json"},
            "raiseAllErrors": True,
        }
        if payload is not None:
            request_args["jsonargs"] = json.dumps(payload, ensure_ascii=True)
        try:
            _response, body = splunk_rest.simpleRequest(path, **request_args)
        except Exception as exc:
            raise ESDeliveryUnavailable("ES API request failed for %s." % path) from exc
        return _json(body)

    def _request(self, path, method="GET", getargs=None, payload=None):
        try:
            return _json(self.requester(path, method=method, getargs=getargs, payload=payload))
        except ESDeliveryError:
            raise
        except Exception as exc:
            raise ESDeliveryUnavailable("ES API request failed for %s." % path) from exc

    def preflight(self):
        activation = self._request(VERSIONING_BASE + "/activation")
        if (
            _boolean(activation.get("versioningActivated")) is not True
            or _boolean(activation.get("versioningInitialized")) is not True
        ):
            raise ESDeliveryConflict("ES detection versioning is not active and initialized.")
        apps = self._request(
            VERSIONING_BASE + "/versioning_apps",
            getargs={"output_mode": "json", "count": "0", "offset": "0"},
        )
        content = apps.get("content") if isinstance(apps, dict) else None
        pagination = apps.get("pagination") if isinstance(apps, dict) else None
        if not isinstance(content, list) or not isinstance(pagination, dict):
            raise ESDeliveryUnavailable("ES versioning-app response is malformed.")
        try:
            offset = int(pagination.get("offset"))
            total = int(pagination.get("total"))
        except (TypeError, ValueError) as exc:
            raise ESDeliveryUnavailable("ES versioning-app pagination is malformed.") from exc
        if offset != 0 or total != len(content):
            raise ESDeliveryUnavailable("ES versioning-app response is incomplete.")
        eligible = set()
        for item in content:
            if not isinstance(item, dict):
                raise ESDeliveryUnavailable("ES versioning-app entry is malformed.")
            if not item.get("name") or item.get("status") != "active":
                continue
            try:
                disabled = _boolean(item.get("disabled", False))
            except ESDeliveryConflict:
                continue
            if not disabled:
                eligible.add(str(item["name"]))
        if self.app_name not in eligible:
            raise ESDeliveryConflict("Target app %s is not enabled for ES versioning." % self.app_name)
        return {"app_name": self.app_name, "versioning": True}

    def _saved_search(self, name):
        path = "/servicesNS/nobody/%s/saved/searches/%s" % (
            quote(self.app_name, safe=""), quote(name, safe=""),
        )
        return _entry_content(self._request(path))

    def _version_state(self, name):
        body = self._request(
            VERSIONING_BASE + "/detection/version",
            getargs={
                "app_name": self.app_name,
                "stanza_name": name,
                "output_mode": "json",
            },
        )
        metadata = body.get("metadata") if isinstance(body, dict) else None
        if not isinstance(metadata, dict):
            raise ESDeliveryUnavailable("ES current-version metadata is missing.")
        version = str(metadata.get("version") or "")
        detection_id = str(metadata.get("detection_id") or "")
        version_hash = str(metadata.get("version_hash") or "")
        if not version or not detection_id or not version_hash:
            raise ESDeliveryConflict("ES current-version metadata is incomplete.")
        return metadata, _boolean(body.get("is_active"))

    def _version_summary(self, name):
        body = self._request(
            VERSIONING_BASE + "/content_management/detection/batch",
            method="POST",
            payload={"search_list": [{"stanza_name": name, "app_name": self.app_name}]},
        )
        detections = body.get("detections") if isinstance(body, dict) else None
        key = "%s:%s" % (name, self.app_name)
        summary = detections.get(key) if isinstance(detections, dict) else None
        if not isinstance(summary, dict) or int(body.get("matched_count", 0)) != 1:
            raise ESDeliveryUnavailable("ES did not return exactly one version summary.")
        if not summary.get("detection_id") or not summary.get("version") or not summary.get("latest_version"):
            raise ESDeliveryConflict("ES version summary is incomplete.")
        return summary

    def _editor_content(self, detection_id, version, name):
        body = self._request(
            EDITOR_BASE + "/detection/versioned",
            getargs={
                "app_name": self.app_name,
                "detection_id": detection_id,
                "version": version,
                "detection_name": name,
                "preserve_conf_fields": "true",
                "output_mode": "json",
            },
        )
        return _entry_content(body)

    def _metadata_candidates(self, detection_id):
        body = self._request(
            VERSIONING_BASE + "/detection/versions/metadata",
            getargs={
                "detection_id": detection_id,
                "app_name": self.app_name,
                "sort": "version",
                "dir": "desc",
                "count": 20,
                "output_mode": "json",
            },
        )
        content = body.get("content") if isinstance(body, dict) else None
        if isinstance(content, str):
            content = _json(content)
        if not isinstance(content, list):
            content = list(_walk_dicts(body))
        candidates = []
        for item in content:
            if not isinstance(item, dict):
                continue
            if str(item.get("detection_id") or "") != detection_id:
                continue
            version = item.get("version")
            if version:
                candidates.append(item)
        return candidates

    def _latest_metadata(self, detection_id):
        candidates = self._metadata_candidates(detection_id)
        if not candidates:
            raise ESDeliveryUnavailable("ES returned no version metadata for the staged detection.")
        return max(candidates, key=lambda item: _version_tuple(item["version"]))

    @staticmethod
    def _binding(content, expected_fields, previous_active_version="", previous_active_hash=""):
        metadata = _metadata(content)
        version = str(metadata.get("version") or "")
        detection_id = str(metadata.get("detection_id") or "")
        version_hash = str(metadata.get("version_hash") or "")
        if not version or not detection_id or not version_hash:
            raise ESDeliveryConflict("ES version metadata is incomplete.")
        return {
            "es_detection_id": detection_id,
            "es_version": version,
            "es_version_hash": version_hash,
            "es_staged_content_hash": managed_hash(content, expected_fields),
            "es_previous_active_version": previous_active_version,
            "es_previous_active_hash": previous_active_hash,
        }

    @staticmethod
    def _overlay(current, expected):
        result = dict(current)
        version_metadata = result.get("action.correlationsearch.metadata")
        for key in list(result):
            if (
                key in expected
                or key in OPTIONAL_MANAGED_FIELDS
                or key.startswith("action.notable.param.")
                or key.startswith("action.risk.param.")
            ):
                result.pop(key, None)
        result.update(expected)
        result["action.correlationsearch.metadata"] = version_metadata
        result["name"] = expected["name"]
        return result

    def stage(self, candidate, change_type, base_model=None, recover=False):
        self.preflight()
        model = candidate["model"]
        name = stanza_name(model)
        expected = parse_savedsearch_fields(model)
        expected["name"] = name
        if _boolean(expected.get("disabled")) is not True:
            raise ESDeliveryConflict("Four Eyes candidates must be staged disabled.")

        previous_version = ""
        previous_hash = ""
        if change_type == "create":
            candidates = self._metadata_candidates(model["id"]) if recover else []
            if candidates:
                latest = max(candidates, key=lambda item: _version_tuple(item["version"]))
                staged = self._editor_content(model["id"], str(latest["version"]), name)
                if _boolean(staged.get("disabled")) is not True:
                    raise ESDeliveryConflict("Recovered ES create is already active.")
                if managed_hash(staged, expected) != managed_hash(expected, expected):
                    raise ESDeliveryConflict("Recovered ES create differs from the reviewed candidate.")
                current_metadata, current_active = self._version_state(name)
                current = self._saved_search(name)
                if current_active or _boolean(current.get("disabled")) is not True:
                    raise ESDeliveryConflict("Recovered ES create has an active or ambiguous base.")
                if (
                    str(current_metadata.get("detection_id") or "") != model["id"]
                    or str(current_metadata.get("version") or "") != str(latest["version"])
                ):
                    raise ESDeliveryConflict("Recovered ES create no longer matches the latest version.")
            else:
                self._request(
                    EDITOR_BASE + "/detection/versioned",
                    method="POST",
                    getargs={"app_name": self.app_name, "is_new": "true"},
                    payload=expected,
                )
                latest = self._latest_metadata(model["id"])
                staged = self._editor_content(model["id"], str(latest["version"]), name)
                current_metadata, current_active = self._version_state(name)
                current = self._saved_search(name)
                if current_active or _boolean(current.get("disabled")) is not True:
                    raise ESDeliveryConflict("New ES create is active or ambiguous after staging.")
                if (
                    str(current_metadata.get("detection_id") or "") != model["id"]
                    or str(current_metadata.get("version") or "") != str(latest["version"])
                ):
                    raise ESDeliveryConflict("New ES create no longer matches the latest version.")
        elif change_type == "update":
            if not isinstance(base_model, dict):
                raise ESDeliveryConflict("Update requires a complete canonical ES base model.")
            active_summary = self._version_summary(name)
            previous_version = str(active_summary.get("version") or "")
            active = self._editor_content(model["id"], previous_version, name)
            active_metadata = _metadata(active)
            if str(active_metadata.get("detection_id") or "") != model["id"]:
                raise ESDeliveryConflict("The active ES detection UUID does not match the reviewed base.")
            saved_active = self._saved_search(name)
            if (
                not previous_version
                or str(active_metadata.get("version") or "") != previous_version
                or str(active_summary.get("detection_id") or "") != model["id"]
                or _boolean(saved_active.get("disabled"))
            ):
                raise ESDeliveryConflict("Update requires an active ES base version.")
            base_expected = parse_savedsearch_fields(base_model)
            previous_hash = managed_hash(active, base_expected)
            if managed_hash(active, base_expected) != managed_hash(base_expected, base_expected):
                raise ESDeliveryConflict("The active ES base differs from the supplied canonical base.")
            candidates = self._metadata_candidates(model["id"]) if recover else []
            latest = max(candidates, key=lambda item: _version_tuple(item["version"])) if candidates else None
            if latest and _version_tuple(latest["version"]) > _version_tuple(previous_version):
                staged = self._editor_content(model["id"], str(latest["version"]), name)
                if _boolean(staged.get("disabled")) is not True:
                    raise ESDeliveryConflict("Recovered ES update is already active.")
                if managed_hash(staged, expected) != managed_hash(expected, expected):
                    raise ESDeliveryConflict("Recovered ES update differs from the reviewed candidate.")
            else:
                self._request(
                    EDITOR_BASE + "/detection/versioned",
                    method="POST",
                    getargs={"app_name": self.app_name},
                    payload=self._overlay(active, expected),
                )
                latest = self._latest_metadata(model["id"])
                staged = self._editor_content(model["id"], str(latest["version"]), name)
            latest_metadata = self._latest_metadata(model["id"])
            summary = self._version_summary(name)
            still_active = self._saved_search(name)
            staged_metadata = _metadata(staged)
            if _boolean(still_active.get("disabled")):
                raise ESDeliveryConflict("Staging changed the running ES base version.")
            if (
                str(latest_metadata.get("detection_id") or "") != model["id"]
                or str(latest_metadata.get("version") or "") != str(staged_metadata.get("version") or "")
                or str(latest_metadata.get("version_hash") or "") != str(staged_metadata.get("version_hash") or "")
                or str(summary.get("detection_id") or "") != model["id"]
                or str(summary.get("version") or "") != previous_version
                or str(summary.get("latest_version") or "") != str(staged_metadata.get("version") or "")
            ):
                raise ESDeliveryConflict("ES version summary is ambiguous after staging.")
        else:
            raise ESDeliveryConflict("Unsupported Four Eyes change type for ES staging.")

        if _boolean(staged.get("disabled")) is not True:
            raise ESDeliveryConflict("The staged ES version is unexpectedly active.")
        if managed_hash(staged, expected) != managed_hash(expected, expected):
            raise ESDeliveryConflict("The staged ES version differs from the reviewed candidate.")
        binding = self._binding(staged, expected, previous_version, previous_hash)
        if binding["es_detection_id"] != model["id"]:
            raise ESDeliveryConflict("ES rewrote the reviewed detection UUID.")
        binding["es_stanza_name"] = name
        return binding

    def verify_staged(self, record, candidate):
        expected = parse_savedsearch_fields(candidate["model"])
        stanza = str(record.get("es_stanza_name") or stanza_name(candidate["model"]))
        content = self._editor_content(
            record["es_detection_id"], record["es_version"], stanza
        )
        metadata = _metadata(content)
        if str(metadata.get("detection_id") or "") != record.get("es_detection_id"):
            raise ESDeliveryConflict("The reviewed ES detection identity changed.")
        if _boolean(content.get("disabled")) is not True:
            raise ESDeliveryConflict("The reviewed ES version is no longer inactive.")
        if str(metadata.get("version_hash") or "") != record.get("es_version_hash"):
            raise ESDeliveryConflict("The reviewed ES version hash changed.")
        if managed_hash(content, expected) != record.get("es_staged_content_hash"):
            raise ESDeliveryConflict("The reviewed ES version content changed.")
        previous = str(record.get("es_previous_active_version") or "")
        if previous:
            latest_metadata = self._latest_metadata(record["es_detection_id"])
            if (
                str(latest_metadata.get("detection_id") or "") != record.get("es_detection_id")
                or str(latest_metadata.get("version") or "") != record.get("es_version")
                or str(latest_metadata.get("version_hash") or "") != record.get("es_version_hash")
            ):
                raise ESDeliveryConflict("A different ES version replaced the reviewed staging target.")
            summary = self._version_summary(stanza)
            saved_active = self._saved_search(stanza)
            if _boolean(saved_active.get("disabled")):
                raise ESDeliveryConflict("The previously active ES version was disabled.")
            base_expected = parse_savedsearch_fields(json.loads(record["base_model"]))
            active = self._editor_content(record["es_detection_id"], previous, stanza)
            if managed_hash(active, base_expected) != record.get("es_previous_active_hash"):
                raise ESDeliveryConflict("The previously active ES version changed.")
            if (
                str(_metadata(active).get("version") or "") != previous
                or str(summary.get("version") or "") != previous
                or str(summary.get("latest_version") or "") != record.get("es_version")
            ):
                raise ESDeliveryConflict("A different ES version became active before approval.")
        else:
            latest_metadata, latest_active = self._version_state(stanza)
            if (
                str(latest_metadata.get("detection_id") or "") != record.get("es_detection_id")
                or str(latest_metadata.get("version") or "") != record.get("es_version")
                or str(latest_metadata.get("version_hash") or "") != record.get("es_version_hash")
            ):
                raise ESDeliveryConflict("A different ES version replaced the reviewed staging target.")
            current = self._saved_search(stanza)
            if latest_active or _boolean(current.get("disabled")) is not True:
                raise ESDeliveryConflict("The new ES detection became active outside Four Eyes.")
        return {"verified": True, "version": record["es_version"]}

    def activate(self, record, candidate):
        self.verify_staged(record, candidate)
        stanza = str(record.get("es_stanza_name") or stanza_name(candidate["model"]))
        self._request(
            VERSIONING_BASE + "/detection/activation/" + quote(stanza, safe=""),
            method="POST",
            payload={
                "app": record["app_name"],
                "action": "on",
                "detection_id": record["es_detection_id"],
                "version": record["es_version"],
            },
        )
        try:
            active_metadata, active_state = self._version_state(stanza)
            active = self._editor_content(record["es_detection_id"], record["es_version"], stanza)
            saved_active = self._saved_search(stanza)
            expected = parse_savedsearch_fields(candidate["model"])
            if not active_state or _boolean(saved_active.get("disabled")):
                raise ESDeliveryUnavailable("ES accepted activation but the saved search is still disabled.")
            if (
                str(active_metadata.get("version") or "") != record["es_version"]
                or str(active_metadata.get("detection_id") or "") != record["es_detection_id"]
                or str(active_metadata.get("version_hash") or "") != record["es_version_hash"]
            ):
                raise ESDeliveryUnavailable("ES accepted activation but a different version is active.")
            if managed_hash(active, expected) != record["es_staged_content_hash"]:
                raise ESDeliveryConflict("The activated ES content differs from the reviewed candidate.")
        except ESDeliveryConflict as exc:
            raise ESPostActivationConflict(
                "ES accepted activation but the running content could not be verified: %s" % exc
            ) from exc
        return {
            "es_active_version": record["es_version"],
            "es_activation_verified": True,
        }

    def verify_active(self, record, candidate):
        stanza = str(record.get("es_stanza_name") or stanza_name(candidate["model"]))
        active_metadata, active_state = self._version_state(stanza)
        active = self._editor_content(record["es_detection_id"], record["es_version"], stanza)
        saved_active = self._saved_search(stanza)
        expected = parse_savedsearch_fields(candidate["model"])
        return (
            active_state
            and not _boolean(saved_active.get("disabled"))
            and str(active_metadata.get("version") or "") == record.get("es_version")
            and str(active_metadata.get("detection_id") or "") == record.get("es_detection_id")
            and str(active_metadata.get("version_hash") or "") == record.get("es_version_hash")
            and managed_hash(active, expected) == record.get("es_staged_content_hash")
        )
