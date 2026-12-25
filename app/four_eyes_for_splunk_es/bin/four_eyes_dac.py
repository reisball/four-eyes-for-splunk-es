"""Deterministic Detection-as-Code validation, CONF serialization, and artifacts."""

import datetime as dt
import gzip
import hashlib
import io
import json
import math
import re
import tarfile
import uuid


# Names the detection content schema, not the ES approval contract the gate checks.
DETECTION_CONTRACT_PROFILE = "splunk-security-content-eventbased-v1"
SECURITY_DOMAINS = {"threat", "access", "audit", "network", "endpoint", "identity"}
ANALYTICS_TYPES = {"TTP", "Anomaly", "Correlation", "Hunting"}
RISK_TYPES = {"system", "user", "other"}
THREAT_TYPES = {
    "certificate_common_name", "certificate_organization", "certificate_serial",
    "certificate_unit", "command", "domain", "email_address", "email_subject",
    "file_hash", "file_name", "file_path", "http_user_agent", "ip_address",
    "process", "process_name", "parent_process", "parent_process_name",
    "process_hash", "registry_path", "registry_value_name", "registry_value_text",
    "service", "signature", "system", "tls_hash", "url",
}
PRODUCTS = ["Splunk Enterprise", "Splunk Enterprise Security", "Splunk Cloud"]
STATUS = {"production", "experimental", "deprecated"}
CONTENT_APP_ID = "DA-four_eyes_for_splunk_es"
CONTENT_APP_LABEL = "Four Eyes Detections"
CONTENT_APP_VERSION = "0.10.3"
CONTENT_MANIFEST_SCHEMA = "four-eyes-content-app-manifest-v2"
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$")
RELATIVE_TIME_RE = re.compile(r"^[+-]\d+(?:s|m|h|d|w|mon|q|y)(?:@(?:s|m|h|d|w|mon|q|y))?$")
MITRE_RE = re.compile(r"^T[1-9]\d{3}(?:\.\d{3})?$")


class DacValidationError(ValueError):
    pass


def canonical_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def sha256_bytes(value):
    return hashlib.sha256(value).hexdigest()


def _text(value, field, maximum=10000, required=True):
    if not isinstance(value, str):
        raise DacValidationError("%s must be a string." % field)
    # Newlines are serialized as explicit indented continuations; every other
    # ASCII control is unsafe in a CONF value or JSON-backed model field.
    if "\r" in value or any(ord(char) < 32 and char != "\n" for char in value):
        raise DacValidationError("%s contains a forbidden control character." % field)
    clean = value.strip()
    if required and not clean:
        raise DacValidationError("%s is required." % field)
    if len(clean) > maximum:
        raise DacValidationError("%s exceeds %d characters." % (field, maximum))
    return clean


def _list_of_text(value, field, minimum=0):
    if not isinstance(value, list) or len(value) < minimum:
        raise DacValidationError("%s must contain at least %d item(s)." % (field, minimum))
    result = [_text(item, "%s[]" % field, 2083) for item in value]
    if len(set(result)) != len(result):
        raise DacValidationError("%s contains duplicates." % field)
    return result


def _token_text(value, field):
    value = _text(value, field, 1000)
    # ES permits literal text; substitutions are optional, not a content-quality gate.
    return value


def _entity(value, field, message=False):
    allowed = {"field", "type", "score"} | ({"message"} if message else set())
    if not isinstance(value, dict) or set(value) != allowed:
        raise DacValidationError("%s has an invalid field set." % field)
    entity_field = _text(value["field"], field + ".field", 128)
    if not FIELD_RE.fullmatch(entity_field) and not (not message and entity_field == "N/A"):
        raise DacValidationError("%s.field is not a safe field name." % field)
    entity_type = value["type"]
    if entity_type not in RISK_TYPES:
        raise DacValidationError("%s.type must be system, user, or other." % field)
    score = value["score"] if value["score"] is not None else 0
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
        raise DacValidationError("%s.score must be a finite number." % field)
    result = {"field": entity_field, "type": entity_type, "score": score}
    if message:
        result["message"] = _token_text(value["message"], field + ".message")
    return result


def validate_model(source):
    if not isinstance(source, dict):
        raise DacValidationError("Detection model must be an object.")
    allowed = {
        "name", "id", "version", "creation_date", "modification_date", "author",
        "status", "description", "search", "how_to_implement",
        "known_false_positives", "security_domain", "data_source", "product",
        "type", "finding", "intermediate_findings", "threat_objects",
        "analytic_story", "mitre_attack_id", "asset_type", "category",
        "schedule", "custom_schedule", "execution",
    }
    unknown = sorted(set(source) - allowed)
    if unknown:
        raise DacValidationError("Unknown model fields: %s." % ", ".join(unknown))
    optional = {"how_to_implement": "", "known_false_positives": "", "data_source": [], "analytic_story": [], "asset_type": "", "category": "", "mitre_attack_id": [], "product": PRODUCTS}
    source = dict(source)
    for key, default in optional.items():
        source.setdefault(key, default)
    required = allowed - {"finding", "intermediate_findings", "threat_objects", "schedule", "execution"}
    missing = sorted(name for name in required if name not in source)
    if missing:
        raise DacValidationError("Missing model fields: %s." % ", ".join(missing))
    model = {
        "name": _text(source["name"], "name", 80),
        "id": _text(source["id"], "id", 36),
        "version": source["version"],
        "creation_date": _text(source["creation_date"], "creation_date", 10),
        "modification_date": _text(source["modification_date"], "modification_date", 10),
        "author": _text(source["author"], "author", 256),
        "status": source["status"],
        "description": _text(source["description"], "description", 10000),
        "search": _text(source["search"], "search", 262144),
        "how_to_implement": _text(source["how_to_implement"], "how_to_implement", 20000, required=False),
        "known_false_positives": _text(source["known_false_positives"], "known_false_positives", 20000, required=False),
        "security_domain": source["security_domain"],
        "data_source": _list_of_text(source["data_source"], "data_source"),
        "product": _list_of_text(source["product"], "product"),
        "type": source["type"],
        "analytic_story": _list_of_text(source["analytic_story"], "analytic_story"),
        "mitre_attack_id": _list_of_text(source["mitre_attack_id"], "mitre_attack_id"),
        "asset_type": _text(source["asset_type"], "asset_type", 128, required=False),
        "category": _text(source["category"], "category", 64, required=False),
        "schedule": source.get("schedule"),
    }
    if not UUID_RE.fullmatch(model["id"]):
        raise DacValidationError("id must be a UUID.")
    if isinstance(model["version"], bool) or not isinstance(model["version"], int) or model["version"] < 1:
        raise DacValidationError("version must be a positive integer.")
    for field in ("creation_date", "modification_date"):
        if not DATE_RE.fullmatch(model[field]):
            raise DacValidationError("%s must be YYYY-MM-DD." % field)
        try: dt.date.fromisoformat(model[field])
        except ValueError as exc: raise DacValidationError("%s is not a valid date." % field) from exc
    if model["status"] not in STATUS:
        raise DacValidationError("status is invalid.")
    if model["security_domain"] not in SECURITY_DOMAINS:
        raise DacValidationError("security_domain is invalid.")
    if model["type"] not in ANALYTICS_TYPES:
        raise DacValidationError("type is invalid.")
    if model["search"] != source["search"]:
        raise DacValidationError("search must not begin or end with whitespace.")
    if model["creation_date"] > model["modification_date"]:
        raise DacValidationError("modification_date precedes creation_date.")
    for attack_id in model["mitre_attack_id"]:
        if not MITRE_RE.fullmatch(attack_id):
            raise DacValidationError("Invalid MITRE ATT&CK ID: %s." % attack_id)

    if source.get("schedule") is not None:
        raise DacValidationError("Named schedule references cannot be resolved by this app; use custom_schedule.")
    schedule = source.get("custom_schedule")
    if not isinstance(schedule, dict) or set(schedule) != {"cron_schedule", "schedule_window", "earliest_time", "latest_time"}:
        raise DacValidationError("custom_schedule must contain cron_schedule, schedule_window, earliest_time, and latest_time.")
    cron = _text(schedule["cron_schedule"], "custom_schedule.cron_schedule", 128)
    if len(cron.split()) not in {5, 6} or any(c in cron for c in "\r\n[]="):
        raise DacValidationError("custom_schedule.cron_schedule is unsafe or malformed.")
    window = _text(schedule["schedule_window"], "custom_schedule.schedule_window", 16)
    if window != "auto" and not window.isdigit():
        raise DacValidationError("custom_schedule.schedule_window must be auto or digits.")
    earliest = _text(schedule["earliest_time"], "custom_schedule.earliest_time", 32)
    latest = _text(schedule["latest_time"], "custom_schedule.latest_time", 32)
    if (earliest != "0" and (not earliest or re.search(r"^rt[-.*]?|(?<!@\D)\d+$", earliest, re.I))) or not latest or re.search(r"^rt[-.*]?|(?<!@\D)\d+$", latest, re.I):
        raise DacValidationError("custom_schedule requires non-realtime Splunk time values (earliest may be 0).")
    model["custom_schedule"] = {"cron_schedule": cron, "schedule_window": window, "earliest_time": earliest, "latest_time": latest}

    finding = source.get("finding")
    intermediate = source.get("intermediate_findings")
    threats = source.get("threat_objects", [])
    if finding is not None:
        if not isinstance(finding, dict) or "title" not in finding or set(finding) - {"title", "entity"}:
            raise DacValidationError("finding requires title and an optional entity.")
        model["finding"] = {"title": _token_text(finding["title"], "finding.title"), "entity": _entity(finding["entity"], "finding.entity") if finding.get("entity") is not None else None}
    else: model["finding"] = None
    if intermediate is not None:
        if not isinstance(intermediate, dict) or set(intermediate) != {"entities"} or not isinstance(intermediate["entities"], list) or not intermediate["entities"]:
            raise DacValidationError("intermediate_findings.entities must be a non-empty array.")
        entities = [_entity(item, "intermediate_findings.entities[%d]" % i, True) for i, item in enumerate(intermediate["entities"])]
        if len({canonical_json(item) for item in entities}) != len(entities):
            raise DacValidationError("intermediate_findings.entities contains duplicates.")
        model["intermediate_findings"] = {"entities": entities}
    else: model["intermediate_findings"] = None
    if not isinstance(threats, list):
        raise DacValidationError("threat_objects must be an array.")
    normalized_threats = []
    for index, item in enumerate(threats):
        if not isinstance(item, dict) or set(item) != {"field", "type"}:
            raise DacValidationError("threat_objects[%d] must contain field and type." % index)
        field = _text(item["field"], "threat_objects[%d].field" % index, 128)
        if not FIELD_RE.fullmatch(field) or item["type"] not in THREAT_TYPES:
            raise DacValidationError("threat_objects[%d] is invalid." % index)
        normalized_threats.append({"field": field, "type": item["type"]})
    if len({canonical_json(item) for item in normalized_threats}) != len(normalized_threats):
        raise DacValidationError("threat_objects contains duplicates.")
    model["threat_objects"] = normalized_threats
    if "execution" in source:
        model["execution"] = validate_execution(source["execution"])
    return model


def validate_execution(value):
    # Four Eyes extension, not a field set claimed to be in the pinned public schema.
    required = {"severity", "comparator", "threshold", "throttle", "throttle_period", "throttle_fields", "schedule_priority"}
    if not isinstance(value, dict) or set(value) != required:
        raise DacValidationError("execution has an invalid field set.")
    out = dict(value)
    if out["severity"] not in {"informational", "low", "medium", "high", "critical"}:
        raise DacValidationError("execution.severity is invalid.")
    if out["comparator"] not in {"greater than", "less than", "equal to", "not equal to"}:
        raise DacValidationError("execution.comparator is invalid.")
    if type(out["threshold"]) is not int or not 0 <= out["threshold"] <= 2147483647:
        raise DacValidationError("execution.threshold must be a non-negative integer.")
    if type(out["throttle"]) is not bool:
        raise DacValidationError("execution.throttle must be boolean.")
    if out["schedule_priority"] not in {"default", "higher", "highest"}:
        raise DacValidationError("execution.schedule_priority is invalid.")
    out["throttle_period"] = _text(out["throttle_period"], "execution.throttle_period", 32, False)
    out["throttle_fields"] = _list_of_text(out["throttle_fields"], "execution.throttle_fields")
    if any(not FIELD_RE.fullmatch(field) for field in out["throttle_fields"]):
        raise DacValidationError("execution.throttle_fields contains an invalid field.")
    if out["throttle"]:
        if not re.fullmatch(r"[1-9][0-9]*(?:s|m|h|d)", out["throttle_period"]):
            raise DacValidationError("execution.throttle_period requires a positive duration, e.g. 5m.")
    elif out["throttle_period"] or out["throttle_fields"]:
        raise DacValidationError("Disabled throttle must not carry a duration or fields.")
    return out


def _conf_value(value):
    value = str(value)
    if "\r" in value or any(ord(char) < 32 and char != "\n" for char in value):
        raise DacValidationError("CONF value contains forbidden controls.")
    lines = value.split("\n")
    if any(line.endswith("\\") for line in lines):
        raise DacValidationError("CONF value line must not end with a backslash.")
    return " \\\n    ".join(lines)


def stanza_name(model):
    name = "Four Eyes - %s - Rule" % model["name"]
    if len(name) > 99 or any(c in name for c in "[]\r\n\x00"):
        raise DacValidationError("Generated stanza name is unsafe or exceeds 99 characters.")
    return name


def serialize_savedsearch(model):
    model = validate_model(model)
    schedule = model["custom_schedule"]
    annotations = {"analytic_story": model["analytic_story"], "mitre_attack": model["mitre_attack_id"]}
    metadata = {"detection_id": model["id"], "version": model["version"], "status": model["status"], "contract_profile": DETECTION_CONTRACT_PROFILE}
    fields = {
        "action.correlationsearch.enabled": "1",
        "action.correlationsearch.detection_type": "ebd",
        "action.correlationsearch.label": model["name"],
        "action.correlationsearch.annotations": canonical_json(annotations),
        "action.correlationsearch.metadata": canonical_json(metadata),
        "cron_schedule": schedule["cron_schedule"],
        "dispatch.earliest_time": schedule["earliest_time"],
        "dispatch.latest_time": schedule["latest_time"],
        "schedule_window": schedule["schedule_window"],
        "alert.digest_mode": "1",
        "counttype": "number of events",
        "relation": "greater than",
        "quantity": "0",
        "realtime_schedule": "0",
        "enableSched": "1",
        "disabled": "1",
        "description": model["description"],
        "search": model["search"],
    }
    if model["finding"]:
        entity = model["finding"]["entity"]
        fields.update({
            "action.notable": "1",
            "action.notable.param.rule_title": model["finding"]["title"],
            "action.notable.param.rule_description": model["description"],
            "action.notable.param._entities": canonical_json([{"risk_object_field": entity["field"], "risk_object_type": entity["type"], "risk_score": entity["score"]}] if entity else []),
            "action.notable.param.security_domain": model["security_domain"],
        })
    else: fields["action.notable"] = "0"
    risks = []
    if model["intermediate_findings"]:
        for entity in model["intermediate_findings"]["entities"]:
            risks.append({"risk_object_field": entity["field"], "risk_object_type": entity["type"], "risk_score": entity["score"], "risk_message": entity["message"]})
    for threat in model["threat_objects"]:
        risks.append({"threat_object_field": threat["field"], "threat_object_type": threat["type"]})
    fields["action.risk"] = "1" if risks else "0"
    if risks:
        fields["action.risk.param._risk"] = canonical_json(risks)
        fields["action.risk.param._risk_score"] = "0"
        fields["action.risk.param.verbose"] = "0"
    order = [
        "action.correlationsearch.enabled", "action.correlationsearch.detection_type",
        "action.correlationsearch.label", "action.correlationsearch.annotations",
        "action.correlationsearch.metadata", "action.notable", "action.notable.param.rule_title",
        "action.notable.param.rule_description", "action.notable.param._entities",
        "action.notable.param.security_domain", "action.risk", "action.risk.param._risk",
        "action.risk.param._risk_score", "action.risk.param.verbose", "cron_schedule",
        "dispatch.earliest_time", "dispatch.latest_time", "schedule_window",
        "alert.digest_mode", "counttype", "relation", "quantity", "realtime_schedule",
        "enableSched", "disabled", "description", "search",
    ]
    if "execution" in model:
        execution = model["execution"]
        fields.update({"relation": execution["comparator"], "quantity": str(execution["threshold"]),
                       "alert_type": "number of events", "alert_comparator": execution["comparator"],
                       "alert_threshold": str(execution["threshold"]),
                       "alert.suppress": "1" if execution["throttle"] else "0",
                       "schedule_priority": execution["schedule_priority"]})
        if model["finding"]:
            fields["action.notable.param.severity"] = execution["severity"]
        if execution["throttle"]:
            fields["alert.suppress.period"] = execution["throttle_period"]
            fields["alert.suppress.fields"] = ",".join(execution["throttle_fields"])
        order += ["action.notable.param.severity", "alert_type", "alert_comparator", "alert_threshold",
                  "alert.suppress", "alert.suppress.period", "alert.suppress.fields", "schedule_priority"]
    body = ["[%s]" % stanza_name(model)]
    body.extend("%s = %s" % (key, _conf_value(fields[key])) for key in order if key in fields)
    return "\n".join(body) + "\n"


def semantic_diff(base, candidate):
    changes = []
    def walk(path, left, right):
        if isinstance(left, dict) and isinstance(right, dict):
            for key in sorted(set(left) | set(right)):
                walk(path + "/" + key, left.get(key, {"$missing": True}), right.get(key, {"$missing": True}))
        elif left != right:
            changes.append({"path": path or "/", "before": left, "after": right})
    walk("", base or {}, candidate)
    return changes


def canonicalize_content_models(models, field="content_base_models"):
    if not isinstance(models, list):
        raise DacValidationError("%s must be an array." % field)
    normalized = [validate_model(model) for model in models]
    by_id = {}
    by_stanza = {}
    for model in normalized:
        detection_id = model["id"]
        stanza = stanza_name(model)
        if detection_id in by_id:
            raise DacValidationError("%s contains duplicate detection id %s." % (field, detection_id))
        if stanza in by_stanza and by_stanza[stanza] != detection_id:
            raise DacValidationError("%s contains duplicate stanza %s." % (field, stanza))
        by_id[detection_id] = model
        by_stanza[stanza] = detection_id
    return [by_id[detection_id] for detection_id in sorted(by_id)]


def content_models_hash(models):
    normalized = canonicalize_content_models(models)
    return sha256_bytes((canonical_json(normalized) + "\n").encode("utf-8"))


def merge_content_models(model, base_model=None, content_base_models=None):
    candidate = validate_model(model)
    base = validate_model(base_model) if base_model is not None else None
    if base is not None and (base["id"] != candidate["id"] or candidate["version"] <= base["version"]):
        raise DacValidationError("Update must retain id and increment version.")
    if base is not None and stanza_name(base) != stanza_name(candidate):
        raise DacValidationError("Detection rename is unsupported; retain the existing name and stanza.")
    if content_base_models is None:
        content_base_models = [base] if base is not None else []
    content_base = canonicalize_content_models(content_base_models)
    current = {item["id"]: item for item in content_base}
    existing = current.get(candidate["id"])
    if base is None:
        if existing is not None:
            raise DacValidationError("Create conflicts with an existing detection id in the content app.")
    else:
        if existing is None:
            raise DacValidationError("Update base is absent from the content app baseline.")
        if canonical_json(existing) != canonical_json(base):
            raise DacValidationError("Update base does not match the content app baseline.")
    current[candidate["id"]] = candidate
    target = canonicalize_content_models(list(current.values()), "content_models")
    return candidate, base, content_base, target


def serialize_content_app(models):
    normalized = canonicalize_content_models(models, "content_models")
    ordered = sorted(normalized, key=lambda model: (stanza_name(model), model["id"]))
    return "\n".join(serialize_savedsearch(model).rstrip("\n") for model in ordered) + "\n"


def _artifact(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name in sorted(files):
            data = files[name]
            info = tarfile.TarInfo(name)
            info.size = len(data); info.mtime = 0; info.mode = 0o644; info.uid = info.gid = 0; info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(data))
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as compressed:
        compressed.write(raw.getvalue())
    return output.getvalue()


def content_commitment(content_base, content_models):
    """Bind a complete approved content app by hash instead of by copy."""
    return {
        "content_base_sha256": content_models_hash(content_base),
        "content_models_sha256": content_models_hash(content_models),
    }


def _commitment(supplied, content_base, content_models):
    if supplied is None:
        return content_commitment(content_base, content_models)
    if not isinstance(supplied, dict) or set(supplied) != {
        "content_base_sha256", "content_models_sha256",
    }:
        raise DacValidationError("The content-app commitment has an invalid field set.")
    for name in sorted(supplied):
        if not isinstance(supplied[name], str) or not DIGEST_RE.fullmatch(supplied[name]):
            raise DacValidationError("%s must be a SHA-256 digest." % name)
    return dict(supplied)


def build_candidate(model, base_model=None, content_base_models=None, commitment=None):
    """Serialize the reviewed detection and bind the approved content app by hash.

    The artifact carries only the detection under review.  The complete approved
    content app, before and after this change, stays bound through the manifest
    commitment, so an unchanged detection is never copied into another request's
    artifact.  Pass ``commitment`` to rebuild an artifact from a stored record,
    whose own hashes are the only surviving copy of that content-app state.
    """
    model, base, content_base, content_models = merge_content_models(
        model, base_model, content_base_models
    )
    commitment = _commitment(commitment, content_base, content_models)
    reviewed = [model]
    model_bytes = (canonical_json(model) + "\n").encode("utf-8")
    conf_bytes = serialize_content_app(reviewed).encode("utf-8")
    diff = semantic_diff(base, model)
    files = sorted([
        "default/app.conf", "default/data/ui/nav/default.xml",
        "default/savedsearches.conf", "manifest.json", "metadata/default.meta",
        "detections/%s.json" % model["id"],
    ])
    manifest = {
        "schema": CONTENT_MANIFEST_SCHEMA, "contract_profile": DETECTION_CONTRACT_PROFILE,
        "content_app_id": CONTENT_APP_ID, "content_app_version": CONTENT_APP_VERSION,
        "artifact_effect": "reviewed-detection-snapshot-with-content-app-commitment",
        "app_enabled": True, "detections_disabled": True,
        "detection_id": model["id"], "detection_version": model["version"],
        "stanza": stanza_name(model), "model_sha256": sha256_bytes(model_bytes),
        "savedsearches_sha256": sha256_bytes(conf_bytes),
        "base_model_sha256": sha256_bytes((canonical_json(base) + "\n").encode("utf-8")) if base else "",
        "content_base_sha256": commitment["content_base_sha256"],
        "content_models_sha256": commitment["content_models_sha256"],
        "content_inventory": [
            {
                "detection_id": item["id"], "version": item["version"],
                "stanza": stanza_name(item),
                "model_sha256": sha256_bytes((canonical_json(item) + "\n").encode("utf-8")),
            }
            for item in reviewed
        ],
        "semantic_diff": diff,
        "files": files,
    }
    manifest_bytes = (canonical_json(manifest) + "\n").encode("utf-8")
    diff_bytes = (canonical_json(diff) + "\n").encode("utf-8")
    app_conf = (
        "[install]\n"
        "is_configured = 1\n"
        "state = enabled\n\n"
        "[ui]\n"
        "is_visible = false\n"
        "label = %s\n\n"
        "[launcher]\n"
        "author = Four Eyes for Splunk ES\n"
        "description = Stable ES-versionable content app for Four Eyes-approved detections.\n"
        "version = %s\n\n"
        "[id]\n"
        "name = %s\n"
        "version = %s\n"
    ) % (CONTENT_APP_LABEL, CONTENT_APP_VERSION, CONTENT_APP_ID, CONTENT_APP_VERSION)
    metadata = (
        "[]\n"
        "access = read : [ * ], write : [ admin, sc_admin ]\n"
        "export = none\n\n"
        "[savedsearches]\n"
        "export = system\n"
    ).encode("utf-8")
    nav = b"<nav/>\n"
    root = CONTENT_APP_ID + "/"
    artifact_files = {
        root + "default/app.conf": app_conf.encode("utf-8"),
        root + "default/data/ui/nav/default.xml": nav,
        root + "default/savedsearches.conf": conf_bytes,
        root + "manifest.json": manifest_bytes,
        root + "metadata/default.meta": metadata,
    }
    for item in reviewed:
        artifact_files[root + "detections/%s.json" % item["id"]] = (
            canonical_json(item) + "\n"
        ).encode("utf-8")
    artifact = _artifact(artifact_files)
    return {
        "model": model,
        "content_app_id": CONTENT_APP_ID,
        "content_base_models": content_base,
        "content_models": content_models,
        "conf": conf_bytes.decode("utf-8"),
        "manifest": manifest,
        "model_hash": manifest["model_sha256"],
        "conf_hash": manifest["savedsearches_sha256"],
        "content_base_hash": manifest["content_base_sha256"],
        "content_hash": manifest["content_models_sha256"],
        "manifest_hash": sha256_bytes(manifest_bytes),
        "diff_hash": sha256_bytes(diff_bytes),
        "artifact": artifact,
        "artifact_sha256": sha256_bytes(artifact),
        "semantic_diff": diff,
    }
