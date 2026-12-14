"""Structured, payload-safe operational logging for Four Eyes REST workflows."""

import datetime as dt
import json
import logging
import re
import uuid


SCHEMA = "four-eyes-log-v1"
MARKER = "FOUR_EYES_LOG "
OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,80}$")
SAFE_FIELDS = {
    "actor",
    "app_version",
    "collection",
    "component",
    "created",
    "change_type",
    "detection_id",
    "draft_id",
    "duration_ms",
    "error_code",
    "es_version",
    "exception_type",
    "gate_enabled",
    "gate_reason",
    "http_method",
    "operation",
    "operation_id",
    "outcome",
    "path",
    "previous_status",
    "release_status",
    "result_code",
    "request_id",
    "resource",
    "source",
    "status",
    "status_code",
}


def configure_logger(logger):
    """Attach one INFO-capable stderr handler for persistent REST processes."""
    logger.setLevel(logging.INFO)
    if not any(getattr(handler, "_four_eyes_structured", False) for handler in logger.handlers):
        handler = logging.StreamHandler()
        handler.setLevel(logging.INFO)
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler._four_eyes_structured = True
        logger.addHandler(handler)
    logger.propagate = False
    return logger


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def new_operation_id(candidate=""):
    """Return a validated caller correlation id or a fresh opaque one."""
    candidate = str(candidate or "").strip()
    if OPERATION_ID_RE.fullmatch(candidate):
        return candidate
    return "op-" + uuid.uuid4().hex


def _safe_value(value):
    if value is None or isinstance(value, (bool, int, float)):
        return value
    text = str(value)
    return text[:256]


def log_event(logger, level, event_name, **fields):
    """Emit one compact JSON event without accepting arbitrary payload fields."""
    payload = {
        "schema": SCHEMA,
        "time": utc_now(),
        "level": logging.getLevelName(level),
        "event": str(event_name)[:96],
    }
    for name, value in fields.items():
        if name in SAFE_FIELDS and value not in (None, ""):
            payload[name] = _safe_value(value)
    logger.log(level, "%s%s", MARKER, json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return payload
