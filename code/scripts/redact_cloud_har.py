"""Offline, zero-value-leakage HAR/JSONL redactor and schema extractor for Path B.

Reads a user-local HAR 1.2 JSON file or JSONL stream from a file path or stdin,
discards all raw credential/PII values, headers, query values, unknown hostnames,
and non-allowlisted strings, and outputs ONLY anonymized host classes, normalized
paths, protocol shape classifications, and recursive JSON key schemas.

Usage:
    python3 -I scripts/redact_cloud_har.py /path/to/capture.har
    python3 -I scripts/redact_cloud_har.py < /path/to/capture.jsonl

No network access, no external dependencies, no writes to disk.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

MAX_INPUT_BYTES = 25 * 1024 * 1024
MAX_JSONL_LINE_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 12
MAX_KEY_LEN = 48
MAX_KEYS_PER_OBJ = 128
MAX_LIST_SCAN = 64
MAX_WS_MESSAGES = 200

ALLOWED_EXACT_HOSTS = frozenset(
    {
        "home-second-server.hdc-smart.com",
        "home-biz-server-dev.hdc-smart.com",
        "center.hdc-smart.com",
        "smart.suhotech.com",
    }
)

NOISE_HOST_SUFFIXES = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "firebaseio.com",
    "firebaseinstallations.googleapis.com",
    "crashlytics.com",
    "app-measurement.com",
    "doubleclick.net",
)

STATIC_ASSET_EXTS = (
    ".js",
    ".mjs",
    ".css",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".wav",
    ".mp4",
    ".html",
    ".htm",
)

ALLOWED_HEADER_NAMES = frozenset(
    {
        "authorization",
        "access-token",
        "x-api-key",
        "x-api-service",
        "x-ua",
        "x-requested-with",
        "cookie",
        "set-cookie",
        "content-type",
        "accept",
        "origin",
        "referer",
        "user-agent",
        "upgrade",
        "connection",
        "sec-websocket-protocol",
    }
)

ALLOWED_WS_PROTOCOLS = frozenset(
    {
        "mqtt",
        "mqttv3.1",
        "mqttv3.1.1",
        "mqttv5",
        "stomp",
        "v10.stomp",
        "v11.stomp",
        "v12.stomp",
        "graphql-ws",
        "graphql-transport-ws",
        "json",
        "wamp",
    }
)

MQTT_PACKET_TYPES = {
    1: "CONNECT",
    2: "CONNACK",
    3: "PUBLISH",
    4: "PUBACK",
    5: "PUBREC",
    6: "PUBREL",
    7: "PUBCOMP",
    8: "SUBSCRIBE",
    9: "SUBACK",
    10: "UNSUBSCRIBE",
    11: "UNSUBACK",
    12: "PINGREQ",
    13: "PINGRESP",
    14: "DISCONNECT",
}

ALLOWED_PATH_SEGMENTS = frozenset(
    {
        "hdc-unite",
        "hdc-unite2",
        "v1",
        "v2",
        "v3",
        "api",
        "auth",
        "token",
        "tokens",
        "login",
        "logout",
        "refresh",
        "session",
        "registration",
        "register",
        "verify",
        "valley",
        "pairing",
        "wallpad",
        "homedev",
        "features",
        "feature",
        "apply",
        "status",
        "state",
        "states",
        "info",
        "list",
        "detail",
        "details",
        "summary",
        "main",
        "dashboard",
        "home",
        "homes",
        "house",
        "household",
        "households",
        "complex",
        "site",
        "sites",
        "apt",
        "danji",
        "building",
        "room",
        "rooms",
        "space",
        "spaces",
        "zone",
        "zones",
        "division",
        "divisions",
        "unit",
        "units",
        "device",
        "devices",
        "light",
        "lights",
        "livinglight",
        "smartlight",
        "dimmer",
        "switch",
        "switches",
        "thermostat",
        "thermostats",
        "heating",
        "heat",
        "boiler",
        "hvac",
        "aircon",
        "ventil",
        "ventilation",
        "outlet",
        "outlets",
        "power",
        "gas",
        "valve",
        "doorlock",
        "door",
        "elevator",
        "meter",
        "energy",
        "energies",
        "monthly",
        "cars",
        "parking",
        "onepass",
        "faces",
        "photos",
        "gallery",
        "upload",
        "download",
        "control",
        "controls",
        "command",
        "commands",
        "action",
        "actions",
        "mode",
        "modes",
        "group",
        "groups",
        "schedule",
        "setting",
        "settings",
        "config",
        "notice",
        "push",
        "version",
        "update",
        "contents",
        "init",
        "sync",
        "check",
        "health",
        "ping",
        "all",
        "common",
        "user",
        "users",
        "member",
        "members",
        "account",
        "accounts",
        "profile",
        "me",
        "mobile",
        "app",
        "web",
        "iot",
        "smart",
        "smarthome",
        "bestin",
        "ipark",
        "service",
        "services",
        "system",
        "data",
        "query",
        "search",
        "php",
        "AptList.php",
        "Login.php",
        "Join.php",
        "LOGIN.json",
        "ws",
        "wss",
        "websocket",
        "mqtt",
        "socket",
        "socket.io",
        "stomp",
        "stream",
        "events",
        "realtime",
        "broker",
        "subscribe",
        "publish",
        "channel",
        "channels",
    }
)

ALLOWED_ENUM_VALUES = frozenset(
    {
        "ok",
        "OK",
        "fail",
        "FAIL",
        "error",
        "ERROR",
        "success",
        "SUCCESS",
        "on",
        "ON",
        "off",
        "OFF",
        "heat",
        "HEAT",
        "heating",
        "HEATING",
        "idle",
        "IDLE",
        "standby",
        "STANDBY",
        "cool",
        "COOL",
        "auto",
        "AUTO",
        "away",
        "AWAY",
        "out",
        "OUT",
        "stop",
        "STOP",
        "run",
        "RUN",
        "active",
        "ACTIVE",
        "inactive",
        "INACTIVE",
        "low",
        "LOW",
        "mid",
        "MID",
        "high",
        "HIGH",
        "weak",
        "WEAK",
        "medium",
        "MEDIUM",
        "strong",
        "STRONG",
        "turbo",
        "TURBO",
        "sleep",
        "SLEEP",
        "natural",
        "NATURAL",
        "bypass",
        "BYPASS",
        "up",
        "UP",
        "down",
        "DOWN",
        "call",
        "CALL",
        "both",
        "BOTH",
        "set",
        "SET",
        "unset",
        "UNSET",
        "open",
        "OPEN",
        "close",
        "CLOSE",
        "normal",
        "NORMAL",
        "true",
        "false",
        "light",
        "livinglight",
        "smartlight",
        "thermostat",
        "outlet",
        "ventil",
        "gas",
        "doorlock",
        "elevator",
        "homedev",
        "bestin",
        "bstin",
        "Y",
        "N",
    }
)

TR_FILENAME_RE = re.compile(r"^[A-Z]{2,6}[0-9]{3,6}\.json$")
TR_CODE_RE = re.compile(r"^(?:[A-Z]{2,6}[0-9]{3,6}|LOGIN)$")
ASCII_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,47}$")
LONG_DIGIT_RUN_RE = re.compile(r"[0-9]{4,}")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{8,}$")
NUM_STR_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]+)?$")
INT_STR_RE = re.compile(r"^-?[0-9]+$")
FLOAT_STR_RE = re.compile(r"^-?[0-9]+\.[0-9]+$")
B64_STR_RE = re.compile(r"^[A-Za-z0-9+/=_-]{16,}$")
MEDIA_TYPE_RE = re.compile(r"^[a-z0-9.+-]+/[a-z0-9.+-]+$")

COMPOUND_DELIMS = ("/", "|", ",", ":", ";", " ")
ALLOWED_COMPOUND_KV_KEYS = frozenset(
    {
        "mode",
        "state",
        "status",
        "set",
        "curr",
        "temp",
        "target",
        "heat",
        "action",
        "power",
        "dim",
        "dimming",
        "color",
        "wind",
        "valve",
    }
)
FEATURE_HINT_KEYS = ("featureName", "feature_name", "device", "deviceType", "type")


class RedactError(ValueError):
    """Fixed-code error that never carries raw input or secret text."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise RedactError("duplicate_json_key")
        out[key] = val
    return out


def _reject_constant(_: str) -> None:
    raise RedactError("invalid_json_constant")


def _strict_loads(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except RedactError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise RedactError("invalid_json") from None


def _is_noise_host(host: str) -> bool:
    for suffix in NOISE_HOST_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            return True
    return False


class HostMapper:
    """Deterministically anonymizes non-allowlisted hosts within one run."""

    def __init__(self) -> None:
        self._hdc_subdomains: dict[str, str] = {}
        self._private_ips: dict[str, str] = {}
        self._external_ips: dict[str, str] = {}
        self._external_hosts: dict[str, str] = {}

    def classify(self, raw_host: str) -> str:
        host = raw_host.strip().lower().rstrip(".")
        if not host:
            return "<NO_HOST>"
        if host in ALLOWED_EXACT_HOSTS:
            return host
        try:
            ip = ipaddress.ip_address(host.strip("[]"))
            if not ip.is_global:
                return self._alias(self._private_ips, host, "PRIVATE_IP")
            return self._alias(self._external_ips, host, "EXTERNAL_IP")
        except ValueError:
            pass
        if host.endswith(".hdc-smart.com"):
            return self._alias(self._hdc_subdomains, host, "HDC_SUBDOMAIN") + ".hdc-smart.com"
        return self._alias(self._external_hosts, host, "EXTERNAL_HOST")

    @staticmethod
    def _alias(table: dict[str, str], key: str, prefix: str) -> str:
        if key not in table:
            table[key] = f"<{prefix}_{len(table) + 1}>"
        return table[key]


def _normalize_segment(seg: str) -> str:
    if not seg:
        return ""
    if seg in ALLOWED_PATH_SEGMENTS or TR_FILENAME_RE.fullmatch(seg):
        return seg
    if seg.isdigit():
        return "<NUM>"
    if UUID_RE.fullmatch(seg) or HEX_ID_RE.fullmatch(seg):
        return "<ID>"
    if not seg.isascii():
        return "<NON_ASCII>"
    return "<SEG>"


def _sanitize_key(key: Any) -> str:
    if not isinstance(key, str) or not key:
        return "<EMPTY_KEY>"
    if key.isdigit():
        return "<NUM_KEY>"
    if UUID_RE.fullmatch(key) or HEX_ID_RE.fullmatch(key) or LONG_DIGIT_RUN_RE.search(key):
        return "<ID_KEY>"
    if not key.isascii():
        return "<NON_ASCII_KEY>"
    if len(key) > MAX_KEY_LEN or not ASCII_KEY_RE.fullmatch(key):
        return "<OTHER_KEY>"
    return key


def _normalize_url(raw_url: str, hosts: HostMapper) -> tuple[str, str, list[str], bool]:
    """Return (host_class, normalized_path, safe_query_keys, is_noise_or_asset)."""
    if not isinstance(raw_url, str) or any(ord(c) < 32 for c in raw_url):
        raise RedactError("invalid_url")
    parts = urlsplit(raw_url)
    raw_host = (parts.hostname or "").strip().lower()
    if raw_host and _is_noise_host(raw_host):
        return "<NOISE>", "/", [], True
    path = parts.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    lower_path = path.lower()
    if any(lower_path.endswith(ext) for ext in STATIC_ASSET_EXTS):
        return "<ASSET>", "/", [], True

    host_class = hosts.classify(raw_host)
    norm_segs = [_normalize_segment(s) for s in path.split("/") if s]
    norm_path = "/" + "/".join(norm_segs)

    q_keys: list[str] = []
    if parts.query:
        try:
            parsed_q = parse_qs(parts.query, keep_blank_values=True, max_num_fields=64)
        except ValueError:
            raise RedactError("too_many_query_fields") from None
        q_keys = sorted({_sanitize_key(k) for k in parsed_q.keys()})

    return host_class, norm_path, q_keys, False


def _extract_headers(raw_headers: Any) -> tuple[list[str], str, int, list[str]]:
    """Return (allowlisted_header_names, safe_content_type, other_header_count, safe_ws_protocols)."""
    pairs: list[tuple[str, str]] = []
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, dict):
                name = item.get("name")
                val = item.get("value", "")
                if isinstance(name, str):
                    pairs.append((name, val if isinstance(val, str) else ""))
    elif isinstance(raw_headers, dict):
        for name, val in raw_headers.items():
            if isinstance(name, str):
                pairs.append((name, val if isinstance(val, str) else ""))

    present: set[str] = set()
    content_type = ""
    ws_protocols: set[str] = set()
    other_count = 0
    for name, val in pairs:
        low = name.strip().lower()
        if low in ALLOWED_HEADER_NAMES:
            present.add(low)
            if low == "content-type" and not content_type:
                base_ct = val.split(";", 1)[0].strip().lower()
                if MEDIA_TYPE_RE.fullmatch(base_ct):
                    content_type = base_ct
            elif low == "sec-websocket-protocol":
                for tok in val.split(","):
                    cleaned = tok.strip().lower()
                    if cleaned in ALLOWED_WS_PROTOCOLS:
                        ws_protocols.add(cleaned)
        else:
            other_count += 1
    return sorted(present), content_type, other_count, sorted(ws_protocols)


def _detect_mqtt_packet(raw: bytes) -> str | None:
    """Detect valid MQTT fixed-header control packet type without reading topics/payloads."""
    if len(raw) < 2:
        return None
    pkt_type = (raw[0] >> 4) & 0x0F
    name = MQTT_PACKET_TYPES.get(pkt_type)
    if name is None:
        return None
    # Decode MQTT Remaining Length varint (1-4 bytes) and verify exact frame match
    mult = 1
    rem_len = 0
    idx = 1
    while idx < len(raw) and idx <= 4:
        encoded = raw[idx]
        rem_len += (encoded & 0x7F) * mult
        idx += 1
        if (encoded & 0x80) == 0:
            break
        mult *= 128
    else:
        return None
    if idx + rem_len == len(raw):
        return f"mqtt:{name}"
    return None


def _extract_ws_messages(raw_messages: Any) -> list[dict[str, Any]]:
    """Summarize HAR _webSocketMessages strictly by direction/opcode/schema (zero raw payloads)."""
    if not isinstance(raw_messages, list) or not raw_messages:
        return []
    grouped: dict[tuple[str, int | None], dict[str, Any]] = {}
    for msg in raw_messages[:MAX_WS_MESSAGES]:
        if not isinstance(msg, dict):
            continue
        raw_dir = msg.get("type")
        direction = raw_dir if raw_dir in ("send", "receive") else "other"
        raw_op = msg.get("opcode")
        opcode = raw_op if isinstance(raw_op, int) else None
        data = msg.get("data")
        frame_schema: Any = "empty"
        if isinstance(data, str) and data:
            stripped = data.strip()
            if opcode == 2:
                try:
                    decoded = base64.b64decode(stripped, validate=True)
                    mqtt_kind = _detect_mqtt_packet(decoded)
                    frame_schema = mqtt_kind if mqtt_kind is not None else "binary:redacted"
                except ValueError:
                    frame_schema = "binary:redacted"
            elif stripped and stripped[0] in "{[":
                try:
                    frame_schema = _extract_schema(_strict_loads(stripped))
                except RedactError:
                    frame_schema = "text:invalid_json"
            else:
                try:
                    decoded = base64.b64decode(stripped, validate=True)
                    mqtt_kind = _detect_mqtt_packet(decoded)
                    frame_schema = mqtt_kind if mqtt_kind is not None else "text:redacted"
                except ValueError:
                    frame_schema = "text:redacted"
        gkey = (direction, opcode)
        if gkey not in grouped:
            grouped[gkey] = {
                "direction": direction,
                "opcode": opcode,
                "count": 1,
                "schema": frame_schema,
            }
        else:
            grouped[gkey]["count"] += 1
            grouped[gkey]["schema"] = _merge_schemas(grouped[gkey]["schema"], frame_schema)
    return sorted(grouped.values(), key=lambda x: (x["direction"], x["opcode"] or 0))


def _format_compound_token(part: str) -> str | None:
    if part == "":
        return "<empty>"
    if part in ALLOWED_ENUM_VALUES:
        return part
    if INT_STR_RE.fullmatch(part):
        return "<int>"
    if FLOAT_STR_RE.fullmatch(part):
        return "<float>"
    if "=" in part:
        k, v = part.split("=", 1)
        if k in ALLOWED_COMPOUND_KV_KEYS:
            fv = _format_compound_token(v)
            if fv is not None and "=" not in fv:
                return f"{k}={fv}"
    return None


def _detect_compound_format(val: str) -> str | None:
    """Detect zero-leak structural pattern of compound state strings (e.g. on/<float>/<float>)."""
    if not val.isascii() or not (3 <= len(val) <= 32):
        return None
    for delim in COMPOUND_DELIMS:
        if delim not in val:
            continue
        parts = val.split(delim)
        if not (2 <= len(parts) <= 6):
            continue
        mapped: list[str] = []
        has_signal = False
        for p in parts:
            tok = _format_compound_token(p)
            if tok is None:
                mapped = []
                break
            if tok != "<empty>":
                has_signal = True
            mapped.append(tok)
        if mapped and has_signal:
            return f"str:fmt({delim.join(mapped)})"
    return None


def _classify_string(val: str, depth: int) -> Any:
    if val == "":
        return "str:empty"
    if val in ALLOWED_ENUM_VALUES:
        return f"str:enum({val})"
    stripped = val.strip()
    if (
        depth < MAX_DEPTH - 1
        and len(stripped) >= 2
        and ((stripped[0] == "{" and stripped[-1] == "}") or (stripped[0] == "[" and stripped[-1] == "]"))
    ):
        try:
            nested = _strict_loads(stripped)
            return {"$json_str": _extract_schema(nested, depth + 1)}
        except RedactError:
            pass
    if NUM_STR_RE.fullmatch(stripped):
        return "str:num"
    if not val.isascii():
        return "str:non_ascii"
    fmt = _detect_compound_format(stripped)
    if fmt is not None:
        return fmt
    if B64_STR_RE.fullmatch(stripped) and len(stripped) % 4 == 0:
        return "str:base64_like"
    return "str"


def _merge_schemas(a: Any, b: Any, depth: int = 0) -> Any:
    if depth >= MAX_DEPTH:
        return "<MAX_DEPTH>"
    if a == b:
        return a
    if a is None:
        return b
    if b is None:
        return a
    if isinstance(a, dict) and isinstance(b, dict):
        if "$array" in a and "$array" in b:
            merged_elem = _merge_schemas(a["$array"], b["$array"], depth + 1)
            lens = sorted({x for x in (a.get("$len"), b.get("$len")) if isinstance(x, int)})
            out: dict[str, Any] = {"$array": merged_elem}
            if len(lens) == 1:
                out["$len"] = lens[0]
            elif lens:
                out["$len_range"] = [lens[0], lens[-1]]
            return out
        if "$json_str" in a and "$json_str" in b:
            return {"$json_str": _merge_schemas(a["$json_str"], b["$json_str"], depth + 1)}
        if "$union" not in a and "$union" not in b and "$array" not in a and "$array" not in b:
            merged: dict[str, Any] = {}
            for k in sorted(set(a.keys()) | set(b.keys())):
                if k in a and k in b:
                    merged[k] = _merge_schemas(a[k], b[k], depth + 1)
                elif k in a:
                    merged[k] = a[k]
                else:
                    merged[k] = b[k]
            return merged
    items: list[Any] = []
    for candidate in (a, b):
        if isinstance(candidate, dict) and "$union" in candidate and isinstance(candidate["$union"], list):
            for sub in candidate["$union"]:
                if sub not in items:
                    items.append(sub)
        elif candidate not in items:
            items.append(candidate)
    if len(items) == 1:
        return items[0]
    items.sort(key=lambda x: json.dumps(x, sort_keys=True))
    return {"$union": items}


def _extract_schema(obj: Any, depth: int = 0) -> Any:
    if depth >= MAX_DEPTH:
        return "<MAX_DEPTH>"
    if obj is None:
        return "null"
    if isinstance(obj, bool):
        return "bool"
    if isinstance(obj, int):
        return "int"
    if isinstance(obj, float):
        return "float"
    if isinstance(obj, str):
        return _classify_string(obj, depth)
    if isinstance(obj, list):
        if not obj:
            return {"$array": "empty", "$len": 0}
        elem_schema: Any = None
        for elem in obj[:MAX_LIST_SCAN]:
            s = _extract_schema(elem, depth + 1)
            elem_schema = s if elem_schema is None else _merge_schemas(elem_schema, s, depth + 1)
        out: dict[str, Any] = {"$array": elem_schema}
        if len(obj) <= MAX_LIST_SCAN:
            out["$len"] = len(obj)
        else:
            out["$len_bucket"] = f">{MAX_LIST_SCAN}"
        return out
    if isinstance(obj, dict):
        result: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= MAX_KEYS_PER_OBJ:
                result["<TRUNCATED_KEYS>"] = True
                break
            sk = _sanitize_key(k)
            sv = _extract_schema(v, depth + 1)
            if sk in result:
                result[sk] = _merge_schemas(result[sk], sv, depth + 1)
            else:
                result[sk] = sv
        return dict(sorted(result.items()))
    return "unknown"


def _extract_feature_hint(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        return None
    for fk in FEATURE_HINT_KEYS:
        val = obj.get(fk)
        if isinstance(val, str) and val in ALLOWED_ENUM_VALUES:
            return val
    return None


def _extract_body(
    text: str,
    content_type: str,
    encoding: str = "",
) -> tuple[Any, str | None, str | None, str | None]:
    """Return (body_schema, trcode_if_any, tr_body_kind_if_any, feature_hint_if_any)."""
    if not text:
        return None, None, None, None
    raw_text = text
    if encoding.lower() == "base64":
        try:
            decoded = base64.b64decode(text, validate=True)
            raw_text = decoded.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return "binary:base64", None, None, None

    trimmed = raw_text.strip()
    if not trimmed:
        return None, None, None, None

    if content_type == "application/x-www-form-urlencoded" or (
        not content_type and trimmed.startswith("message=")
    ):
        try:
            fields = parse_qs(
                trimmed,
                keep_blank_values=True,
                strict_parsing=False,
                errors="strict",
                max_num_fields=64,
            )
        except ValueError:
            return "form:unparseable", None, None, None

        form_schema: dict[str, Any] = {}
        trcode: str | None = None
        tr_body_kind: str | None = None
        feature_hint: str | None = None
        for k, vals in sorted(fields.items()):
            sk = _sanitize_key(k)
            if sk == "message" and len(vals) == 1:
                try:
                    msg_obj = _strict_loads(vals[0])
                except RedactError:
                    form_schema[sk] = "str:invalid_json"
                    continue
                if isinstance(msg_obj, dict):
                    hdr = msg_obj.get("header")
                    if isinstance(hdr, dict):
                        tc = hdr.get("trcode")
                        if isinstance(tc, str) and TR_CODE_RE.fullmatch(tc):
                            trcode = tc
                    b = msg_obj.get("body")
                    if isinstance(b, dict):
                        tr_body_kind = "object"
                        feature_hint = _extract_feature_hint(b)
                    elif isinstance(b, str):
                        tr_body_kind = "string"
                form_schema[sk] = _extract_schema(msg_obj)
            else:
                elem_s: Any = None
                for v in vals[:8]:
                    cs = _classify_string(v, 1)
                    elem_s = cs if elem_s is None else _merge_schemas(elem_s, cs, 1)
                form_schema[sk] = elem_s if len(vals) == 1 else {"$array": elem_s, "$len": len(vals)}
        return {"$form": form_schema}, trcode, tr_body_kind, feature_hint

    if (
        content_type.endswith("json")
        or trimmed[0] in "{["
    ):
        try:
            parsed = _strict_loads(trimmed)
            return _extract_schema(parsed), None, None, _extract_feature_hint(parsed)
        except RedactError:
            return "text:invalid_json", None, None, None

    if content_type in ("text/xml", "application/xml") or trimmed.startswith("<"):
        return "text:xml_redacted", None, None, None

    if content_type == "multipart/form-data":
        return "multipart:redacted", None, None, None

    return "text:redacted", None, None, None


def _classify_shape(
    method: str,
    norm_path: str,
    tr_body_kind: str | None,
    status: int | None = None,
) -> str:
    if status == 101:
        return "ws.upgrade"
    if method == "POST" and re.fullmatch(
        r"/(?:(?:hdc-unite|hdc-unite2)/)?(?:[A-Z]{2,6}[0-9]{3,6}|LOGIN)\.json",
        norm_path,
    ):
        if tr_body_kind == "object":
            return "B1.tr.object"
        if tr_body_kind == "string":
            return "B1.tr.string"
        return "B1.tr.other"
    if norm_path.startswith("/v3/auth/"):
        return "B2.auth.v3"
    if norm_path.startswith("/v2/api/"):
        return "B2.rest.v2"
    return "other"


def _safe_media_type(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    base_ct = raw.split(";", 1)[0].strip().lower()
    return base_ct if MEDIA_TYPE_RE.fullmatch(base_ct) else ""


def _har_body_text(req_or_resp: dict[str, Any]) -> tuple[str, str, str]:
    post_data = req_or_resp.get("postData")
    if isinstance(post_data, dict):
        mime = _safe_media_type(post_data.get("mimeType"))
        text = post_data.get("text")
        if isinstance(text, str) and text:
            return text, "", mime
        params = post_data.get("params")
        if isinstance(params, list) and params:
            pairs: list[tuple[str, str]] = []
            for p in params:
                if isinstance(p, dict) and isinstance(p.get("name"), str):
                    val = p.get("value")
                    pairs.append((p["name"], val if isinstance(val, str) else ""))
            if pairs:
                return urlencode(pairs), "", mime or "application/x-www-form-urlencoded"
    content = req_or_resp.get("content")
    if isinstance(content, dict):
        mime = _safe_media_type(content.get("mimeType"))
        text = content.get("text")
        enc = content.get("encoding", "")
        if isinstance(text, str):
            return text, enc if isinstance(enc, str) else "", mime
    return "", "", ""


def _process_entry(
    method: str,
    url: str,
    req_headers: Any,
    req_body_text: str,
    req_body_enc: str,
    status: int | None,
    resp_headers: Any,
    resp_body_text: str,
    resp_body_enc: str,
    hosts: HostMapper,
    req_fallback_ct: str = "",
    resp_fallback_ct: str = "",
    raw_ws_messages: Any = None,
) -> tuple[str, dict[str, Any] | None]:
    if not isinstance(method, str) or not re.fullmatch(r"[A-Z]{2,10}", method):
        raise RedactError("invalid_method")
    host_class, norm_path, q_keys, skip = _normalize_url(url, hosts)
    if skip:
        return host_class, None

    req_hdr_names, req_ct, req_other_hdrs, req_ws_protos = _extract_headers(req_headers)
    resp_hdr_names, resp_ct, resp_other_hdrs, resp_ws_protos = _extract_headers(resp_headers)
    req_ct = req_ct or req_fallback_ct
    resp_ct = resp_ct or resp_fallback_ct

    req_schema, trcode, tr_body_kind, feature_hint = _extract_body(req_body_text, req_ct, req_body_enc)
    resp_schema, _, _, _ = _extract_body(resp_body_text, resp_ct, resp_body_enc)
    ws_protocols = sorted(set(req_ws_protos) | set(resp_ws_protos))
    ws_summary = _extract_ws_messages(raw_ws_messages)

    shape = _classify_shape(method, norm_path, tr_body_kind, status=status if isinstance(status, int) else None)
    entry: dict[str, Any] = {
        "host_class": host_class,
        "method": method,
        "path": norm_path,
        "shape": shape,
        "status": status if isinstance(status, int) else None,
        "query_keys": q_keys,
        "request_content_type": req_ct or None,
        "request_headers": req_hdr_names,
        "request_other_header_count": req_other_hdrs,
        "request_schema": req_schema,
        "response_content_type": resp_ct or None,
        "response_headers": resp_hdr_names,
        "response_other_header_count": resp_other_hdrs,
        "response_schema": resp_schema,
    }
    if trcode is not None:
        entry["trcode"] = trcode
    if feature_hint is not None:
        entry["feature_hint"] = feature_hint
    if ws_protocols:
        entry["websocket_protocols"] = ws_protocols
    if ws_summary:
        entry["websocket_messages"] = ws_summary
    return "kept", entry


def redact_bytes(raw: bytes) -> dict[str, Any]:
    """Parse HAR 1.2 JSON or JSONL bytes and return a strictly redacted summary."""
    if len(raw) > MAX_INPUT_BYTES:
        raise RedactError("input_too_large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RedactError("invalid_utf8") from None

    hosts = HostMapper()
    stats = Counter()
    grouped: dict[tuple[Any, ...], dict[str, Any]] = {}

    def record(kind: str, item: dict[str, Any] | None) -> None:
        if kind == "<NOISE>":
            stats["ignored_third_party"] += 1
            return
        if kind == "<ASSET>":
            stats["ignored_static_assets"] += 1
            return
        if item is None:
            return
        stats["kept_entries"] += 1
        stats[f"shape:{item['shape']}"] += 1
        gkey = (
            item["host_class"],
            item["method"],
            item["path"],
            item["status"],
            item["shape"],
            item.get("trcode"),
            item.get("feature_hint"),
        )
        if gkey not in grouped:
            entry_copy = dict(item)
            entry_copy["count"] = 1
            grouped[gkey] = entry_copy
        else:
            acc = grouped[gkey]
            acc["count"] += 1
            acc["query_keys"] = sorted(set(acc["query_keys"]) | set(item["query_keys"]))
            acc["request_headers"] = sorted(set(acc["request_headers"]) | set(item["request_headers"]))
            acc["response_headers"] = sorted(set(acc["response_headers"]) | set(item["response_headers"]))
            acc["request_other_header_count"] = max(
                acc["request_other_header_count"], item["request_other_header_count"]
            )
            acc["response_other_header_count"] = max(
                acc["response_other_header_count"], item["response_other_header_count"]
            )
            acc["request_schema"] = _merge_schemas(acc["request_schema"], item["request_schema"])
            acc["response_schema"] = _merge_schemas(acc["response_schema"], item["response_schema"])
            if "websocket_protocols" in item or "websocket_protocols" in acc:
                acc["websocket_protocols"] = sorted(
                    set(acc.get("websocket_protocols", [])) | set(item.get("websocket_protocols", []))
                )
            if "websocket_messages" in item:
                existing_ws = {
                    (w["direction"], w["opcode"]): dict(w)
                    for w in acc.get("websocket_messages", [])
                }
                for w in item["websocket_messages"]:
                    wk = (w["direction"], w["opcode"])
                    if wk not in existing_ws:
                        existing_ws[wk] = dict(w)
                    else:
                        existing_ws[wk]["count"] += w["count"]
                        existing_ws[wk]["schema"] = _merge_schemas(existing_ws[wk]["schema"], w["schema"])
                acc["websocket_messages"] = sorted(
                    existing_ws.values(), key=lambda x: (x["direction"], x["opcode"] or 0)
                )

    stripped = text.strip()
    if not stripped:
        raise RedactError("empty_input")

    # Try HAR 1.2 single JSON document first
    parsed_as_har = False
    if stripped.startswith("{"):
        try:
            doc = _strict_loads(stripped)
            if isinstance(doc, dict) and isinstance(doc.get("log"), dict) and isinstance(doc["log"].get("entries"), list):
                parsed_as_har = True
                for raw_entry in doc["log"]["entries"]:
                    if not isinstance(raw_entry, dict):
                        stats["invalid_entries"] += 1
                        continue
                    req = raw_entry.get("request")
                    resp = raw_entry.get("response")
                    if not isinstance(req, dict):
                        stats["invalid_entries"] += 1
                        continue
                    resp_dict = resp if isinstance(resp, dict) else {}
                    req_text, req_enc, req_mime = _har_body_text(req)
                    resp_text, resp_enc, resp_mime = _har_body_text(resp_dict)
                    try:
                        kind, item = _process_entry(
                            req.get("method", ""),
                            req.get("url", ""),
                            req.get("headers"),
                            req_text,
                            req_enc,
                            resp_dict.get("status"),
                            resp_dict.get("headers"),
                            resp_text,
                            resp_enc,
                            hosts,
                            req_fallback_ct=req_mime,
                            resp_fallback_ct=resp_mime,
                            raw_ws_messages=raw_entry.get("_webSocketMessages"),
                        )
                        record(kind, item)
                    except RedactError:
                        stats["invalid_entries"] += 1
        except RedactError:
            # May be multi-line JSONL; fall through
            pass

    if not parsed_as_har:
        for raw_line in raw.splitlines():
            if not raw_line.strip():
                continue
            if len(raw_line) > MAX_JSONL_LINE_BYTES:
                stats["invalid_entries"] += 1
                continue
            try:
                obj = _strict_loads(raw_line.decode("utf-8"))
                if not isinstance(obj, dict):
                    stats["invalid_entries"] += 1
                    continue
                url = obj.get("url") if isinstance(obj.get("url"), str) else obj.get("path", "")
                req_body = obj.get("request_body", obj.get("body", ""))
                resp_body = obj.get("response_body", "")
                kind, item = _process_entry(
                    obj.get("method", ""),
                    url,
                    obj.get("request_headers", obj.get("headers")),
                    req_body if isinstance(req_body, str) else "",
                    "",
                    obj.get("status"),
                    obj.get("response_headers"),
                    resp_body if isinstance(resp_body, str) else "",
                    "",
                    hosts,
                )
                record(kind, item)
            except (RedactError, UnicodeDecodeError):
                stats["invalid_entries"] += 1

    endpoints = sorted(
        grouped.values(),
        key=lambda e: (
            e["host_class"],
            e["path"],
            e["method"],
            e["status"] or 0,
            e.get("feature_hint") or "",
        ),
    )
    return {
        "redactor_version": "1.3",
        "format": "har" if parsed_as_har else "jsonl",
        "stats": dict(sorted(stats.items())),
        "endpoints": endpoints,
    }


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        sys.stderr.write("error:invalid_args\n")
        return 2
    try:
        if len(argv) == 2 and argv[1] != "-":
            p = Path(argv[1])
            if not p.is_file():
                sys.stderr.write("error:file_not_found\n")
                return 2
            if p.stat().st_size > MAX_INPUT_BYTES:
                sys.stderr.write("error:input_too_large\n")
                return 1
            raw = p.read_bytes()
        else:
            raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        summary = redact_bytes(raw)
    except RedactError as exc:
        sys.stderr.write(f"error:{exc}\n")
        return 1
    except OSError:
        sys.stderr.write("error:io_error\n")
        return 1
    except Exception:
        sys.stderr.write("error:unexpected_error\n")
        return 1

    print(json.dumps(summary, indent=2, sort_keys=True))
    if summary["stats"].get("kept_entries", 0) == 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
