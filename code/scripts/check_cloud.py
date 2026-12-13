"""Offline, allowlisted shape summary for synthetic cloud request fixtures."""

import json
import re
import sys
from collections import Counter
from urllib.parse import parse_qs, urlsplit

MAX_BYTES = 65536
TR = re.compile(r"/(?:hdc-unite/)?UNI[0-9]{4}\.json")
REST = re.compile(r"/v2/api/features/(light|livinglight|smartlight|thermostat)/[0-9]+/apply")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError("invalid JSON constant")


def load_object(text):
    obj = json.loads(text, object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(obj, dict):
        raise ValueError("expected object")
    return obj


def classify(line: bytes) -> str:
    """Return only fixed labels. Never log input, parsed values or exceptions."""
    if len(line) > MAX_BYTES:
        return "invalid"
    try:
        item = load_object(line.decode("utf-8"))
        method, path = item["method"], item["path"]
        if not isinstance(method, str) or not isinstance(path, str):
            return "invalid"
        if not path.startswith("/") or path.startswith("//") or any(ord(c) < 32 for c in path):
            return "invalid"
        path = urlsplit(path).path
        if TR.fullmatch(path) and method == "POST":
            form = item["body"]
            if not isinstance(form, str) or re.search(r"%(?![a-fA-F0-9]{2})", form):
                return "invalid"
            fields = parse_qs(form, keep_blank_values=True, strict_parsing=True,
                              errors="strict", max_num_fields=32)
            if len(fields.get("message", [])) != 1:
                return "invalid"
            message = load_object(fields["message"][0])
            if not isinstance(message.get("header"), dict):
                return "invalid"
            if isinstance(message.get("body"), dict):
                return "B1.object"
            if isinstance(message.get("body"), str):
                return "B1.string"
            return "invalid"

        match = REST.fullmatch(path)
        if match and method in ("GET", "PUT"):
            if method == "PUT":
                load_object(item["body"])
            heat = match.group(1) == "thermostat"
            if method == "GET":
                return "B2.heat.read" if heat else "B2.light.read"
            return "B2.heat.write" if heat else "B2.light.write"
        return "other"
    except (KeyError, ValueError, TypeError, RecursionError):
        return "invalid"


def summarize(stream):
    counts = Counter()
    while True:
        line = stream.readline(MAX_BYTES + 1)
        if not line:
            break
        if len(line) > MAX_BYTES:
            counts["invalid"] += 1
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_BYTES + 1)
        elif line.strip():
            counts[classify(line)] += 1
    return dict(counts)


if __name__ == "__main__":
    summary = summarize(sys.stdin.buffer)
    print(json.dumps(summary, sort_keys=True))
    sys.exit(1 if "invalid" in summary or not summary.keys() - {"other"} else 0)
