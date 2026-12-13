import io
import json
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import urlencode

from scripts import check_cloud as cloud


def fixture(method, path, body="", **extra):
    return json.dumps(dict(extra, method=method, path=path, body=body)).encode() + b"\n"


def tr(body):
    message = {"header": {"access_token": "SYNTHETIC"}, "body": body}
    return fixture("POST", "/hdc-unite/UNI0000.json", urlencode({"message": json.dumps(message)}))


class CloudTests(unittest.TestCase):
    def test_tr_is_shape_only(self):
        self.assertEqual(cloud.classify(tr({"arbitrary": "hidden"})), "B1.object")
        self.assertEqual(cloud.classify(tr("not proof of encryption")), "B1.string")
        self.assertEqual(cloud.classify(tr([])), "invalid")

    def test_rest_variants(self):
        for device in ("light", "livinglight", "smartlight", "thermostat"):
            path = f"/v2/api/features/{device}/1/apply?unit=SYNTHETIC"
            kind = "heat" if device == "thermostat" else "light"
            self.assertEqual(cloud.classify(fixture("GET", path)), f"B2.{kind}.read")
            self.assertEqual(cloud.classify(fixture("PUT", path, "{}")), f"B2.{kind}.write")
            self.assertEqual(cloud.classify(fixture("PUT", path, "[]")), "invalid")

    def test_unrelated_routes(self):
        for path in ("/other?url=/v2/api/features/light/1/apply", "/v2/api/features/light/1/apply/extra",
                     "/UNI0000.json", "/v2/api/features/unknown/1/apply"):
            self.assertEqual(cloud.classify(fixture("GET", path)), "other")

    def test_invalid_inputs(self):
        for line in (b"[]", b"\xff", b'{"path":"/","path":"/","method":"GET"}',
                     b'{"x":NaN}', b"[" * 2000, fixture("GET", "//host/path"),
                     fixture("POST", "/UNI0000.json", "message=%zz"),
                     fixture("POST", "/UNI0000.json", "message=x&message=y")):
            self.assertEqual(cloud.classify(line), "invalid")

    def test_oversized_line_does_not_swallow_next_record(self):
        data = b"x" * (3 * cloud.MAX_BYTES) + b"\n" + tr({})
        self.assertEqual(cloud.summarize(io.BytesIO(data)), {"invalid": 1, "B1.object": 1})

    def test_cli_never_echoes_fields_or_errors(self):
        fields = {k: "SYNTHETIC" for k in ("authorization", "mbrId", "pushToken", "cookie",
                                           "dong", "ho", "phone", "SYNTHETIC_KEY")}
        records = tr(fields) + fixture("GET", "/v2/api/features/light/2/apply?x=SYNTHETIC",
                                       headers=fields) + b"non-json-SYNTHETIC"
        proc = subprocess.run([sys.executable, "-I", str(Path(cloud.__file__).resolve())],
                              input=records, capture_output=True, timeout=5, check=False)
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr, b"")
        self.assertEqual(json.loads(proc.stdout), {"B1.object": 1, "B2.light.read": 1, "invalid": 1})
