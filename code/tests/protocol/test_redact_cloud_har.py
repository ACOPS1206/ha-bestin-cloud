"""Offline unit tests for scripts/redact_cloud_har.py using synthetic fixtures only."""

import base64
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.parse import urlencode

from scripts import redact_cloud_har as redactor

CANARIES = [
    "CANARY_SECRET_TOKEN_998877",
    "CANARY_BEARER_JWT",
    "CANARY_COOKIE_SID",
    "CANARY_SET_COOKIE_VAL",
    "CANARY_API_KEY_VAL",
    "CANARY_CUSTOM_HDR_VAL",
    "CANARY_MBRID_7766",
    "CANARY_USER_LOGIN",
    "CANARY_PASSWORD_1234",
    "CANARY_PUSH_FCM",
    "CANARY_DONG_101",
    "CANARY_HO_1203",
    "CANARY_APT_SLUG",
    "CANARY_FRAGMENT",
    "CANARY_QUERY_VAL",
    "CANARY_USERINFO",
    "CANARY_PASSINFO",
    "192.168.77.88",
    "93.184.216.34",
    "danji.example.invalid",
    "secret-danji-01",
    "테스트단지명",
    "거실조명방",
    "010-9999-8888",
]


def _make_har(entries):
    return json.dumps({"log": {"version": "1.2", "entries": entries}}).encode("utf-8")


class RedactCloudHarTests(unittest.TestCase):
    def _assert_zero_canaries(self, text: str) -> None:
        for canary in CANARIES:
            self.assertNotIn(canary, text, f"Leaked canary: {canary}")
        # Also verify no non-ASCII characters (e.g., Korean complex/room names) leak
        self.assertTrue(text.isascii(), "Non-ASCII text leaked into redacted output")

    def test_har_full_c1_to_c4_zero_leakage_and_schema_preserved(self):
        b1_msg = {
            "header": {
                "trcode": "UNI1004",
                "authorization": "bestin_CANARY_MBRID_7766_PHONE",
                "appType": "bstin",
            },
            "body": {
                "mbrId": "CANARY_MBRID_7766",
                "pushToken": "CANARY_PUSH_FCM",
                "vendor": "bestin",
                "phone": "010-9999-8888",
            },
        }
        b1_resp = {
            "header": {"result": True, "error_code": ""},
            "body": {
                "accessToken": "CANARY_SECRET_TOKEN_998877",
                "expiredMin": "60",
                "complexName": "테스트단지명",
                "nestedMeta": json.dumps({"siteId": "CANARY_APT_SLUG", "mode": "normal"}),
            },
        }
        b1_encrypted_msg = {
            "header": {"trcode": "UNI4101"},
            "body": base64.b64encode(b"CANARY_PASSWORD_1234_ENCRYPTED_PAYLOAD").decode("ascii"),
        }
        b2_light_resp = {
            "result": "ok",
            "units": [
                {"unit": "switch1", "state": "on", "dimming": 80, "color_temp": 4200, "alias": "거실조명방"},
                {"unit": "switch2", "state": "off", "dimming": 0, "color_temp": 3000, "alias": "테스트단지명"},
            ],
            "거실조명방": {"101": {"roomName": "거실조명방", "state": "on"}},
            "site12345": {"dong": "CANARY_DONG_101", "ho": "CANARY_HO_1203"},
        }
        b2_heat_resp_b64 = base64.b64encode(
            json.dumps(
                {
                    "result": "ok",
                    "division": [
                        {
                            "room_id": 1,
                            "name": "거실조명방",
                            "state": "on",
                            "action": "heating",
                            "curr_temp": 22.5,
                            "set_temp": 24.0,
                        },
                        {
                            "room_id": 2,
                            "name": "테스트단지명",
                            "state": "off",
                            "action": "idle",
                            "curr_temp": 20.0,
                            "set_temp": 18.0,
                        },
                    ],
                }
            ).encode("utf-8")
        ).decode("ascii")

        entries = [
            # C1a: bizMOB TR token refresh (B1.tr.object) via postData.text
            {
                "request": {
                    "method": "POST",
                    "url": "https://CANARY_USERINFO:CANARY_PASSINFO@home-second-server.hdc-smart.com:443/hdc-unite/UNI1004.json?q=CANARY_QUERY_VAL#CANARY_FRAGMENT",
                    "headers": [
                        {"name": "Content-Type", "value": "application/x-www-form-urlencoded; charset=utf-8"},
                        {"name": "Cookie", "value": "JSESSIONID=CANARY_COOKIE_SID"},
                        {"name": "X-Custom-Secret", "value": "CANARY_CUSTOM_HDR_VAL"},
                    ],
                    "postData": {"text": urlencode({"message": json.dumps(b1_msg)})},
                },
                "response": {
                    "status": 200,
                    "headers": [
                        {"name": "Content-Type", "value": "application/json; charset=utf-8"},
                        {"name": "Set-Cookie", "value": "sid=CANARY_SET_COOKIE_VAL; HttpOnly"},
                    ],
                    "content": {"text": json.dumps(b1_resp)},
                },
            },
            # B1.tr.string via postData.params (tests unescaped JSON inside HAR params)
            {
                "request": {
                    "method": "POST",
                    "url": "https://home-second-server.hdc-smart.com/hdc-unite/UNI4101.json",
                    "headers": [],
                    "postData": {
                        "mimeType": "application/x-www-form-urlencoded",
                        "params": [{"name": "message", "value": json.dumps(b1_encrypted_msg)}],
                    },
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {"mimeType": "application/json", "text": json.dumps({"header": {"result": True}, "body": "YWJjZGVmZ2hpamtsbW5vcA=="})},
                },
            },
            # C3: B2 REST light status on unknown hdc subdomain (must be anonymized!)
            {
                "request": {
                    "method": "GET",
                    "url": "https://secret-danji-01.hdc-smart.com/v2/api/features/light/1/apply?dong=CANARY_DONG_101&ho=CANARY_HO_1203",
                    "headers": [
                        {"name": "access-token", "value": "CANARY_SECRET_TOKEN_998877"},
                        {"name": "Authorization", "value": "Bearer CANARY_BEARER_JWT"},
                        {"name": "X-API-KEY", "value": "CANARY_API_KEY_VAL"},
                    ],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"text": json.dumps(b2_light_resp)},
                },
            },
            # C4: B2 REST thermostat status (same danji subdomain, HAR base64 encoded response)
            {
                "request": {
                    "method": "GET",
                    "url": "https://secret-danji-01.hdc-smart.com/v2/api/features/thermostat/2/apply",
                    "headers": [{"name": "access-token", "value": "CANARY_SECRET_TOKEN_998877"}],
                },
                "response": {
                    "status": 200,
                    "headers": [{"name": "Content-Type", "value": "application/json"}],
                    "content": {"encoding": "base64", "text": b2_heat_resp_b64},
                },
            },
            # Private IP + custom complex slug in path (must anonymize IP & slug & dong/ho)
            {
                "request": {
                    "method": "GET",
                    "url": "http://192.168.77.88:8080/api/complex/CANARY_APT_SLUG/101/1203/테스트단지명",
                    "headers": [],
                },
                "response": {"status": 200, "headers": [], "content": {"text": '{"result":"ok"}'}},
            },
            # Public IP + v3/auth path & unknown external host
            {
                "request": {
                    "method": "POST",
                    "url": "https://93.184.216.34/v3/auth/login",
                    "headers": [{"name": "Authorization", "value": "CANARY_BEARER_JWT"}],
                    "postData": {"mimeType": "application/json", "text": json.dumps({"user": "CANARY_USER_LOGIN", "pw": "CANARY_PASSWORD_1234"})},
                },
                "response": {"status": 200, "headers": [], "content": {"text": '{"access-token":"CANARY_SECRET_TOKEN_998877"}'}},
            },
            {
                "request": {
                    "method": "GET",
                    "url": "https://danji.example.invalid/api/status",
                    "headers": [],
                },
                "response": {"status": 200, "headers": [], "content": {"text": '{"result":"ok"}'}},
            },
            # Third-party OS noise & static web asset (must be filtered out)
            {
                "request": {"method": "GET", "url": "https://gateway.icloud.com/secret/CANARY_APT_SLUG", "headers": []},
                "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
            },
            {
                "request": {"method": "GET", "url": "https://home-second-server.hdc-smart.com/contents/app.js", "headers": []},
                "response": {"status": 200, "headers": [], "content": {"text": "console.log('CANARY_SECRET_TOKEN_998877');"}},
            },
        ]

        summary = redactor.redact_bytes(_make_har(entries))
        dumped = json.dumps(summary, indent=2, sort_keys=True)
        self._assert_zero_canaries(dumped)

        self.assertEqual(summary["format"], "har")
        self.assertEqual(summary["stats"]["ignored_third_party"], 1)
        self.assertEqual(summary["stats"]["ignored_static_assets"], 1)
        self.assertEqual(summary["stats"]["kept_entries"], 7)
        self.assertEqual(summary["stats"]["shape:B1.tr.object"], 1)
        self.assertEqual(summary["stats"]["shape:B1.tr.string"], 1)
        self.assertEqual(summary["stats"]["shape:B2.rest.v2"], 2)
        self.assertEqual(summary["stats"]["shape:B2.auth.v3"], 1)

        by_path = {(e["host_class"], e["path"]): e for e in summary["endpoints"]}

        # Verify B1 UNI1004 schema & nested JSON-in-string extraction
        ep_login = by_path[("home-second-server.hdc-smart.com", "/hdc-unite/UNI1004.json")]
        self.assertEqual(ep_login["trcode"], "UNI1004")
        self.assertEqual(ep_login["shape"], "B1.tr.object")
        self.assertEqual(ep_login["request_headers"], ["content-type", "cookie"])
        self.assertEqual(ep_login["request_other_header_count"], 1)
        self.assertEqual(ep_login["response_headers"], ["content-type", "set-cookie"])
        self.assertEqual(
            ep_login["response_schema"]["body"]["nestedMeta"],
            {"$json_str": {"mode": "str:enum(normal)", "siteId": "str"}},
        )

        # Verify B1 Base64 string detection
        ep_enc = by_path[("home-second-server.hdc-smart.com", "/hdc-unite/UNI4101.json")]
        self.assertEqual(ep_enc["shape"], "B1.tr.string")
        self.assertEqual(ep_enc["request_schema"]["$form"]["message"]["body"], "str:base64_like")

        # Verify anonymized hdc subdomain consistency across light & thermostat
        ep_light = by_path[("<HDC_SUBDOMAIN_1>.hdc-smart.com", "/v2/api/features/light/<NUM>/apply")]
        ep_heat = by_path[("<HDC_SUBDOMAIN_1>.hdc-smart.com", "/v2/api/features/thermostat/<NUM>/apply")]
        self.assertEqual(ep_light["query_keys"], ["dong", "ho"])
        self.assertEqual(ep_light["response_schema"]["result"], "str:enum(ok)")
        self.assertIn("<NON_ASCII_KEY>", ep_light["response_schema"])
        self.assertIn("<ID_KEY>", ep_light["response_schema"])
        self.assertEqual(ep_light["response_schema"]["units"]["$len"], 2)
        self.assertEqual(
            ep_light["response_schema"]["units"]["$array"]["state"],
            {"$union": ["str:enum(off)", "str:enum(on)"]},
        )
        self.assertEqual(
            ep_heat["response_schema"]["division"]["$array"]["action"],
            {"$union": ["str:enum(heating)", "str:enum(idle)"]},
        )

        # Verify private IP, external IP, external host & complex slug normalization
        self.assertIn(("<PRIVATE_IP_1>", "/api/complex/<SEG>/<NUM>/<NUM>/<NON_ASCII>"), by_path)
        self.assertIn(("<EXTERNAL_IP_1>", "/v3/auth/login"), by_path)
        self.assertIn(("<EXTERNAL_HOST_1>", "/api/status"), by_path)

    def test_depth_and_collection_caps(self):
        nested = {"secret": "CANARY_SECRET_TOKEN_998877"}
        for _ in range(20):
            nested = {"child": nested}
        wide = {f"field_{i}": "CANARY_APT_SLUG" for i in range(150)}
        long_list = [{"val": "CANARY_DONG_101"} for _ in range(80)]
        payload = {"nested": nested, "wide": wide, "items": long_list}
        summary = redactor.redact_bytes(
            _make_har(
                [
                    {
                        "request": {"method": "GET", "url": "https://home-second-server.hdc-smart.com/api/list", "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"text": json.dumps(payload)}},
                    }
                ]
            )
        )
        dumped = json.dumps(summary, sort_keys=True)
        self._assert_zero_canaries(dumped)
        resp_schema = summary["endpoints"][0]["response_schema"]
        self.assertIn("<MAX_DEPTH>", dumped)
        self.assertTrue(resp_schema["wide"].get("<TRUNCATED_KEYS>"))
        self.assertEqual(resp_schema["items"]["$len_bucket"], ">64")

    def test_excessive_query_fields_and_uppercase_enums(self):
        # >64 query fields must be caught cleanly as invalid_entries without traceback
        many_q = "&".join(f"p{i}=CANARY_SECRET_TOKEN_998877" for i in range(100))
        har = _make_har(
            [
                {
                    "request": {
                        "method": "GET",
                        "url": f"https://home-second-server.hdc-smart.com/api/list?{many_q}",
                        "headers": [],
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://home-second-server.hdc-smart.com/v2/api/features/thermostat/1/apply",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [{"name": "Content-Type", "value": "application/json"}],
                        "content": {"text": json.dumps({"status": "OK", "power": "ON", "mode": "HEATING", "valve": "STOP"})},
                    },
                },
            ]
        )
        proc = subprocess.run(
            [sys.executable, "-I", str(Path(redactor.__file__).resolve())],
            input=har,
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, b"")
        out_text = proc.stdout.decode("utf-8")
        self._assert_zero_canaries(out_text)
        parsed = json.loads(out_text)
        self.assertEqual(parsed["stats"]["invalid_entries"], 1)
        self.assertEqual(parsed["stats"]["kept_entries"], 1)
        rs = parsed["endpoints"][0]["response_schema"]
        self.assertEqual(rs["status"], "str:enum(OK)")
        self.assertEqual(rs["power"], "str:enum(ON)")
        self.assertEqual(rs["mode"], "str:enum(HEATING)")
        self.assertEqual(rs["valve"], "str:enum(STOP)")

    def test_websocket_json_and_mqtt_over_ws_zero_leakage(self):
        # Synthetic MQTT CONNECT packet containing canary credentials inside payload
        mqtt_body = b"\x00\x04MQTT\x04\x02\x00\x3c" + b"CANARY_SECRET_TOKEN_998877"
        mqtt_connect = bytes([0x10, len(mqtt_body)]) + mqtt_body
        mqtt_connack = b"\x20\x02\x00\x00"
        har = _make_har(
            [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://secret-danji-01.hdc-smart.com/mqtt",
                        "headers": [
                            {"name": "Upgrade", "value": "websocket"},
                            {"name": "Connection", "value": "Upgrade"},
                            {"name": "Sec-WebSocket-Protocol", "value": "mqtt, CANARY_API_KEY_VAL"},
                            {"name": "Origin", "value": "https://secret-danji-01.hdc-smart.com"},
                        ],
                    },
                    "response": {
                        "status": 101,
                        "headers": [
                            {"name": "Upgrade", "value": "websocket"},
                            {"name": "Sec-WebSocket-Protocol", "value": "mqtt"},
                        ],
                        "content": {"text": ""},
                    },
                    "_webSocketMessages": [
                        {"type": "send", "opcode": 2, "data": base64.b64encode(mqtt_connect).decode("ascii")},
                        {"type": "receive", "opcode": 2, "data": base64.b64encode(mqtt_connack).decode("ascii")},
                        {
                            "type": "receive",
                            "opcode": 1,
                            "data": json.dumps(
                                {
                                    "device": "thermostat",
                                    "room": "거실조명방",
                                    "state": "ON",
                                    "action": "HEATING",
                                    "token": "CANARY_SECRET_TOKEN_998877",
                                }
                            ),
                        },
                    ],
                }
            ]
        )
        summary = redactor.redact_bytes(har)
        dumped = json.dumps(summary, sort_keys=True)
        self._assert_zero_canaries(dumped)
        self.assertEqual(summary["redactor_version"], "1.3")
        ep = summary["endpoints"][0]
        self.assertEqual(ep["host_class"], "<HDC_SUBDOMAIN_1>.hdc-smart.com")
        self.assertEqual(ep["path"], "/mqtt")
        self.assertEqual(ep["shape"], "ws.upgrade")
        self.assertEqual(ep["websocket_protocols"], ["mqtt"])
        ws_by_key = {(m["direction"], m["opcode"]): m for m in ep["websocket_messages"]}
        self.assertEqual(ws_by_key[("send", 2)]["schema"], "mqtt:CONNECT")
        self.assertEqual(ws_by_key[("receive", 2)]["schema"], "mqtt:CONNACK")
        self.assertEqual(ws_by_key[("receive", 1)]["schema"]["action"], "str:enum(HEATING)")
        self.assertEqual(ws_by_key[("receive", 1)]["schema"]["token"], "str")

    def test_compound_state_format_and_feature_hint_separation(self):
        light_req = {
            "header": {"trcode": "UNI2004", "access_token": "CANARY_SECRET_TOKEN_998877"},
            "body": {"featureName": "light", "unit": "switch1", "state": "on", "identifier": "101/1203"},
        }
        heat_req = {
            "header": {"trcode": "UNI2004", "access_token": "CANARY_SECRET_TOKEN_998877"},
            "body": {"featureName": "thermostat", "unit": "1", "state": "on/24.0/22.5", "identifier": "101/1203"},
        }
        heat_resp = {
            "header": {"result": True},
            "body": {
                "unitState": "off/20/22.5",
                "kvState": "mode=heating,set=24.0,curr=22.5",
                "badSecret": "CANARY_APT_SLUG/123",
                "phone": "010-9999-8888",
                "ts": "2026-12-13 06:50:00",
            },
        }
        har = _make_har(
            [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://home-second-server.hdc-smart.com/hdc-unite/UNI2004.json",
                        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                        "postData": {"text": urlencode({"message": json.dumps(light_req)})},
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": '{"header":{"result":true},"body":{"isSuccess":true}}'}},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://home-second-server.hdc-smart.com/hdc-unite/UNI2004.json",
                        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                        "postData": {"text": urlencode({"message": json.dumps(heat_req)})},
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": json.dumps(heat_resp)}},
                },
            ]
        )
        summary = redactor.redact_bytes(har)
        dumped = json.dumps(summary, sort_keys=True)
        self._assert_zero_canaries(dumped)
        # Ensure dong/ho digits 101 and 1203 never leak even via str:fmt(...)
        self.assertNotIn("101", dumped)
        self.assertNotIn("1203", dumped)
        self.assertNotIn("24.0", dumped)
        self.assertNotIn("22.5", dumped)

        # Must stay separated into 2 endpoints by feature_hint (light vs thermostat)
        self.assertEqual(len(summary["endpoints"]), 2)
        by_feat = {e["feature_hint"]: e for e in summary["endpoints"]}
        self.assertIn("light", by_feat)
        self.assertIn("thermostat", by_feat)
        t_req_body = by_feat["thermostat"]["request_schema"]["$form"]["message"]["body"]
        self.assertEqual(t_req_body["state"], "str:fmt(on/<float>/<float>)")
        self.assertEqual(t_req_body["identifier"], "str:fmt(<int>/<int>)")
        t_resp_body = by_feat["thermostat"]["response_schema"]["body"]
        self.assertEqual(t_resp_body["unitState"], "str:fmt(off/<int>/<float>)")
        self.assertEqual(t_resp_body["kvState"], "str:fmt(mode=heating,set=<float>,curr=<float>)")
        self.assertEqual(t_resp_body["badSecret"], "str")
        self.assertEqual(t_resp_body["phone"], "str")
        self.assertEqual(t_resp_body["ts"], "str")

    def test_elevator_and_ventil_enums_zero_leakage(self):
        elev_req = {
            "header": {"trcode": "UNI2201", "access_token": "CANARY_SECRET_TOKEN_998877"},
            "body": {"dirType": "down"},
        }
        vent_req = {
            "header": {"trcode": "UNI2004", "access_token": "CANARY_SECRET_TOKEN_998877"},
            "body": {"featureName": "ventil", "unitState": "mid", "mode": "bypass"},
        }
        har = _make_har(
            [
                {
                    "request": {
                        "method": "POST",
                        "url": "https://home-second-server.hdc-smart.com/hdc-unite/UNI2201.json",
                        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                        "postData": {"text": urlencode({"message": json.dumps(elev_req)})},
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": '{"header":{"result":true},"body":{"isSuccess":true}}'}},
                },
                {
                    "request": {
                        "method": "POST",
                        "url": "https://home-second-server.hdc-smart.com/hdc-unite/UNI2004.json",
                        "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                        "postData": {"text": urlencode({"message": json.dumps(vent_req)})},
                    },
                    "response": {"status": 200, "headers": [], "content": {"text": '{"header":{"result":true},"body":{"isSuccess":true}}'}},
                },
            ]
        )
        summary = redactor.redact_bytes(har)
        dumped = json.dumps(summary, sort_keys=True)
        self._assert_zero_canaries(dumped)
        by_tc = {e["trcode"]: e for e in summary["endpoints"]}
        self.assertEqual(
            by_tc["UNI2201"]["request_schema"]["$form"]["message"]["body"]["dirType"],
            "str:enum(down)",
        )
        self.assertEqual(by_tc["UNI2004"]["feature_hint"], "ventil")
        v_body = by_tc["UNI2004"]["request_schema"]["$form"]["message"]["body"]
        self.assertEqual(v_body["unitState"], "str:enum(mid)")
        self.assertEqual(v_body["mode"], "str:enum(bypass)")

    def test_jsonl_merging_and_cli_isolated_mode(self):
        lines = [
            json.dumps(
                {
                    "method": "GET",
                    "path": "/v2/api/features/light/1/apply?dong=CANARY_DONG_101",
                    "status": 200,
                    "headers": {"access-token": "CANARY_SECRET_TOKEN_998877"},
                    "response_body": json.dumps({"result": "ok", "units": [{"state": "on"}]}),
                }
            ),
            json.dumps(
                {
                    "method": "GET",
                    "path": "/v2/api/features/light/2/apply?ho=CANARY_HO_1203",
                    "status": 200,
                    "headers": {"access-token": "CANARY_SECRET_TOKEN_998877"},
                    "response_body": json.dumps({"result": "ok", "units": [{"state": "off"}, {"state": "on"}]}),
                }
            ),
            "not-valid-json-CANARY_SECRET_TOKEN_998877",
        ]
        raw = ("\n".join(lines) + "\n").encode("utf-8")

        proc = subprocess.run(
            [sys.executable, "-I", str(Path(redactor.__file__).resolve())],
            input=raw,
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stderr, b"")
        out_text = proc.stdout.decode("utf-8")
        self._assert_zero_canaries(out_text)

        parsed = json.loads(out_text)
        self.assertEqual(parsed["format"], "jsonl")
        self.assertEqual(parsed["stats"]["kept_entries"], 2)
        self.assertEqual(parsed["stats"]["invalid_entries"], 1)
        ep = parsed["endpoints"][0]
        self.assertEqual(ep["count"], 2)
        self.assertEqual(ep["query_keys"], ["dong", "ho"])
        self.assertEqual(ep["response_schema"]["units"]["$len_range"], [1, 2])

    def test_cli_file_arg_and_error_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            har_path = Path(tmp) / "sample.har"
            har_path.write_bytes(
                _make_har(
                    [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://center.hdc-smart.com/v3/auth/valley",
                                "headers": [{"name": "X-API-KEY", "value": "CANARY_API_KEY_VAL"}],
                            },
                            "response": {"status": 200, "headers": [], "content": {"text": '{"result":"ok"}'}},
                        }
                    ]
                )
            )
            proc = subprocess.run(
                [sys.executable, "-I", str(Path(redactor.__file__).resolve()), str(har_path)],
                capture_output=True,
                check=False,
                timeout=5,
            )
            self.assertEqual(proc.returncode, 0)
            self._assert_zero_canaries(proc.stdout.decode("utf-8"))

        # Error cases must never echo raw secrets on stderr
        for bad_input in (
            b"",
            b"\xff\xfeCANARY_SECRET_TOKEN_998877",
            b'{"a":1,"a":2,"secret":"CANARY_SECRET_TOKEN_998877"}\n',
            b'{"bad":NaN,"secret":"CANARY_SECRET_TOKEN_998877"}\n',
        ):
            proc = subprocess.run(
                [sys.executable, "-I", str(Path(redactor.__file__).resolve())],
                input=bad_input,
                capture_output=True,
                check=False,
                timeout=5,
            )
            self.assertNotEqual(proc.returncode, 0)
            self._assert_zero_canaries(proc.stdout.decode("utf-8", errors="replace"))
            self._assert_zero_canaries(proc.stderr.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
