#!/usr/bin/env python3
"""Static inventory analyzer for jadx-decompiled Bestin Smart Home 3.0 APK.

README.md §3/§7 준수:
- 읽기 전용 정적 분석(네트워크 요청 없음, decompiled/ 수정 없음)
- 인증 정보·비밀 키·토큰 값은 출력하지 않고 구조·심볼·파일/줄번호 근거만 집계
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def parse_manifest(manifest_path: Path) -> dict:
    tree = ET.parse(manifest_path)
    root = tree.getroot()
    app = root.find("application")
    uses_sdk = root.find("uses-sdk")

    def collect_components(tag: str) -> list[dict]:
        items = []
        if app is None:
            return items
        for elem in app.findall(tag):
            items.append(
                {
                    "name": elem.attrib.get(f"{ANDROID_NS}name", ""),
                    "exported": elem.attrib.get(f"{ANDROID_NS}exported"),
                    "permission": elem.attrib.get(f"{ANDROID_NS}permission"),
                }
            )
        return items

    return {
        "package": root.attrib.get("package"),
        "versionName": root.attrib.get(f"{ANDROID_NS}versionName"),
        "versionCode": root.attrib.get(f"{ANDROID_NS}versionCode"),
        "minSdkVersion": uses_sdk.attrib.get(f"{ANDROID_NS}minSdkVersion") if uses_sdk is not None else None,
        "targetSdkVersion": uses_sdk.attrib.get(f"{ANDROID_NS}targetSdkVersion") if uses_sdk is not None else None,
        "usesCleartextTraffic": app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") if app is not None else None,
        "networkSecurityConfig": app.attrib.get(f"{ANDROID_NS}networkSecurityConfig") if app is not None else None,
        "allowBackup": app.attrib.get(f"{ANDROID_NS}allowBackup") if app is not None else None,
        "applicationName": app.attrib.get(f"{ANDROID_NS}name") if app is not None else None,
        "permissionCount": len(root.findall("uses-permission")),
        "activities": len(collect_components("activity")),
        "services": len(collect_components("service")),
        "receivers": len(collect_components("receiver")),
        "providers": len(collect_components("provider")),
    }


def parse_plugins(xml_path: Path, sources_dir: Path) -> dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    entries = []
    missing_classes = []
    project_plugins = []

    for elem in root.findall("plugin"):
        key = elem.attrib.get("key", "")
        fqcn = elem.attrib.get("value", "")
        rel_java = Path(*fqcn.split(".")).with_suffix(".java")
        exists = (sources_dir / rel_java).is_file()
        item = {"key": key, "class": fqcn, "existsInDecompiled": exists}
        entries.append(item)
        if not exists:
            missing_classes.append(item)
        if fqcn.startswith("com.mcnc.bizmob.plugin.project."):
            project_plugins.append(item)

    return {
        "totalRegisteredActions": len(entries),
        "projectActionCount": len(project_plugins),
        "missingClassCount": len(missing_classes),
        "missingClasses": missing_classes,
        "projectActions": project_plugins,
    }


def scan_patterns(sources_dir: Path, subdirs: list[str], pattern: re.Pattern[str]) -> list[dict]:
    hits = []
    for sub in subdirs:
        base = sources_dir / sub
        if not base.exists():
            continue
        for java_file in sorted(base.rglob("*.java")):
            rel = java_file.relative_to(sources_dir).as_posix()
            try:
                lines = java_file.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for lineno, line in enumerate(lines, start=1):
                for match in pattern.finditer(line):
                    hits.append(
                        {
                            "match": match.group(0),
                            "file": rel,
                            "line": lineno,
                        }
                    )
    return hits


def scan_jni(visitor_call_lib: Path) -> dict:
    if not visitor_call_lib.is_file():
        return {"error": "VisitorCallLib.java not found"}
    lines = visitor_call_lib.read_text(encoding="utf-8", errors="replace").splitlines()
    native_methods = []
    callbacks = []
    native_re = re.compile(r"\bpublic\s+native\s+(.+);")
    cb_re = re.compile(r"\bvoid\s+(EVENT_\w+\([^)]*\));")
    for lineno, line in enumerate(lines, start=1):
        m_nat = native_re.search(line)
        if m_nat:
            native_methods.append({"signature": m_nat.group(1).strip(), "line": lineno})
        m_cb = cb_re.search(line)
        if m_cb:
            callbacks.append({"signature": m_cb.group(1).strip(), "line": lineno})
    return {"nativeMethods": native_methods, "callbacks": callbacks}


def main() -> int:
    parser = argparse.ArgumentParser(description="Bestin Smart Home 3.0 jadx static inventory")
    parser.add_argument(
        "decompiled_dir",
        type=Path,
        help="Path to jadx output directory (contains sources/ and resources/)",
    )
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    args = parser.parse_args()

    decompiled = args.decompiled_dir.resolve()
    sources = decompiled / "sources"
    resources = decompiled / "resources"

    if not sources.is_dir() or not resources.is_dir():
        print(f"Error: invalid decompiled directory: {decompiled}", file=sys.stderr)
        return 1

    app_subdirs = ["com/mcnc", "com/hdc", "q3", "r3", "s3", "w3", "y3"]
    trcode_re = re.compile(r'"((?:UNI|ZZ)\d{4}|LOGIN)"')
    ssl_re = re.compile(r"\b(CertificatePinner|X509TrustManager|HostnameVerifier|onReceivedSslError)\b")

    report = {
        "manifest": parse_manifest(resources / "AndroidManifest.xml"),
        "plugins": parse_plugins(resources / "res/xml/bizmob_interfaces.xml", sources),
        "trCodes": scan_patterns(sources, app_subdirs, trcode_re),
        "sslHooks": scan_patterns(sources, app_subdirs, ssl_re),
        "visitorCallJni": scan_jni(sources / "com/hdc/visitorcall/VisitorCallLib.java"),
    }

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    m = report["manifest"]
    p = report["plugins"]
    print("=== Manifest ===")
    print(
        f"package={m['package']} version={m['versionName']}({m['versionCode']}) "
        f"sdk={m['minSdkVersion']}..{m['targetSdkVersion']} "
        f"cleartext={m['usesCleartextTraffic']} netSecConfig={m['networkSecurityConfig']}"
    )
    print(
        f"permissions={m['permissionCount']} activities={m['activities']} "
        f"services={m['services']} receivers={m['receivers']} providers={m['providers']}"
    )

    print("\n=== Plugins (bizmob_interfaces.xml) ===")
    print(
        f"total={p['totalRegisteredActions']} project={p['projectActionCount']} "
        f"missingClasses={p['missingClassCount']}"
    )
    for item in p["missingClasses"]:
        print(f"  [MISSING] {item['key']} -> {item['class']}")

    print("\n=== TR Codes (app packages) ===")
    grouped: dict[str, list[str]] = {}
    for hit in report["trCodes"]:
        code = hit["match"].strip('"')
        grouped.setdefault(code, []).append(f"{hit['file']}:{hit['line']}")
    for code in sorted(grouped):
        locs = ", ".join(grouped[code][:6])
        more = f" (+{len(grouped[code]) - 6} more)" if len(grouped[code]) > 6 else ""
        print(f"  {code}: {locs}{more}")

    print("\n=== SSL/TLS Hooks (app packages) ===")
    for hit in report["sslHooks"]:
        print(f"  {hit['match']} @ {hit['file']}:{hit['line']}")

    print("\n=== VisitorCallLib JNI ===")
    jni = report["visitorCallJni"]
    print(f"  native methods ({len(jni['nativeMethods'])}):")
    for nm in jni["nativeMethods"]:
        print(f"    L{nm['line']}: {nm['signature']}")
    print(f"  callbacks ({len(jni['callbacks'])}):")
    for cb in jni["callbacks"]:
        print(f"    L{cb['line']}: {cb['signature']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
