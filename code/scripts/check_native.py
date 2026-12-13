"""Offline regression check for the Bestin 2.0.7 ARM64 split and jadx output."""

import argparse
import hashlib
import io
from pathlib import Path
import re
import subprocess
from zipfile import BadZipFile, ZipFile

SPLIT = "split_config.arm64_v8a.apk"
LIBS = {
    "libvisitor-call.so": ("com.hdc.visitorcall.VisitorCallLib", 14),
    "libwebrtc_aecm.so": ("com.android.webrtc.audio.MobileAEC", 10),
    "libnativelib.so": ("com.mcnc.nativelib.NativeLib", 1),
}
AVI = {"AviOpen", "AviClose", "AviAddVideo", "AviAddAudio", "AviSetAudio"}
WORDS = "light dimmer dimming heat boiler thermostat temperature hvac rs485 rs-485 ew11 조명 전등 난방 보일러 온도".split()


def read_member(archive, name, limit):
    matches = [entry for entry in archive.infolist() if entry.filename == name]
    if len(matches) != 1 or not 0 < matches[0].file_size <= limit:
        raise ValueError(f"missing, duplicate or invalid size: {name}")
    return archive.read(matches[0])


def libraries(path):
    # Read only expected members in memory. Never extract or load native code.
    with ZipFile(path) as bundle:
        split = read_member(bundle, SPLIT, 8 << 20)
    with ZipFile(io.BytesIO(split)) as apk:
        expected = {"lib/arm64-v8a/" + name for name in LIBS}
        if {name for name in apk.namelist() if name.endswith(".so")} != expected:
            raise ValueError("unexpected native library inventory")
        for name in LIBS:
            yield name, read_member(apk, "lib/arm64-v8a/" + name, 4 << 20)


def exports(table):
    if "file format elf64-littleaarch64" not in table:
        raise ValueError("expected LLVM objdump ARM64 ELF output")
    return {row.split()[-1] for row in table.splitlines()
            if re.match(r"^[0-9a-f]+\s+[gw]\s+DF\s+\.text\s+", row)}


def compare(name, source, symbols):
    # These three jadx classes use simple, non-overloaded native names.
    cls, count = LIBS[name]
    prefix = "Java_" + cls.replace(".", "_") + "_"
    methods = re.findall(r"^\s*(?:public|private) (?:static )?native \w+ (\w+)\(", source, re.M)
    jni = {s for s in symbols if s.startswith("Java_")}
    extra = AVI if name == "libvisitor-call.so" else set()
    if len(methods) != count or len(set(methods)) != count:
        raise ValueError(f"{name}: unexpected Java declarations")
    if jni != {prefix + method for method in set(methods) | extra}:
        raise ValueError(f"{name}: JNI exports differ from 2.0.7 baseline")
    if name == "libvisitor-call.so":
        events = set(re.findall(r"^\s*void (EVENT_\w+)\(", source, re.M))
        callbacks = {s[2:] for s in symbols if s.startswith("cbEVENT_")}
        if len(events) != 9 or callbacks != events:
            raise ValueError("visitor callback mismatch")
    return f"{count} Java / {len(jni)} JNI" + (" / 9 callbacks" if extra else "")


def indicators(data):
    lower = data.lower()
    return [word for word in WORDS if word.encode("utf-8") in lower]


DEX_FILES = {"classes.dex", "classes2.dex"}
CONTROLS = {b"lg_api", b"gettrcoderesponsejson", b"/v2/api/onepass/"}
FORK_TERMS = {b"v2/api/features/", b"smartlight", b"livinglight", b"thermostat", b"dimming"}
TR_CODES = {b"UNI1004", b"UNI3005", b"UNI3602", b"UNI3604"}


def check_dex(path):
    """Compare literal bytes in the two base DEX files, independent of jadx."""
    with ZipFile(path) as bundle:
        base = read_member(bundle, "base.apk", 32 << 20)
    controls, codes = set(), set()
    with ZipFile(io.BytesIO(base)) as apk:
        if {n for n in apk.namelist() if n.endswith(".dex")} != DEX_FILES:
            raise ValueError("unexpected DEX inventory")
        for name in sorted(DEX_FILES):
            data = read_member(apk, name, 16 << 20)
            if not data.startswith(b"dex\n"):
                raise ValueError(f"{name}: expected DEX header")
            lower = data.lower()
            controls.update(term for term in CONTROLS if term in lower)
            codes.update(re.findall(rb"UNI[0-9]{4}", data))
            # Only print known search terms, never surrounding application data.
            hits = sorted(term.decode() for term in FORK_TERMS if term in lower)
            print(name, len(data), hashlib.sha256(data).hexdigest(), "fork hits:", hits)
            if hits:
                raise ValueError(f"{name}: review fork term matches")
    if controls != CONTROLS or codes != TR_CODES:
        raise ValueError("DEX controls or TR codes differ from 2.0.7 baseline")
    print("DEX controls matched, TR codes:", *sorted(code.decode() for code in codes))


def audit(path, sources):
    for name, data in libraries(path):
        table = subprocess.run(
            ["/usr/bin/objdump", "-T", "-"], input=data, capture_output=True,
            check=True, timeout=15,
        ).stdout.decode("utf-8", errors="replace")
        source = sources.joinpath(*LIBS[name][0].split(".")).with_suffix(".java")
        summary = compare(name, source.read_text(encoding="utf-8"), exports(table))
        hits = indicators(data)
        print(name, len(data), hashlib.sha256(data).hexdigest(), summary, "hits:", hits)
        if hits:
            raise ValueError(f"{name}: review indicator matches")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("sources", type=Path, help="jadx decompiled/sources directory")
    parser.add_argument("--check-dex", action="store_true", help="also check base.apk protocol literals")
    args = parser.parse_args()
    try:
        audit(args.bundle, args.sources)
        if args.check_dex:
            check_dex(args.bundle)
    except (BadZipFile, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"check failed: {exc}\n")
