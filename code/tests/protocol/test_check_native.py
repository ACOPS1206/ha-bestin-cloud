import io
import unittest
from zipfile import ZipFile

from scripts import check_native as audit


def dex_bundle(first, second, extra=False):
    base = io.BytesIO()
    with ZipFile(base, "w") as apk:
        apk.writestr("classes.dex", first)
        apk.writestr("classes2.dex", second)
        if extra:
            apk.writestr("classes3.dex", b"dex\n")
    bundle = io.BytesIO()
    with ZipFile(bundle, "w") as archive:
        archive.writestr("base.apk", base.getvalue())
    return bundle


class DexTests(unittest.TestCase):
    first = b"dex\nlg_api\0getTrcodeResponseJson\0UNI1004\0UNI3005"
    second = b"dex\n/v2/api/onepass/\0UNI3602\0UNI3604"

    def test_controls_across_files(self):
        audit.check_dex(dex_bundle(self.first, self.second))

    def test_fork_match_in_second_dex(self):
        for term in (b"Thermostat", b"v2/api/features/"):
            with self.subTest(term=term), self.assertRaisesRegex(ValueError, "fork term"):
                audit.check_dex(dex_bundle(self.first, self.second + b"\0" + term))

    def test_changed_baseline(self):
        for first in (self.first.replace(b"lg_api", b""), self.first + b"\0UNI9999"):
            with self.assertRaisesRegex(ValueError, "baseline"):
                audit.check_dex(dex_bundle(first, self.second))

    def test_inventory_and_header(self):
        with self.assertRaisesRegex(ValueError, "inventory"):
            audit.check_dex(dex_bundle(self.first, self.second, extra=True))
        with self.assertRaisesRegex(ValueError, "header"):
            audit.check_dex(dex_bundle(self.first, b"invalid"))


class NativeTests(unittest.TestCase):
    def test_defined_functions_only(self):
        table = """file format elf64-littleaarch64
0001 g    DF .text 0001 Java_Class_defined
0002 w    DF .text 0001 Java_Class_weak
0000      DF *UND* 0000 Java_Class_import
0003 g    DO .data 0001 Java_Class_data"""
        self.assertEqual(audit.exports(table), {"Java_Class_defined", "Java_Class_weak"})

    def test_unknown_format(self):
        with self.assertRaises(ValueError):
            audit.exports("file format other")

    def test_jni_name_mismatch(self):
        source = "public native String stringFromJNI();"
        name = "libnativelib.so"
        exported = "Java_com_mcnc_nativelib_NativeLib_stringFromJNI"
        self.assertIn("1 JNI", audit.compare(name, source, {exported}))
        for symbols in (set(), {exported + "X"}, {exported, "Java_Other_extra"}):
            with self.assertRaises(ValueError):
                audit.compare(name, source, symbols)

    def test_avi_and_callback_names(self):
        source = "".join(f"public native int f{i}();\n" for i in range(14))
        source += "".join(f"void EVENT_e{i}();\n" for i in range(9))
        methods = {f"f{i}" for i in range(14)} | audit.AVI
        symbols = {"Java_com_hdc_visitorcall_VisitorCallLib_" + m for m in methods}
        symbols.update(f"cbEVENT_e{i}" for i in range(9))
        self.assertIn("9 callbacks", audit.compare("libvisitor-call.so", source, symbols))
        symbols.remove("cbEVENT_e8")
        with self.assertRaises(ValueError):
            audit.compare("libvisitor-call.so", source, symbols)

    def test_keyword_search(self):
        self.assertEqual(audit.indicators(b"Light\x00RS-485\x00" + "난방".encode()),
                         ["light", "rs-485", "난방"])
        self.assertEqual(audit.indicators(b"media"), [])

    def test_member_bounds(self):
        with ZipFile(io.BytesIO(), "w") as archive:
            archive.writestr("expected", b"1234")
            for name, size in (("missing", 4), ("expected", 3)):
                with self.assertRaises(ValueError):
                    audit.read_member(archive, name, size)

    def test_unexpected_so(self):
        split = io.BytesIO()
        with ZipFile(split, "w") as apk:
            for name in audit.LIBS:
                apk.writestr("lib/arm64-v8a/" + name, b"data")
            apk.writestr("../extra.so", b"data")
        bundle = io.BytesIO()
        with ZipFile(bundle, "w") as archive:
            archive.writestr(audit.SPLIT, split.getvalue())
        with self.assertRaisesRegex(ValueError, "inventory"):
            list(audit.libraries(bundle))
