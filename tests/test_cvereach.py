#!/usr/bin/env python3
"""Tests for cvereach: unit tests of the parsers and rules, and an
end-to-end scan of a fake Yocto build (tests/mkfixture.py).

    python3 -m unittest discover -s tests -v
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import cvereach as c  # noqa: E402


class Rules(unittest.TestCase):
    def test_code_and_tests(self):
        self.assertTrue(c.is_code("net/tcp.c"))
        self.assertFalse(c.is_code("tests/tcp.c"))
        self.assertFalse(c.is_code("iconvdata/tst-iconv.c"))
        self.assertFalse(c.is_code("Doc/library/ssl.rst"))
        self.assertTrue(c.is_script("Lib/http/client.py"))
        self.assertFalse(c.is_script("Lib/test/test_httplib.py"))
        self.assertTrue(c.is_relevant("src/shell.c.in"))

    def test_urls(self):
        urls = ["https://gitlab.gnome.org/GNOME/libxml2/-/issues/1163",
                "https://gitlab.gnome.org/GNOME/libxml2/-/merge_requests/503",
                "https://github.com/other/proj/pull/3",
                "https://gitlab.gnome.org/GNOME/libxml2/-/blob/v2.15.4/xmlreader.c#L47"]
        repo = "https://gitlab.gnome.org/GNOME/libxml2.git"
        self.assertEqual(c.record_tickets(urls, repo),
                         [("issues", "1163"), ("merge_requests", "503")])
        self.assertEqual(c.record_blob_files(urls, repo), ["xmlreader.c"])
        sha = "a" * 40
        found = [rx.findall(f"https://git.kernel.org/stable/c/{sha}") for rx in c.SHA_IN_URL]
        self.assertIn([sha], found)

    def test_subject_key(self):
        self.assertEqual(c.subject_key("[3.14] gh-1: Fix it (GH-2)"),
                         c.subject_key("gh-1: Fix it (#3)"))

    def test_cpe(self):
        self.assertTrue(c.valid_cpe("cpe:2.3:a:denx:u-boot:2026.10:*:*:*:*:*:*:*"))
        self.assertFalse(c.valid_cpe("cpe:2.3:o:linux:linux_kernel:7.2+git:*:*:*:*:*:*:*"))
        self.assertFalse(c.valid_cpe("cpe:/a:x:y"))


class Parsers(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def write(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        return p

    def test_kbuild(self):
        self.write("drivers/x/.x.o.cmd",
                   "cmd_x := gcc\nsource_drivers/x/x.o := /src/drivers/x/x.c\n\n"
                   "deps_drivers/x/x.o := \\\n  include/linux/a.h \\\n"
                   "  $(wildcard include/config/X) \\\n\ndrivers/x/x.o: $(deps_drivers/x/x.o)\n")
        comp = c.compiled_from_kbuild(self.d, objects=True)
        self.assertTrue(comp.has("drivers/x/x.c"))
        self.assertTrue(comp.has("include/linux/a.h"))
        self.assertFalse(any("wildcard" in f for f in comp.files))
        self.assertEqual(comp.bins["include/linux/a.h"], {"drivers/x/x.o"})

    def test_debugsources_json(self):
        self.write("pkgdata/debugsources/foo-debugsources.json",
                   json.dumps({"usr/lib/libfoo.so.1": ["foo-1.0/a.c", "foo-1.0/a.h"]}))
        comp = c.compiled_from_yocto(self.d)
        self.assertTrue(comp.has("a.c"))
        self.assertEqual(comp.bins["foo-1.0/a.c"], {"/usr/lib/libfoo.so.1"})

    def test_pkgdata_both_syntaxes(self):
        new = self.write("runtime/libssl", 'PKG:libssl: libssl4\n'
                         'FILES_INFO:libssl: {"/usr/lib/libssl.so.4": 1}\n')
        old = self.write("runtime/libz", 'PKG_libz: libz1\n')
        self.assertEqual(c.read_pkgdata(new, "libssl"), ("libssl4", ["/usr/lib/libssl.so.4"]))
        self.assertEqual(c.read_pkgdata(old, "libz"), ("libz1", []))

    def test_ship(self):
        s = c.Ship({"python3-netclient": ("python3-netclient",
                                          ["/usr/lib/python3.15/http/client.py"])},
                   {"python3-core"}, False, "m")
        inst = s.installed_as("Lib/http/client.py")
        self.assertEqual(inst, [("/usr/lib/python3.15/http/client.py", "python3-netclient", False)])
        self.assertFalse(s.any_in_image())
        self.assertTrue(c.Ship(s.pkgs, set(), True, "m").any_in_image())  # deployed

    def test_kernel_ship(self):
        self.write("drivers/m/m.mod", "drivers/m/m.o drivers/m/n.o\n")
        ks = c.KernelShip(self.d, {"kernel-module-m-7.2": (
            "kernel-module-m-7.2", ["/lib/modules/7.2/kernel/drivers/m/m.ko"])},
            {"busybox"}, "m")
        self.assertEqual(ks.binary("drivers/m/n.o")[1], False)
        self.assertEqual(ks.binary("kernel/fork.o"), ("kernel image", True))
        self.assertEqual(ks.binary("scripts/dtc/dtc.o")[1], False)
        self.assertIsNone(c.KernelShip(self.d, {}, None, "m").binary("drivers/m/m.o"))
        dbg = c.KernelShip(self.d, {"kernel-dbg": ("kernel-dbg", [
            "/lib/modules/7.2/kernel/drivers/m/.debug/m.ko"])}, set(), "m")
        self.assertEqual(dbg.ko_pkg, {})
        uboot = c.KernelShip(self.d, {}, None, "", image="boot loader image")
        self.assertEqual(uboot.binary("tools/mkimage.o"), ("host tool", False))
        self.assertEqual(uboot.binary("net/tcp.o"), ("boot loader image", True))
        self.assertEqual(uboot.binary("mx6_defconfig/tools/mkimage.o"), ("host tool", False))
        self.assertEqual(uboot.binary("drivers/x/tools/y.o"), ("boot loader image", True))

    def test_source_map_and_includes(self):
        self.write("src/a.c", '#include "b.h"\n')
        self.write("src/b.h", '#include <c.h>\n')
        self.write("include/c.h", "")
        self.write("include/d.h", "")
        self.write("shell.c", "")
        src = c.Source(self.d)
        self.assertEqual(src.map("src/shell.c"), "shell.c")
        comp = c.Compiled({"x-1.0/src/a.c"}, "t", False)
        reach = src.reachable(comp)
        self.assertIn("include/c.h", reach)
        self.assertNotIn("include/d.h", reach)


class Kernel(unittest.TestCase):
    def test_base_tag(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "Makefile"), "w") as f:
            f.write("# SPDX\nVERSION = 7\nPATCHLEVEL = 2\nSUBLEVEL = 15\n")
        self.assertEqual(c.kernel_base_tag(d, ""), "v7.2")
        self.assertEqual(c.kernel_base_tag("/nonexistent", "6.12.27+git"), "v6.12")
        self.assertEqual(c.kernel_version(d, ""), (7, 2, 15))
        rec = [{"containers": {"cna": {"affected": [{"versions": [
            {"version": "7.2", "status": "affected"},
            {"version": "7.2.18", "lessThanOrEqual": "7.2.*", "status": "unaffected"},
            {"version": "7.3", "lessThanOrEqual": "*", "status": "unaffected",
             "versionType": "original_commit_for_fix"}]}]}}}]
        self.assertEqual(c.kernel_fixed_in(rec, 7, 2), ("7.2.18", "7.3"))
        self.assertEqual(c.kernel_fixed_in(rec, 6, 6), (None, "7.3"))


class DebugInfo(unittest.TestCase):
    def test_only_executables_and_libraries(self):
        wd = tempfile.mkdtemp()
        def elf(rel, etype):
            p = os.path.join(wd, "packages-split", rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(b"\x7fELF\x01\x01" + b"\0" * 10 + bytes([etype, 0]) + b"\0" * 40)
        elf("libc6/usr/lib/libc.so.6", 3)
        elf("libc6/usr/bin/nodebug", 2)
        elf("libc6/usr/lib/Scrt1.o", 1)
        elf("libc6-dev/usr/lib/crt1.o", 1)
        comp = c.Compiled({"a.c"}, "t", False, {"a.c": {"/usr/lib/libc.so.6"}})
        self.assertEqual(c.elf_without_debug(wd, comp), ["/usr/bin/nodebug"])


class Decide(unittest.TestCase):
    def comp(self, files, bins=None):
        return c.Compiled(files, "t", False, bins)

    def test_matrix(self):
        r = c.decide({"verdict": "REVIEW"}, ["a.c"], self.comp({"x/a.c"}), None, None, "fix")
        self.assertEqual(r["verdict"], "AFFECTED")
        r = c.decide({"verdict": "REVIEW"}, ["b.c"], self.comp({"x/a.c"}), None, None, "fix")
        self.assertEqual(r["verdict"], "NOT_AFFECTED")
        r = c.decide({"verdict": "REVIEW"}, ["b.h"], self.comp({"x/a.c"}), None, None, "fix")
        self.assertEqual(r["verdict"], "REVIEW")  # headers not fully listed, no source

    def test_build_files_only(self):
        comp = c.Compiled({"drivers/foo/foo.c"}, "kbuild", True)
        r = c.decide({"verdict": "REVIEW"}, ["arch/arm/mach-mvebu/Kconfig"], comp, None, None,
                     "the CVE record names")
        self.assertEqual(r["verdict"], "NOT_AFFECTED")
        r = c.decide({"verdict": "REVIEW"}, ["drivers/foo/Kconfig"], comp, None, None,
                     "the CVE record names")
        self.assertEqual(r["verdict"], "REVIEW")
        self.assertIn("configuration change", r["why"])

    def test_not_shipped_binary(self):
        comp = self.comp({"x/a.c"}, {"x/a.c": {"/usr/bin/tool"}})
        ship = c.Ship({"foo-bin": ("foo-bin", ["/usr/bin/tool"])}, {"libfoo1"}, False, "m")
        r = c.decide({"verdict": "REVIEW"}, ["a.c"], comp, None, ship, "fix")
        self.assertEqual((r["verdict"], r.get("justification")),
                         ("NOT_AFFECTED", "component_not_present"))

    def test_missing_debug_info_is_not_proof(self):
        comp = self.comp({"x/a.c"}, {"x/a.c": {"/usr/lib/liba.so"}})
        comp.uncovered = ["/usr/bin/nodebug"]
        r = c.decide({"verdict": "REVIEW"}, ["b.c"], comp, None, None, "fix")
        self.assertEqual(r["verdict"], "REVIEW")
        self.assertIn("no debug info", r["why"])


class Formats(unittest.TestCase):
    results = [
        {"cve": "CVE-2026-1", "package": "foo", "verdict": "AFFECTED", "why": "a.c",
         "fixes": [{"sha": "abc"}]},
        {"cve": "CVE-2026-2", "package": "foo", "verdict": "NOT_AFFECTED", "why": "b.c",
         "justification": "component_not_present"},
        {"cve": "CVE-2026-3", "package": "foo", "verdict": "FIXED", "why": "applied"},
        {"cve": "CVE-2026-4", "package": "foo", "verdict": "REVIEW", "why": "?"},
        {"cve": "CVE-2026-5", "package": "foo", "verdict": "AFFECTED", "why": "c.c"},
    ]
    products = {"foo": ("1.0", "cpe:2.3:a:x:foo:1.0:*:*:*:*:*:*:*", "pkg:yocto/core/foo@1.0")}

    def test_vex_products(self):
        cpes = ["cpe:2.3:a:x:foo:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:y:foo:1.0:*:*:*:*:*:*:*"]
        self.assertEqual(c.vex_products(cpes), [{"@id": x, "identifiers": {"cpe23": x}}
                                                for x in cpes])
        p = c.vex_products(cpes, "pkg:yocto/core/foo@1.0")
        self.assertEqual(p[0], {"@id": "pkg:yocto/core/foo@1.0",
                                "identifiers": {"purl": "pkg:yocto/core/foo@1.0",
                                                "cpe23": cpes[0]}})
        self.assertEqual(p[1], {"identifiers": {"cpe23": cpes[1]}})
        self.assertEqual(c.vex_products(cpes[0]), [{"@id": cpes[0],
                                                    "identifiers": {"cpe23": cpes[0]}}])

    def test_recipe_purl(self):
        purls = {"util-linux": {"pkg:yocto/core/util-linux@2.42.4"},
                 "foo": {"pkg:yocto/core/foo@1.0%2Bgit", "pkg:yocto/core/foo@2.0"}}
        self.assertEqual(c.recipe_purl(purls, "util-linux", "2.42.4"),
                         "pkg:yocto/core/util-linux@2.42.4")
        self.assertIsNone(c.recipe_purl(purls, "util-linux-libuuid", "2.42.4"))
        self.assertEqual(c.recipe_purl(purls, "foo", "1.0+git"), "pkg:yocto/core/foo@1.0%2Bgit")
        self.assertIsNone(c.recipe_purl(purls, "foo", "3.0"))  # two PURLs, none matches

    def test_csaf_vex_profile_rules(self):
        d = c.csaf_vex(self.results, self.products, "me", "https://example.org")
        self.assertEqual(d["document"]["category"], "csaf_vex")
        ids = {p["product_id"] for p in d["product_tree"]["full_product_names"]}
        for v in d["vulnerabilities"]:
            self.assertTrue(v["notes"])
            st = v["product_status"]
            for pids in st.values():
                self.assertTrue(set(pids) <= ids)
            for p in st.get("known_not_affected", []):  # impact statement
                self.assertTrue(any(p in f["product_ids"] for f in v.get("flags", []))
                                or any(p in t["product_ids"] for t in v.get("threats", [])))
            for p in st.get("known_affected", []):  # action statement
                self.assertTrue(any(p in r["product_ids"] for r in v.get("remediations", [])))
            for k in ("flags", "threats", "remediations"):
                self.assertNotEqual(v.get(k), [])
        cats = [r["category"] for v in d["vulnerabilities"] for r in v.get("remediations", [])]
        self.assertEqual(sorted(cats), ["none_available", "vendor_fix"])

    def test_cyclonedx(self):
        d = c.cyclonedx_vex(self.results, self.products)
        self.assertEqual(d["components"][0]["purl"], "pkg:yocto/core/foo@1.0")
        refs = {x["bom-ref"] for x in d["components"]}
        states = {"resolved", "not_affected", "exploitable", "in_triage"}
        for v in d["vulnerabilities"]:
            self.assertIn(v["analysis"]["state"], states)
            self.assertTrue({a["ref"] for a in v["affects"]} <= refs)
        self.assertTrue(d["serialNumber"].startswith("urn:uuid:"))

    def test_yocto_report(self):
        rep = {"version": "1", "package": [{"name": "foo", "issue": [
            {"id": r["cve"], "status": "Unpatched"} for r in self.results]}]}
        out = c.yocto_report(rep, self.results)
        st = {i["id"]: (i["status"], i.get("detail")) for i in out["package"][0]["issue"]}
        self.assertEqual(st["CVE-2026-2"], ("Ignored", "not-applicable-config"))
        self.assertEqual(st["CVE-2026-3"], ("Patched", "backported-patch"))
        self.assertEqual(st["CVE-2026-1"][0], "Unpatched")
        self.assertEqual(rep["package"][0]["issue"][1]["status"], "Unpatched")  # input untouched


def run(cmd, **kw):
    """Run a helper script; on failure, show what it printed."""
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode:
        raise RuntimeError(f"{os.path.basename(cmd[1])} failed:\n{r.stdout}\n{r.stderr}")
    return r


class Config(unittest.TestCase):
    """#if blocks the build configuration leaves out."""

    def setUp(self):
        self.d = tempfile.mkdtemp()

    def write(self, rel, text):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
        return p

    def macros(self, vals, complete=("CONFIG_",)):
        m = c.Macros()
        m.vals, m.complete = dict(vals), complete
        return m

    def test_eval_if(self):
        m = self.macros({"CONFIG_A": 1, "CONFIG_B_MODULE": 1, "CONFIG_SPL_NET": 1})
        states, _ = c.config_regions("", m)
        U = c.UNKNOWN

        def ev(e):
            return c.config_regions(f"#if {e}\nx\n#endif\n", m)[0][1]
        self.assertIs(ev("defined(CONFIG_A)"), True)
        self.assertIsInstance(ev("defined CONFIG_NOT_SET"), tuple)
        self.assertIs(ev("IS_ENABLED(CONFIG_B)"), True)
        self.assertIsInstance(ev("IS_BUILTIN(CONFIG_B)"), tuple)
        self.assertIs(ev("CONFIG_IS_ENABLED(NET)"), True)          # U-Boot SPL option
        self.assertIsInstance(ev("CONFIG_IS_ENABLED(USB)"), tuple)
        self.assertIsInstance(ev("IS_ENABLED(CONFIG_X) && OTHER"), tuple)
        self.assertIs(ev("IS_ENABLED(CONFIG_X) || OTHER"), U)      # OTHER is not known
        self.assertIs(ev("LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)"), U)
        self.assertIs(ev("(2 + 3) * 2 == 10"), True)
        self.assertIs(ev("__has_include(<a.h>)"), U)

    def test_regions(self):
        m = self.macros({"CONFIG_A": 1})
        text = ("a\n#ifdef CONFIG_X\nx1\n#else\ne1\n#endif\n#if defined(CONFIG_A)\na1\n"
                "#elif OTHER\nx2\n#endif\n#if OTHER\nu1\n#endif\n/*\n#if 0\n*/\nc1\n"
                "#define LOCAL 0\n#if LOCAL\nx3\n#endif\n")
        states, defs = c.config_regions(text, m)
        got = dict(zip(text.split("\n"), states))
        self.assertEqual(got["x1"], (False, "#ifdef CONFIG_X"))
        self.assertIs(got["e1"], True)
        self.assertIs(got["a1"], True)
        self.assertEqual(got["x2"], (False, "the #elif side of #if defined(CONFIG_A)"))
        self.assertIs(got["u1"], c.UNKNOWN)
        self.assertIs(got["c1"], True)            # an #if in a comment is no #if
        self.assertEqual(got["x3"], (False, "#if LOCAL"))
        self.assertEqual(defs, [("LOCAL", 0)])

    def test_kbuild_macros(self):
        # U-Boot: one build directory per UBOOT_CONFIG
        self.write("build/sd/include/generated/autoconf.h",
                   "#define CONFIG_A 1\n#define CONFIG_STR \"x\"\n")
        self.write("build/sd/drivers/.x.o.cmd",
                   "savedcmd_drivers/x.o := gcc -DCONFIG_SPL_BUILD -c x.c\n"
                   "source_drivers/x.o := drivers/x.c\n\ndeps_drivers/x.o := \\\n"
                   "  include/configs/board.h \\\n\n")
        self.write("src/include/configs/board.h", "#define CONFIG_SYS_BOARD_X 1\n")
        comp = c.compiled_from_kbuild(os.path.join(self.d, "build"), objects=True)
        m = c.kbuild_macros(os.path.join(self.d, "build"), comp, [os.path.join(self.d, "src")])
        self.assertEqual(m.get("CONFIG_A"), 1)
        self.assertIsNone(m.get("CONFIG_NOT_SET"))
        self.assertIs(m.get("CONFIG_SPL_BUILD"), c.UNKNOWN)      # -D on the command line
        self.assertIs(m.get("CONFIG_SYS_BOARD_X"), c.UNKNOWN)    # defined by a header
        self.assertIs(m.get("HAVE_X"), c.UNKNOWN)

    def test_header_macros(self):
        self.write("build/config.h", "#define HAVE_A 1\n/* #undef HAVE_B */\n/* #undef HAVE_D */\n"
                   "/* #undef HAVE_E */\n")
        self.write("build/include/libxml/xmlversion.h",
                   "#ifndef __XML_VERSION_H__\n#define __XML_VERSION_H__\n"
                   "#if 0\n#define LIBXML_X_ENABLED\n#endif\n#if 1\n#define LIBXML_Y_ENABLED\n#endif\n"
                   "#endif\n")
        self.write("build/include/openssl/configuration.h",
                   "#ifndef OPENSSL_CONFIGURATION_H\n# define OPENSSL_CONFIGURATION_H\n"
                   "# ifndef OPENSSL_NO_QUIC\n#  define OPENSSL_NO_QUIC\n# endif\n#endif\n")
        self.write("build/Makefile", "DEFS = -DHAVE_CONFIG_H -DHAVE_D\n")
        self.write("src/compat.h", "#ifndef HAVE_E\n#define HAVE_E 1\n#endif\n")
        m = c.header_macros(self.d, os.path.join(self.d, "build"), os.path.join(self.d, "src"))
        self.assertEqual(m.get("HAVE_A"), 1)
        self.assertIsNone(m.get("HAVE_B"))
        self.assertIs(m.get("HAVE_D"), c.UNKNOWN)       # -D flag
        self.assertIs(m.get("HAVE_E"), c.UNKNOWN)       # the source defines it
        self.assertIsNone(m.get("LIBXML_X_ENABLED"))
        self.assertEqual(m.get("LIBXML_Y_ENABLED"), "")
        self.assertIs(m.get("ANYTHING_ELSE"), c.UNKNOWN)
        self.assertEqual(m.get("OPENSSL_NO_QUIC"), "?")       # defined, value not known
        # code: a default value does not make the real value known
        states, _defs = c.config_regions("#ifndef HAVE_F\n#define HAVE_F 0\n#endif\n"
                                         "#if HAVE_F\nx\n#endif\n", m)
        self.assertIs(states[4], c.UNKNOWN)
        # in-tree build: no separate build directory, nothing is trusted
        self.assertIsNone(c.header_macros(self.d, os.path.join(self.d, "src"),
                                          os.path.join(self.d, "src")))

    def git(self, repo, *args):
        return subprocess.run(["git", "-C", repo, "-c", "user.name=T", "-c", "user.email=t@t",
                               *args], capture_output=True, text=True, check=True).stdout.strip()

    def test_config_check(self):
        repo = os.path.join(self.d, "up")
        body = "".join(f"int pad{i};\n" for i in range(10))
        code = (body + "#ifdef HAVE_ZLIB\nstatic int inflate_it(int n)\n{\n\treturn buf[n];\n}\n"
                "#endif\n" + body + "#ifdef HAVE_A\nstatic int parse(int n)\n{\n\treturn tab[n];\n}\n"
                "#endif\n")
        self.write("up/src/a.c", code)
        os.makedirs(repo, exist_ok=True)
        self.git(repo, "init", "-q")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "init")
        # your source: the same code, a bit further down
        self.write("src/src/a.c", "/* vendor header */\n" + code)
        p = self.write("up/src/a.c", code.replace("return buf[n];", "return n < 64 ? buf[n] : 0;"))
        self.git(repo, "commit", "-q", "-am", "fix inflate")
        fix1 = self.git(repo, "rev-parse", "HEAD")
        with open(p, "w") as f:
            f.write(code.replace("return tab[n];", "if (n >= 64)\n\t\treturn 0;\n\treturn tab[n];"))
        self.git(repo, "commit", "-q", "-am", "fix parse")
        fix2 = self.git(repo, "rev-parse", "HEAD")
        hunks = c.fix_hunks(repo, fix2, "src/a.c")
        self.assertTrue(any(ch for _t, ch in hunks[0]))
        self.write("build/config.h", "#define HAVE_A 1\n/* #undef HAVE_ZLIB */\n")
        m = c.header_macros(self.d, os.path.join(self.d, "build"), os.path.join(self.d, "src"))
        cc = c.ConfigCheck(m)

        def path_of(f):
            return os.path.join(self.d, "src", f)
        why = cc.off(repo, [[fix1]], ["src/a.c"], path_of)
        self.assertEqual(why, "src/a.c inside #ifdef HAVE_ZLIB")
        self.assertIsNone(cc.off(repo, [[fix2]], ["src/a.c"], path_of))      # HAVE_A is set
        self.assertIsNone(cc.off(repo, [[fix1], [fix2]], ["src/a.c"], path_of))  # both needed
        # the fixed code is not in your source: no decision
        self.write("src/src/a.c", "int other;\n")
        self.assertIsNone(c.ConfigCheck(m).off(repo, [[fix1]], ["src/a.c"], path_of))

    def test_locate_short_piece(self):
        lines = ["#ifdef X", "return 0;", "#endif", "return 0;"]
        hunk = [("ctx a", False), ("return 0;", True), ("ctx b", False)]
        self.assertEqual(c.locate(hunk, lines), [])   # one short line: could be anywhere


class EndToEnd(unittest.TestCase):
    """Scan the fake build and check every verdict."""

    @classmethod
    def setUpClass(cls):
        cls.root = tempfile.mkdtemp()
        run([sys.executable, os.path.join(HERE, "mkfixture.py"), cls.root])
        t = cls.root
        out = os.path.join(t, "out")
        run([sys.executable, os.path.join(os.path.dirname(HERE), "cvereach.py"),
             "scan", "--tmpdir", f"{t}/tmp", "--out", out,
             "--report", f"{t}/tmp/deploy/images/machine/"
             "test-image-machine.rootfs-1.sbom-cve-check.yocto.json",
             "--repo", f"libfoo={t}/up/libfoo", "--include-kernel",
             "--kernel-build", f"{t}/kbuild", "--kernel-backports",
             "--repo", f"linux={t}/kfull", "--repos-dir", f"{t}/repos"], cwd=t)
        with open(os.path.join(out, "results.json")) as f:
            cls.v = {r["cve"]: r for r in json.load(f)}
        cls.out = out

    def test_verdicts(self):
        expect = {
            "CVE-2026-5001": "AFFECTED",      # pull request, squash merge
            "CVE-2026-5002": "FIXED",         # pull request, merge commit, backported
            "CVE-2026-5003": "REVIEW",        # only a header is used
            "CVE-2026-5004": "NOT_AFFECTED",  # script in a package not in the image
            "CVE-2026-5005": "AFFECTED",      # advisory Fix-Commit
            "CVE-2026-5006": "AFFECTED",      # names the CVE, + cherry-picked backport
            "CVE-2026-5007": "NOT_AFFECTED",  # header included only by a ptest binary
            "CVE-2026-5008": "NOT_AFFECTED",  # record blob: binary not in the image
            "CVE-2026-5009": "REVIEW",        # pull request of another repository
            "CVE-2026-5010": "REVIEW",        # CVE id must not match CVE-2026-50100
            "CVE-2026-5011": "REVIEW",        # fix was reverted
            "CVE-2026-6001": "NOT_AFFECTED",  # recipe not installed
            "CVE-2026-7001": "FIXED",         # kernel fix in mainline v7.2
            "CVE-2026-7002": "REVIEW",        # kernel: only header used
            "CVE-2026-7003": "FIXED",         # kernel: vendor backport
            "CVE-2026-7004": "AFFECTED",      # kernel module in the image
            "CVE-2026-7005": "NOT_AFFECTED",  # kernel module not in the image
            "CVE-2026-7006": "FIXED",         # kernel: fixed in 7.2.10, kernel is 7.2.15
            "CVE-2026-7007": "NOT_AFFECTED",  # host tool
            "CVE-2026-7008": "NOT_AFFECTED",  # fix inside #ifdef of an unset option
            "CVE-2026-7009": "AFFECTED",      # fix inside #if of a set option
            "CVE-2026-7010": "NOT_AFFECTED",  # another board's device tree
            "CVE-2026-7011": "AFFECTED",      # this board's device tree
            "CVE-2026-7012": "FIXED",         # OE-core: fixed-version 6.9, kernel 7.2
            "CVE-2026-7013": "NOT_AFFECTED",  # OE-core: not-applicable-platform
            "CVE-2026-7014": "REVIEW",        # OE-core: ignored, kept for a human
            "CVE-2026-7015": "NOT_AFFECTED",  # OE-core group: cpe-incorrect
            "CVE-2026-7016": "NOT_AFFECTED",  # header change inside an unset #ifdef
        }
        got = {k: self.v[k]["verdict"] for k in expect if k in self.v}
        self.assertEqual(got, expect)

    def test_details(self):
        self.assertIn("related", self.v["CVE-2026-5006"]["why"])
        self.assertIn("backport", self.v["CVE-2026-5006"]["why"])
        self.assertIn("reverted", self.v["CVE-2026-5011"]["why"])
        self.assertTrue(self.v["CVE-2026-5004"].get("image_specific"))
        self.assertIn("mainline v7.2", self.v["CVE-2026-7001"]["why"])
        self.assertIn("applied in", self.v["CVE-2026-7003"]["why"])
        self.assertIn("fixed in 7.2.20", self.v["CVE-2026-7004"]["why"])
        self.assertIn("inside #ifdef CONFIG_FOO_DEBUG", self.v["CVE-2026-7008"]["why"])
        self.assertTrue(self.v["CVE-2026-7008"].get("config_off"))
        self.assertNotIn("_used", self.v["CVE-2026-7009"])
        self.assertIn("none is built into a device tree blob", self.v["CVE-2026-7010"]["why"])
        self.assertIn("board.dtb", self.v["CVE-2026-7011"]["why"])
        self.assertIn("this kernel is 7.2.15", self.v["CVE-2026-7012"]["why"])
        self.assertIn("OE-core cve-exclusion.inc: ignored: design issue, can be firewalled",
                      self.v["CVE-2026-7014"]["why"])
        self.assertEqual(self.v["CVE-2026-7015"].get("justification"), "component_not_present")
        self.assertIn("inside #ifdef CONFIG_FOO_DEBUG (its other files are not compiled)",
                      self.v["CVE-2026-7016"]["why"])
        self.assertNotIn("OE-core", self.v["CVE-2026-7001"]["why"])

    def test_spotcheck(self):
        t = self.root
        r = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "spotcheck.py"),
                            "--out", self.out, "--tmpdir", f"{t}/tmp", "--kernel-build",
                            f"{t}/kbuild", "--linux-repo", f"{t}/kfull"],
                           capture_output=True, text=True, cwd=t)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0 failed", r.stdout)
        self.assertNotIn("SKIP", r.stdout)

    def test_outputs(self):
        for name in ("report.html", "openvex.json", "csaf-vex.json", "cyclonedx-vex.json",
                     "cve-report.yocto.json", "summary.txt"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, name)) > 0, name)
        with open(os.path.join(self.out, "cve-status", "libfoo.inc")) as f:
            inc = f.read()
        self.assertNotIn("CVE-2026-5004", inc)  # image-specific: not in CVE_STATUS
        self.assertIn("CVE-2026-5007", inc)

    def test_openvex_purl(self):
        with open(os.path.join(self.out, "openvex.json")) as f:
            st = json.load(f)["statements"]
        ids = {s["vulnerability"]["name"]: s["products"][0]["@id"] for s in st}
        self.assertEqual(ids["CVE-2026-5001"], "pkg:yocto/core/libfoo@1")  # from the SBOM
        self.assertTrue(ids["CVE-2026-6001"].startswith("cpe:2.3:"))  # barlib: no PURL


if __name__ == "__main__":
    unittest.main()
