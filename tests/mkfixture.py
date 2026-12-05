#!/usr/bin/env python3
"""Build a fake Yocto TMPDIR, upstream repos and CVE records for cvereach."""
import json
import os
import shutil
import subprocess
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/cvt"
shutil.rmtree(ROOT, ignore_errors=True)
os.makedirs(ROOT)
T = [1767225600]  # 2026-01-01


def git(repo, *args, author="Alice <alice@example.org>", env_extra=None, out=False):
    if args[0] == "commit":
        T[0] += 3600 * 30
    env = dict(os.environ, GIT_AUTHOR_DATE=f"@{T[0]} +0000", GIT_COMMITTER_DATE=f"@{T[0]} +0000",
               GIT_COMMITTER_NAME="Committer", GIT_COMMITTER_EMAIL="c@example.org",
               GIT_AUTHOR_NAME="Committer", GIT_AUTHOR_EMAIL="c@example.org")
    if env_extra:
        env.update(env_extra)
    cmd = ["git", "-C", repo] + list(args)
    if args[0] == "commit":
        cmd += ["--author", author]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{cmd}: {r.stderr}")
    return r.stdout.strip()


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)


def edit(repo, rel, old, new):
    p = os.path.join(repo, rel)
    s = open(p).read()
    assert old in s, (rel, old)
    write(p, s.replace(old, new, 1))


def commit(repo, msg, author="Alice <alice@example.org>"):
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", msg, author=author)
    return git(repo, "rev-parse", "HEAD")


def lines(name, n=30):
    return "".join(f"/* {name} line {i} */\n" for i in range(n))


# ------------------------------------------------------------ upstream libfoo
up = os.path.join(ROOT, "up", "libfoo")
os.makedirs(up)
git(up, "init", "-q", "-b", "main")
git(up, "remote", "add", "origin", "https://github.com/foo/libfoo")
write(f"{up}/Makefile", "all:\n")
write(f"{up}/README", "libfoo\n")
write(f"{up}/NEWS", "news\n")
write(f"{up}/src/parser.c", '#include "util.h"\n' + lines("parser"))
write(f"{up}/src/net.c", lines("net"))
write(f"{up}/src/util.h", lines("util"))
write(f"{up}/src/extra.c", '#include "util.h"\n' + lines("extra"))
write(f"{up}/src/old.h", lines("old"))
write(f"{up}/src/ptest.c", '#include "old.h"\n' + lines("ptest"))
write(f"{up}/src/shell.c.in", lines("shell"))
write(f"{up}/src/recover.c", lines("recover"))
write(f"{up}/tools/tool.py", "".join(f"# tool line {i}\n" for i in range(30)))
write(f"{up}/include/foo.h", lines("foo"))
commit(up, "Initial import")
git(up, "tag", "v1.0")
base_tree = os.path.join(ROOT, "base")
subprocess.run(["git", "-C", up, "worktree", "add", "-q", base_tree, "v1.0"], check=True)

S = {}
edit(up, "src/parser.c", "parser line 5 */", "parser line 5 fixed overflow */")
S["pr12"] = commit(up, "parser: fix overflow (#12)")

git(up, "checkout", "-q", "-b", "bob-fix")
edit(up, "src/net.c", "net line 3 */", "net line 3 check length */")
S["pr20a"] = commit(up, "net: check length", author="Bob <bob@example.org>")
edit(up, "src/net.c", "net line 9 */", "net line 9 add bound */")
S["pr20b"] = commit(up, "net: add bound", author="Bob <bob@example.org>")
git(up, "checkout", "-q", "main")
git(up, "merge", "-q", "--no-ff", "bob-fix", "-m", "Merge pull request #20 from bob/fix")

edit(up, "src/util.h", "util line 4 */", "util line 4 leak fix */")
edit(up, "src/extra.c", "extra line 4 */", "extra line 4 leak fix */")
S["issue30"] = commit(up, "util: fix leak\n\nFixes #30", author="Dan <dan@example.org>")

edit(up, "tools/tool.py", "# tool line 7\n", "# tool line 7 safe path\n")
write(f"{up}/Misc/NEWS.d/next/x.rst", "tool fix\n")
S["gh40"] = commit(up, "gh-40: fix tool path handling (GH-41)", author="Eve <eve@example.org>")

edit(up, "src/net.c", "net line 20 */", "net line 20 no double free */")
S["c5"] = commit(up, "net: fix double free", author="Carol <carol@example.org>")
write(f"{up}/advisories/FOO-SA-2026-0001",
      f"double free in net\n\nCVE-Id: CVE-2026-5005\nFix-Commit: {S['c5']} (1.1)\n")
S["adv"] = commit(up, "advisories: add FOO-SA-2026-0001 (CVE-2026-5005)", author="Carol <carol@example.org>")

edit(up, "src/parser.c", "parser line 15 */", "parser line 15 harden lookup */")
S["c7"] = commit(up, "parser: harden lookup (CVE-2026-5006)")
T[0] -= 3600 * 29  # one hour later
edit(up, "src/parser.c", "parser line 20 */", "parser line 20 harden lookup */")
c7full = git(up, "rev-parse", "HEAD~0")
S["c7bp"] = commit(up, f"parser: harden lookup\n\n(cherry picked from commit {c7full})")
T[0] -= 3600 * 29
edit(up, "src/parser.c", "parser line 25 */", "parser line 25 cleanup */")
S["c7b"] = commit(up, "parser: cleanup lookup")

edit(up, "src/old.h", "old line 2 */", "old line 2 fixed */")
S["c8"] = commit(up, "old: fix CVE-2026-5007", author="drh <>")

edit(up, "src/net.c", "net line 25 */", "net line 25 other */")
S["c10"] = commit(up, "net: fix CVE-2026-50100", author="Carol <carol@example.org>")

edit(up, "src/net.c", "net line 27 */", "net line 27 bound check */")
S["c11"] = commit(up, "net: bound check (CVE-2026-5011)", author="Carol <carol@example.org>")
full11 = git(up, "rev-parse", "HEAD")
edit(up, "src/net.c", "net line 27 bound check */", "net line 27 */")
S["c11r"] = commit(up, f'Revert "net: bound check (CVE-2026-5011)"\n\nThis reverts commit {full11}.',
                   author="Carol <carol@example.org>")
edit(up, "NEWS", "news\n", "news\n1.1: CVE-2026-5001 CVE-2026-5006\n")
S["rel"] = commit(up, "Release 1.1\n\nFixes CVE-2026-5001 and CVE-2026-5006.", author="Rel <rel@example.org>")

# ------------------------------------------------------------ fake TMPDIR
tmp = os.path.join(ROOT, "tmp")
wd = os.path.join(tmp, "work", "cortexa9", "libfoo", "1.0")
src = os.path.join(wd, "sources", "libfoo-1.0")
shutil.copytree(base_tree, src, ignore=shutil.ignore_patterns(".git"))
# release tarball: the shell is generated at the top level
os.rename(f"{src}/src/shell.c.in", f"{src}/shell.c")
os.remove(f"{src}/src/recover.c")
# the recipe backports PR #20
for sha in (S["pr20a"], S["pr20b"]):
    patch = subprocess.run(["git", "-C", up, "format-patch", "-1", "--stdout", sha],
                           capture_output=True, text=True, check=True).stdout
    subprocess.run(["patch", "-p1", "-s", "-d", src], input=patch, text=True, check=True)
write(f"{wd}/pkgdata/debugsources/libfoo-debugsources.json", json.dumps({
    "usr/lib/libfoo.so.1": ["libfoo-1.0/src/parser.c", "libfoo-1.0/src/net.c"],
    "usr/bin/footool": ["libfoo-1.0/shell.c"],
    "usr/lib/libfoo/ptest/runtests": ["libfoo-1.0/src/ptest.c"]}))
rt = f"{wd}/pkgdata/runtime"
write(f"{rt}/libfoo", 'PKG:libfoo: libfoo1\nFILES_INFO:libfoo: {"/usr/lib/libfoo.so.1": 100}\n')
write(f"{rt}/libfoo-bin", 'FILES_INFO:libfoo-bin: {"/usr/bin/footool": 100}\n')
write(f"{rt}/libfoo-tools", 'FILES_INFO:libfoo-tools: {"/usr/lib/libfoo/tool.py": 10}\n')
write(f"{rt}/libfoo-ptest", 'FILES_INFO:libfoo-ptest: {"/usr/lib/libfoo/ptest/runtests": 10}\n')
write(f"{rt}/libfoo-dev", 'FILES_INFO:libfoo-dev: {"/usr/include/foo.h": 10}\n')
write(f"{rt}/libfoo.packaged", "")
for pkg, path in (("libfoo", "usr/lib/libfoo.so.1"), ("libfoo-bin", "usr/bin/footool")):
    os.makedirs(os.path.dirname(f"{wd}/packages-split/{pkg}/{path}"), exist_ok=True)
    with open(f"{wd}/packages-split/{pkg}/{path}", "wb") as f:
        f.write(b"\x7fELF" + b"\0" * 60)

# objects the libfoo build made (not extra.c)
for o in ("src/parser.o", "src/net.o", "shell.o"):
    write(f"{wd}/build/{o}", "")

# barlib: built, not installed
bwd = os.path.join(tmp, "work", "cortexa9", "barlib", "2.0")
write(f"{bwd}/image/usr/lib/libbar.so.2", "x")
write(f"{bwd}/pkgdata/runtime/barlib", 'FILES_INFO:barlib: {"/usr/lib/libbar.so.2": 1}\n')

# u-boot-x: deployed, no package in the image
uwd = os.path.join(tmp, "work", "machine", "u-boot-x", "2026.10")
write(f"{uwd}/pkgdata/runtime/u-boot-x", 'FILES_INFO:u-boot-x: {"/boot/u-boot.img": 1}\n')
write(f"{uwd}/deploy-u-boot-x/u-boot.imx", "x")

# kernel: upstream repo (full history), and a shallow vendor tree with a
# backport of the second fix under another commit id
kfull = os.path.join(ROOT, "kfull")
os.makedirs(kfull)
git(kfull, "init", "-q", "-b", "main")
write(f"{kfull}/Makefile", "VERSION = 7\nPATCHLEVEL = 2\nSUBLEVEL = 15\n")
write(f"{kfull}/kernel/fork.c", lines("fork"))
FOO_BLOCKS = """#ifdef CONFIG_FOO_DEBUG
static int foo_debug_dump(void)
{
\treturn foo_debug_len;
}
#endif
/* a */
/* b */
/* c */
/* d */
/* e */
#if IS_ENABLED(CONFIG_FOO)
static int foo_parse(void)
{
\treturn foo_len;
}
#endif
"""
write(f"{kfull}/drivers/foo/foo.c", lines("foo") + FOO_BLOCKS)
write(f"{kfull}/include/linux/foo.h", lines("fooh") + """#ifdef CONFIG_FOO_DEBUG
static inline int foo_debug_hdr(void)
{
\treturn foo_hdr_len;
}
#endif
""")
commit(kfull, "Linux 7.2")
edit(kfull, "drivers/foo/foo.c", "foo line 3 */", "foo line 3 fix */")
S["k1"] = commit(kfull, "foo: fix use-after-free")
git(kfull, "tag", "v7.2")
ksrc = os.path.join(ROOT, "ksrc")
subprocess.run(["git", "clone", "-q", "--depth", "1", "file://" + kfull, ksrc], check=True)
edit(kfull, "drivers/foo/foo.c", "foo line 10 */", "foo line 10 no overflow */")
S["k2"] = commit(kfull, "foo: fix overflow")
edit(ksrc, "drivers/foo/foo.c", "foo line 10 */", "foo line 10 no overflow */")
S["k2bp"] = commit(ksrc, "foo: fix overflow (vendor backport)")
# fixes inside #if blocks: CONFIG_FOO_DEBUG is not set, CONFIG_FOO is
edit(kfull, "drivers/foo/foo.c", "return foo_debug_len;", "return min(foo_debug_len, 64);")
S["k3"] = commit(kfull, "foo: bound the debug dump")
edit(kfull, "drivers/foo/foo.c", "return foo_len;", "return min(foo_len, 64);")
S["k4"] = commit(kfull, "foo: bound the parser")
edit(kfull, "include/linux/foo.h", "return foo_hdr_len;", "return min(foo_hdr_len, 8);")
S["k5"] = commit(kfull, "foo: bound the debug helper")
kb = os.path.join(ROOT, "kbuild")
write(f"{kb}/drivers/foo/.foo.o.cmd",
      "source_drivers/foo/foo.o := drivers/foo/foo.c\n\ndeps_drivers/foo/foo.o := \\\n"
      "  include/linux/foo.h \\\n  $(wildcard include/config/FOO) \\\n\n")
write(f"{kb}/drivers/bar/.bar.o.cmd",
      "source_drivers/bar/bar.o := drivers/bar/bar.c\n\ndeps_drivers/bar/bar.o := \\\n"
      "  include/linux/foo.h \\\n\n")
write(f"{kb}/drivers/bar/bar.mod", "drivers/bar/bar.o\n")
write(f"{kb}/drivers/baz/.baz.o.cmd", "source_drivers/baz/baz.o := drivers/baz/baz.c\n\n")
write(f"{kb}/drivers/baz/baz.mod", "drivers/baz/baz.o\n")
write(f"{kb}/scripts/dtc/.dtc.o.cmd", "source_scripts/dtc/dtc.o := scripts/dtc/dtc.c\n\n")
# the board's device tree blob
write(f"{kb}/arch/arm/boot/dts/.board.dtb.cmd",
      "source_arch/arm/boot/dts/board.dtb := arch/arm/boot/dts/board.dts\n\n"
      "deps_arch/arm/boot/dts/board.dtb := \\\n  arch/arm/boot/dts/board.dts \\\n"
      "  arch/arm/boot/dts/board-common.dtsi \\\n\n")
# OE-core's hand-made CVE statuses, found through conf/bblayers.conf
write(f"{ROOT}/conf/bblayers.conf", 'BBLAYERS ?= " \\\n  ${TOPDIR}/oe/meta \\\n  "\n')
write(f"{ROOT}/oe/meta/recipes-kernel/linux/cve-exclusion.inc",
      'CVE_STATUS[CVE-2026-7001] = "ignored: not looked at by cvereach"\n'
      'CVE_STATUS[CVE-2026-7012] = "fixed-version: Fixed from 6.9rc1"\n'
      'CVE_STATUS[CVE-2026-7013] = "not-applicable-platform: Issue only affects RHEL"\n'
      'CVE_STATUS[CVE-2026-7014] = "ignored: design issue, \\\n'
      '    can be firewalled"\n')
write(f"{ROOT}/oe/meta/conf/distro/include/cve-extra-exclusions.inc",
      'CVE_STATUS_GROUPS += "CVE_STATUS_HIST"\nCVE_STATUS_HIST = "CVE-2026-7015"\n'
      'CVE_STATUS_HIST[status] = "cpe-incorrect: not Linux"\n')
os.symlink(ksrc, f"{kb}/source")
write(f"{kb}/include/generated/autoconf.h", "#define CONFIG_FOO 1\n#define CONFIG_BAR_MODULE 1\n")
for o in ("drivers/foo/foo.o", "drivers/bar/bar.o", "drivers/baz/baz.o", "scripts/dtc/dtc.o"):
    write(f"{kb}/{o}", "")
kwd = os.path.join(tmp, "work", "machine", "linux-test", "7.2")
write(f"{kwd}/pkgdata/runtime/kernel-module-bar-7.2",
      'FILES_INFO:kernel-module-bar-7.2: {"/lib/modules/7.2/kernel/drivers/bar/bar.ko": 1}\n')
write(f"{kwd}/pkgdata/runtime/kernel-module-baz-7.2",
      'FILES_INFO:kernel-module-baz-7.2: {"/lib/modules/7.2/kernel/drivers/baz/baz.ko": 1}\n')
os.makedirs(kwd, exist_ok=True)

# image: rootfs and deploy
rootfs = os.path.join(tmp, "work", "machine", "test-image", "1.0", "rootfs")
write(f"{rootfs}/usr/lib/libfoo.so.1", "x")
write(f"{rootfs}/lib/modules/7.2/kernel/drivers/baz/baz.ko", "x")
img = os.path.join(tmp, "deploy", "images", "machine")
os.makedirs(img)
write(f"{img}/test-image-machine.rootfs-1.manifest",
      "libfoo1 cortexa9 1.0\nbusybox cortexa9 1.38\nkernel-module-baz-7.2 machine 7.2\n")


def pkg(name, cves):
    return {"name": name, "version": "1", "issue": [{"id": c, "status": "Unpatched"} for c in cves]}


write(f"{img}/test-image-machine.rootfs-1.sbom-cve-check.yocto.json", json.dumps({
    "version": "1", "package": [
        pkg("libfoo", [f"CVE-2026-50{i:02d}" for i in range(1, 12)]),
        pkg("barlib", ["CVE-2026-6001"]),
        pkg("u-boot-x", ["CVE-2026-6002"]),
        pkg("linux-test", ["CVE-2026-7001", "CVE-2026-7002", "CVE-2026-7003", "CVE-2026-7004",
                           "CVE-2026-7005", "CVE-2026-7006", "CVE-2026-7007", "CVE-2026-7008",
                           "CVE-2026-7009", "CVE-2026-7010", "CVE-2026-7011", "CVE-2026-7012",
                           "CVE-2026-7013", "CVE-2026-7014", "CVE-2026-7015",
                           "CVE-2026-7016"]),
    ]}))

# the image SPDX SBOM: OE-core gives every recipe a pkg:yocto PURL; here only libfoo
write(f"{img}/test-image-machine.rootfs-1.spdx.json", json.dumps({
    "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [
        {"type": "software_Package", "name": "libfoo1",
         "software_packageUrl": "pkg:yocto/core/libfoo@1",
         "externalIdentifier": [{"type": "ExternalIdentifier",
                                 "externalIdentifierType": "packageUrl",
                                 "identifier": "pkg:yocto/core/libfoo@1"}]},
    ]}))

# ------------------------------------------------------------ CVE records
db = os.path.join(tmp, "deploy", "sbom-cve-check", "databases", "cvelist", "cves", "2026")


def record(cve, urls, files=None, versions=None):
    aff = {"vendor": "x", "product": "y"}
    if files:
        aff["programFiles"] = files
    if versions:
        aff["versions"] = versions
    num = cve.split("-")[2]
    write(f"{db}/{num[:-3]}xxx/{cve}.json", json.dumps({"containers": {"cna": {
        "affected": [aff], "references": [{"url": u} for u in urls]}}}))


GH = "https://github.com/foo/libfoo"


def rng(stable, mainline):
    """Kernel CNA version ranges: fixed in a 7.2.y release and in mainline."""
    return [{"version": stable, "lessThanOrEqual": "7.2.*", "status": "unaffected",
             "versionType": "semver"},
            {"version": mainline, "lessThanOrEqual": "*", "status": "unaffected",
             "versionType": "original_commit_for_fix"}]


record("CVE-2026-5001", [f"{GH}/pull/12"])
record("CVE-2026-5002", [f"{GH}/pull/20"])
record("CVE-2026-5003", [f"{GH}/issues/30"])
record("CVE-2026-5004", [f"{GH}/issues/40", f"{GH}/pull/41"])
record("CVE-2026-5005", ["https://example.org/advisory"])
record("CVE-2026-5006", [])
record("CVE-2026-5007", [])
record("CVE-2026-5008", [f"{GH}/blob/v1.0/src/shell.c.in#L3", f"{GH}/blob/v1.0/src/recover.c#L1"])
record("CVE-2026-5009", ["https://github.com/other/proj/pull/12"])
record("CVE-2026-5010", [])
record("CVE-2026-5011", [])
record("CVE-2026-6001", [])
record("CVE-2026-6002", [])
record("CVE-2026-7001", [f"https://git.kernel.org/stable/c/{S['k1']}"],
       ["drivers/foo/foo.c"])
record("CVE-2026-7002", ["https://git.kernel.org/stable/c/" + "1" * 40],
       ["drivers/bar/bar.c", "include/linux/foo.h"])
record("CVE-2026-7003", [f"https://git.kernel.org/stable/c/{S['k2']}"],
       ["drivers/foo/foo.c"])
record("CVE-2026-7004", ["https://git.kernel.org/stable/c/" + "3" * 40],
       ["drivers/baz/baz.c"], rng("7.2.20", "7.3"))

record("CVE-2026-7005", ["https://git.kernel.org/stable/c/" + "5" * 40], ["drivers/bar/bar.c"])
record("CVE-2026-7006", ["https://git.kernel.org/stable/c/" + "6" * 40], ["drivers/baz/baz.c"],
       rng("7.2.10", "7.3"))
record("CVE-2026-7007", ["https://git.kernel.org/stable/c/" + "7" * 40], ["scripts/dtc/dtc.c"])
record("CVE-2026-7008", [f"https://git.kernel.org/stable/c/{S['k3']}"], ["drivers/foo/foo.c"])
record("CVE-2026-7009", [f"https://git.kernel.org/stable/c/{S['k4']}"], ["drivers/foo/foo.c"])
record("CVE-2026-7010", [], ["arch/arm64/boot/dts/vendor/other-board.dts"])
record("CVE-2026-7011", [], ["arch/arm/boot/dts/board-common.dtsi"])
for c in ("CVE-2026-7012", "CVE-2026-7013", "CVE-2026-7014", "CVE-2026-7015"):
    record(c, [])
record("CVE-2026-7016", [f"https://git.kernel.org/stable/c/{S['k5']}"],
       ["drivers/bar2/bar2.c", "include/linux/foo.h"])
json.dump({k: v[:12] for k, v in S.items()}, open(os.path.join(ROOT, "shas.json"), "w"), indent=1)
print("fixture in", ROOT)
