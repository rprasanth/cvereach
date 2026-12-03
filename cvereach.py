#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
cvereach - does a CVE reach your build?

For each CVE it finds the upstream fix commit(s), lists the source files the
fix changes, and checks them against the files your build really compiled.
It also checks whether the fix is already applied to your source tree.

Verdicts:
  FIXED         the fix is already in your source (backport or newer version)
  NOT_AFFECTED  none of the files the fix changes are compiled in your build
  AFFECTED      at least one changed file is compiled, and the fix is missing
  REVIEW        no usable fix commit found, or the data is not conclusive

Outputs: a table, an OpenVEX document (for sbom-cve-check and others) and
Yocto CVE_STATUS lines, each verdict with its evidence.
"""

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

CODE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".S", ".s",
            ".rs", ".go")
HEADER_EXT = (".h", ".hh", ".hpp")
SKIP_DIR = re.compile(r"(^|/)(tests?|testing|testdata|doc|docs|Documentation|"
                      r"examples?|selftests?)/")
SHA_IN_URL = [
    re.compile(r"/commits?/([0-9a-f]{7,40})\b"),
    re.compile(r"[?&;]id=([0-9a-f]{7,40})\b"),
    re.compile(r"[?&;]h=([0-9a-f]{7,40})\b"),
    re.compile(r"git\.kernel\.org/stable/c/([0-9a-f]{12,40})\b"),
]
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def run(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r


# ---------------------------------------------------------------- compiled set

class Compiled:
    """Set of compiled files. 'complete_headers' says whether a missing
    header really means it is not used (true for kbuild dependency files)."""

    def __init__(self, files, origin, complete_headers):
        self.files = set(f for f in files if f and not f.endswith("/"))
        self.origin = origin
        self.complete_headers = complete_headers
        self.by_name = {}
        for f in self.files:
            self.by_name.setdefault(os.path.basename(f), []).append(f)

    def has(self, path):
        for f in self.by_name.get(os.path.basename(path), []):
            if f == path or f.endswith("/" + path):
                return True
        return False


def fail(strict, msg):
    if strict:
        sys.exit("error: " + msg)
    return None


def compiled_from_yocto(workdir, strict=True):
    """Yocto writes the sources found in the debug info of every packaged
    binary to ${WORKDIR}/pkgdata/debugsources/${PN}-debugsources.json.zstd."""
    d = os.path.join(workdir, "pkgdata", "debugsources")
    if not os.path.isdir(d):
        return fail(strict, f"{d} not found (was do_package run?)")
    files = set()
    for name in os.listdir(d):
        p = os.path.join(d, name)
        if name.endswith(".json.zstd"):
            data = run(["zstd", "-dc", p]).stdout
        elif name.endswith(".json"):
            with open(p) as f:
                data = f.read()
        else:
            continue
        for srcs in json.loads(data).values():
            files.update(srcs)
    if not files:
        return fail(strict, f"no debug sources in {d} (debug info disabled?)")
    return Compiled(files, f"yocto debugsources in {d}", False)


def compiled_from_kbuild(builddir, strict=True):
    """Kbuild (Linux, U-Boot, BusyBox) keeps a .<obj>.o.cmd file per object
    with the source and every header it included."""
    files = set()
    src_re = re.compile(r"^source_\S+\s*:=\s*(\S+)")
    for root, _dirs, names in os.walk(builddir):
        for n in names:
            if not (n.startswith(".") and n.endswith(".o.cmd")):
                continue
            with open(os.path.join(root, n), errors="replace") as f:
                in_deps = False
                for line in f:
                    m = src_re.match(line)
                    if m:
                        files.add(os.path.normpath(m.group(1)))
                        continue
                    if line.startswith("deps_"):
                        in_deps = True
                        continue
                    if in_deps:
                        tok = line.strip().rstrip("\\").strip()
                        if not tok:
                            in_deps = False
                        elif not tok.startswith("$(wildcard"):
                            files.add(os.path.normpath(tok))
    if not files:
        return fail(strict, f"no kbuild .o.cmd files in {builddir}")
    return Compiled(files, f"kbuild .o.cmd files in {builddir}", True)


def compiled_from_elf(paths):
    """Compile units from DWARF. Headers are not complete this way."""
    files = set()
    for p in paths:
        out = run(["readelf", "--debug-dump=info", "--dwarf-depth=1", p]).stdout
        cu_dir = None
        for line in out.splitlines():
            if "DW_AT_comp_dir" in line:
                cu_dir = line.split(":", 1)[-1].strip().split()[-1]
            if "DW_AT_name" in line:
                name = line.split(":", 1)[-1].strip().split()[-1]
                files.add(name if name.startswith("/") or not cu_dir
                          else os.path.normpath(os.path.join(cu_dir, name)))
    return Compiled(files, "DWARF of " + ", ".join(paths), False)


def compiled_from_list(path):
    with open(path) as f:
        files = [l.strip() for l in f if l.strip()]
    return Compiled(files, f"list {path}", False)


# ---------------------------------------------------------------- fix commits

def cve_records(cve, dbs):
    """CVE records from local cvelistV5 / NVD (fkie-cad) checkouts, as
    sbom-cve-check downloads them, else cvelistV5 from GitHub."""
    year, num = cve.split("-")[1], cve.split("-")[2]
    paths = []
    if dbs.get("cvelist"):
        paths.append(os.path.join(dbs["cvelist"], "cves", year,
                                  num[:-3] + "xxx", cve + ".json"))
    if dbs.get("nvd"):
        paths.append(os.path.join(dbs["nvd"], "CVE-" + year,
                                  cve[:-2] + "xx", cve + ".json"))
    recs = []
    for p in paths:
        if os.path.exists(p):
            with open(p) as f:
                recs.append(json.load(f))
    if recs or paths:
        return recs
    url = ("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
           f"cves/{year}/{num[:-3]}xxx/{cve}.json")
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return [json.load(r)]
    except Exception:
        return []


def record_urls(obj):
    """Every 'url' string in a CVE record (cvelistV5 or NVD format)."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "url" and isinstance(v, str):
                out.append(v)
            else:
                out += record_urls(v)
    elif isinstance(obj, list):
        for v in obj:
            out += record_urls(v)
    return out


def record_program_files(recs):
    """Files the CVE record itself names (the kernel CNA fills this in)."""
    files = set()
    for rec in recs:
        for aff in rec.get("containers", {}).get("cna", {}).get("affected", []):
            files.update(aff.get("programFiles") or [])
    return sorted(files)


def commit_exists(repo, sha):
    r = run(["git", "-C", repo, "rev-parse", "--verify", "-q",
             sha + "^{commit}"], check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def search_refs(repo):
    """Search upstream branches, not local work branches."""
    r = run(["git", "-C", repo, "for-each-ref", "--count=1", "refs/remotes"],
            check=False)
    return ["--remotes"] if r.stdout.strip() else ["HEAD"]


def series_siblings(repo, sha, refs):
    """Other patches of the same series: same author, within two days,
    touching the same files. A CVE fix is often split over a series, and
    only one patch may name the CVE."""
    info = run(["git", "-C", repo, "log", "-1", "--format=%ae %at", sha]).stdout.split()
    email, t = info[0], int(info[1])
    # only code files: a release commit touching Makefile is no series
    files = [f for f in touched_files(repo, sha) if is_code(f)]
    if not files:
        return []
    # --since filters on the commit date, which is never before the author
    # date; the author date window is checked below
    since = dt.datetime.fromtimestamp(t - 2 * 86400, dt.timezone.utc)
    r = run(["git", "-C", repo, "log"] + refs +
            ["--no-merges", "-F", "--author=" + email,
             "--since=" + since.strftime("%Y-%m-%d %H:%M:%S +0000"),
             "--format=%H %at", "--"] + files, check=False)
    out = []
    for line in r.stdout.splitlines():
        s, at = line.split()
        if s != sha and abs(int(at) - t) <= 2 * 86400:
            out.append(s)
    return out


def patch_id(repo, sha):
    show = run(["git", "-C", repo, "show", "--format=", sha]).stdout
    r = subprocess.run(["git", "-C", repo, "patch-id", "--stable"],
                       input=show, capture_output=True, text=True)
    return r.stdout.split()[0] if r.stdout else sha


def find_fixes(cve, repo, overrides, dbs, kernel=False):
    """Return [(full_sha, where_found)]."""
    if cve in overrides:
        out = []
        for s in overrides[cve]:
            full = commit_exists(repo, s)
            if not full:
                sys.exit(f"error: {s} for {cve} is not in {repo}")
            out.append((full, "given with --fix"))
        return out
    refs = search_refs(repo)
    found = {}
    for url in record_urls(cve_records(cve, dbs)):
        for rx in SHA_IN_URL:
            for s in rx.findall(url):
                full = commit_exists(repo, s)
                if full:
                    found.setdefault(full, "CVE record reference")
    if kernel:  # the kernel CNA lists the exact fixes; history is huge
        return list(found.items())
    r = run(["git", "-C", repo, "log"] + refs +
            ["--no-merges", "--format=%H", "-i", "--grep", cve], check=False)
    for s in r.stdout.split():
        found.setdefault(s, "commit message names the CVE")
    for s in list(found):
        for sib in series_siblings(repo, s, refs):
            found.setdefault(sib, f"same patch series as {s[:12]}")
    # the same patch can be on several branches (stable backports)
    seen, out = set(), []
    for s, where in found.items():
        pid = patch_id(repo, s)
        if pid not in seen:
            seen.add(pid)
            out.append((s, where))
    return out


def is_code(path):
    return path.endswith(CODE_EXT) and not SKIP_DIR.search(path)


def touched_files(repo, sha):
    r = run(["git", "-C", repo, "show", "--format=", "--name-only", sha])
    return [l for l in r.stdout.splitlines() if l]


def fix_in_source(repo, sha, srcdir, code_files):
    """True if the fix can be reverse-applied to srcdir, i.e. it is there."""
    patch = run(["git", "-C", repo, "format-patch", "-1", "--stdout", sha]
                + ["--"] + code_files).stdout
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as t:
        t.write(patch)
    try:
        r = run(["patch", "-R", "-p1", "--dry-run", "--fuzz=0", "-f", "-s",
                 "-d", srcdir, "-i", t.name], check=False)
        return r.returncode == 0
    finally:
        os.unlink(t.name)


# ---------------------------------------------------------------- analysis

def decide_by_files(res, files, compiled, origin):
    code = [f for f in files if is_code(f)]
    used = [f for f in code if compiled.has(f)]
    if not code:
        res["why"] = f"{origin} names no source files"
    elif used:
        res["verdict"] = "AFFECTED"
        res["why"] = f"{', '.join(used[:5])} is compiled ({origin})"
    else:
        res["verdict"] = "NOT_AFFECTED"
        res["why"] = (f"{origin} names only {', '.join(code[:5])}"
                      f"{' ...' if len(code) > 5 else ''}, not compiled in this build")
    return res


def analyse(cve, repo, compiled, overrides, dbs, srcdir, kernel=False,
            record_files=False):
    res = {"cve": cve, "fixes": [], "verdict": "REVIEW", "why": ""}
    if record_files:
        files = record_program_files(cve_records(cve, dbs))
        if files:
            res["method"] = "record"
            return decide_by_files(res, files, compiled, "the CVE record")
        if not repo:
            res["why"] = "the CVE record names no files"
            return res
    res["method"] = "fix-commit"
    fixes = find_fixes(cve, repo, overrides, dbs, kernel)
    code, other = set(), set()
    for sha, where in fixes:
        files = touched_files(repo, sha)
        subj = run(["git", "-C", repo, "log", "-1", "--format=%s", sha]).stdout.strip()
        res["fixes"].append({"sha": sha[:12], "subject": subj, "found": where,
                             "files": files})
        for f in files:
            (code if is_code(f) else other).add(f)
    if not fixes:
        res["why"] = "no fix commit found in the CVE record or commit log"
        return res
    if not code:
        res["why"] = ("the fix commit(s) change no source code ("
                      + ", ".join(sorted(other)[:3])
                      + "); probably not the real fix, check by hand")
        return res

    code = sorted(code)
    # commits that change no code (release commits, docs) are not the fix
    noise = [f for f in res["fixes"] if not any(is_code(x) for x in f["files"])]
    res["fixes"] = [f for f in res["fixes"] if f not in noise]
    note = ""
    if noise:
        note = ("; ignored " + ", ".join(f["sha"] for f in noise)
                + " (changes no code)")
    if srcdir:
        relevant = [f for f in res["fixes"] if any(x in code for x in f["files"])]
        if relevant and all(fix_in_source(repo, f["sha"], srcdir,
                                          [x for x in f["files"] if x in code])
                            for f in relevant):
            res["verdict"] = "FIXED"
            res["why"] = "the fix is already applied in " + srcdir
            return res

    used = [f for f in code if compiled.has(f)]
    unsure = [f for f in code if f not in used and f.endswith(HEADER_EXT)
              and not compiled.complete_headers]
    shas = ", ".join(f["sha"] for f in res["fixes"])
    res["note"] = note
    if used:
        res["verdict"] = "AFFECTED"
        res["why"] = (f"{', '.join(used)} is compiled; backport {shas}")
    elif unsure:
        res["why"] = (f"{', '.join(unsure)} not seen in {compiled.origin}, "
                      "but headers are not fully listed there")
    else:
        res["verdict"] = "NOT_AFFECTED"
        many = len(res["fixes"]) > 1
        res["why"] = (f"fix{'es' if many else ''} {shas} "
                      f"change{'' if many else 's'} only {', '.join(code)}, "
                      "not compiled in this build")
    res["why"] += note
    return res


# ---------------------------------------------------------------- output

VEX_STATUS = {"FIXED": "fixed", "NOT_AFFECTED": "not_affected",
              "AFFECTED": "affected", "REVIEW": "under_investigation"}


def openvex(results, cpe, author):
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    product = {"@id": cpe, "identifiers": {"cpe23": cpe}}
    stmts = []
    for r in results:
        s = {"vulnerability": {"name": r["cve"]}, "products": [product],
             "status": VEX_STATUS[r["verdict"]], "timestamp": now}
        if r["verdict"] == "NOT_AFFECTED":
            s["justification"] = "vulnerable_code_not_present"
            s["impact_statement"] = r["why"]
        elif r["verdict"] == "AFFECTED":
            s["action_statement"] = r["why"]
        else:
            s["status_notes"] = r["why"]
        stmts.append(s)
    return {"@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "urn:cvereach:" + now, "author": author,
            "timestamp": now, "version": 1, "statements": stmts}


def cve_status_lines(results):
    out = []
    for r in results:
        why = r["why"].replace('"', "'")
        if r["verdict"] == "NOT_AFFECTED":
            out.append(f'CVE_STATUS[{r["cve"]}] = "not-applicable-config: {why}"')
        elif r["verdict"] == "FIXED":
            out.append(f'CVE_STATUS[{r["cve"]}] = "backported-patch: {why}"')
    return out


def cves_from_yocto_report(path, package):
    """CVEs still 'Unpatched' for one package in a sbom-cve-check
    yocto-cve-check-manifest report, and the package CPEs."""
    with open(path) as f:
        rep = json.load(f)
    for p in rep.get("package", []):
        if p.get("name") == package:
            cves = [i["id"] for i in p.get("issue", [])
                    if i.get("status") == "Unpatched"]
            return cves, p.get("cpes", [])
    sys.exit(f"error: package {package} not in {path}")

# ---------------------------------------------------------------- image scan

# Upstream repositories for common recipes; --repo NAME=URL adds or overrides.
REPOS = {
    "busybox": "https://git.busybox.net/busybox",
    "expat": "https://github.com/libexpat/libexpat",
    "glibc": "https://sourceware.org/git/glibc.git",
    "libxml2": "https://gitlab.gnome.org/GNOME/libxml2.git",
    "openssl": "https://github.com/openssl/openssl",
    "python3": "https://github.com/python/cpython",
    "sqlite3": "https://github.com/sqlite/sqlite",
    "util-linux": "https://github.com/util-linux/util-linux",
    "util-linux-libuuid": "https://github.com/util-linux/util-linux",
    "zstd": "https://github.com/facebook/zstd",
    "zlib": "https://github.com/madler/zlib",
    "curl": "https://github.com/curl/curl",
    "systemd": "https://github.com/systemd/systemd",
    "u-boot": "https://github.com/u-boot/u-boot",
    "u-boot-tools": "https://github.com/u-boot/u-boot",
    "u-boot-fslc": "https://github.com/u-boot/u-boot",
    "linux": "https://github.com/torvalds/linux",
}
OE_DIRS = {"build", "image", "package", "packages-split", "pkgdata",
           "sysroot-destdir", "temp", "recipe-sysroot", "recipe-sysroot-native",
           "license-destdir", "pseudo", "spdx", "deploy-rpms", "deploy-ipks",
           "deploy-debs", "deploy-source-date-epoch", "sources"}
SRC_MARKERS = ("Makefile", "configure", "configure.ac", "CMakeLists.txt",
               "meson.build", "Makefile.in", "Kconfig", "setup.py")


def recipe_workdir(tmpdir, pn):
    hits = []
    work = os.path.join(tmpdir, "work")
    for arch in os.listdir(work):
        base = os.path.join(work, arch, pn)
        if os.path.isdir(base):
            hits += [os.path.join(base, v) for v in os.listdir(base)
                     if os.path.isdir(os.path.join(base, v))]
    hits.sort(key=lambda w: (os.path.isdir(os.path.join(w, "pkgdata", "debugsources")),
                             os.path.getmtime(w)), reverse=True)
    return hits[0] if hits else None


def recipe_source(wd, pn):
    """The patched source tree (${S}) inside WORKDIR, or None."""
    for base in (os.path.join(wd, "sources"), wd):
        if not os.path.isdir(base):
            continue
        if os.path.isdir(os.path.join(base, "git")):
            return os.path.join(base, "git")
        cands = [os.path.join(base, d) for d in os.listdir(base)
                 if d not in OE_DIRS and not d.startswith(".")
                 and os.path.isdir(os.path.join(base, d))
                 and any(os.path.exists(os.path.join(base, d, m)) for m in SRC_MARKERS)]
        if len(cands) > 1:
            key = re.sub(r"\d+$", "", pn.split("-")[0]).lower()
            cands = [c for c in cands if os.path.basename(c).lower().startswith(key)] or cands
        if cands:
            return cands[0]
    return None


def recipe_compiled(wd, src):
    """Kbuild dependency files are complete (headers too), so use them when
    the recipe has them; else the debug sources Yocto recorded."""
    for b in (os.path.join(wd, "build"), src):
        if b and os.path.isdir(b):
            c = compiled_from_kbuild(b, strict=False)
            if c:
                return c
    return compiled_from_yocto(wd, strict=False)


def ensure_repo(url, cache, fetch):
    name = re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1])
    path = os.path.join(cache, name)
    if os.path.exists(os.path.join(path, "HEAD")) or os.path.isdir(os.path.join(path, ".git")):
        if fetch:
            run(["git", "-C", path, "fetch", "-q", "origin"], check=False)
        return path
    os.makedirs(cache, exist_ok=True)
    print(f"   cloning {url} (blobless, once) ...", flush=True)
    r = run(["git", "clone", "-q", "--filter=blob:none", "--no-checkout", url, path],
            check=False)
    return path if r.returncode == 0 else None


def scan_kernel(a, p, pn, cves, dbs, repos, results, statements):
    """Kernel: the CVE record names the affected files, and the kbuild
    .o.cmd files list everything compiled, headers included, without
    debug info. With --compare, also run the fix-commit method on the same
    CVEs to measure how well it agrees."""
    wd = recipe_workdir(a.tmpdir, pn)
    bdir = a.kernel_build or (os.path.join(wd, "build") if wd else None)
    compiled = compiled_from_kbuild(bdir, strict=False) if bdir and os.path.isdir(bdir) else None
    if not compiled:
        return (pn, len(cves), "skipped: no kernel build with .o.cmd files, add --kernel-build")
    print(f"== {pn} {p.get('version', '')}: {len(cves)} CVEs, "
          f"{len(compiled.files)} compiled files ({compiled.origin})", flush=True)
    krepo = None
    if a.compare:
        url = repos.get(pn) or repos.get("linux")
        krepo = url if url and os.path.isdir(url) else (
            ensure_repo(url, a.repos_dir, not a.no_fetch) if url else None)
    res, agree = [], {}
    for c in cves:
        r = analyse(c, None, compiled, {}, dbs, None, kernel=True, record_files=True)
        if krepo and r.get("method") == "record":
            try:
                r2 = analyse(c, krepo, compiled, {}, dbs, None, kernel=True)
            except Exception as e:
                r2 = {"verdict": "REVIEW", "why": f"error: {e}"}
            r["fix_commit_verdict"] = r2["verdict"]
            k = (r["verdict"], r2["verdict"])
            agree[k] = agree.get(k, 0) + 1
        r["package"] = pn
        res.append(r)
    results += res
    lines = cve_status_lines(res)
    if lines:
        with open(os.path.join(a.out, "cve-status", pn + ".inc"), "w") as f:
            f.write("\n".join(lines) + "\n")
    cpe = (p.get("cpes") or ["cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"])[0]
    statements += openvex(res, cpe, a.author)["statements"]
    if agree:
        lines = ["record files vs fix commit (same CVEs):"]
        lines += [f"  record {k[0]:<13} fix-commit {k[1]:<13} {v}"
                  for k, v in sorted(agree.items())]
        with open(os.path.join(a.out, "compare-" + pn + ".txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        print("\n".join(lines))
    counts = {}
    for r in res:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return (pn, len(cves), ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))


def scan_main(argv):
    ap = argparse.ArgumentParser(
        prog="cvereach.py scan",
        description="Check every Unpatched CVE of an image report from sbom-cve-check")
    ap.add_argument("--report", required=True,
                    help="the image .sbom-cve-check.yocto.json report")
    ap.add_argument("--tmpdir", required=True, help="the build TMPDIR")
    ap.add_argument("--repos-dir", default=os.path.expanduser("~/.cache/cvereach/repos"),
                    help="where upstream repositories are cloned")
    ap.add_argument("--repo", action="append", default=[],
                    help="NAME=URL_OR_PATH, add or override a recipe's upstream repository")
    ap.add_argument("--package", action="append", default=[], help="only these recipes")
    ap.add_argument("--include-kernel", action="store_true",
                    help="also check linux-* recipes (files named in the CVE records)")
    ap.add_argument("--kernel-build", help="kernel build directory with .o.cmd files "
                    "(default: WORKDIR/build)")
    ap.add_argument("--compare", action="store_true",
                    help="kernel: also run the fix-commit method and compare "
                    "(clones torvalds/linux unless --repo linux=PATH)")
    ap.add_argument("--no-fetch", action="store_true", help="do not update the repositories")
    ap.add_argument("--out", default="cvereach-out", help="output directory")
    ap.add_argument("--author", default="cvereach", help="author for OpenVEX")
    a = ap.parse_args(argv)

    dbroot = os.path.join(a.tmpdir, "deploy", "sbom-cve-check", "databases")
    dbs = {k: os.path.join(dbroot, d) for k, d in (("cvelist", "cvelist"), ("nvd", "nvd-fkie"))
           if os.path.isdir(os.path.join(dbroot, d))}
    print("CVE records: " + (", ".join(f"{k} ({v})" for k, v in dbs.items())
                             or "no local databases, fetching cvelistV5 from GitHub"))
    repos = dict(REPOS)
    for item in a.repo:
        k, _, v = item.partition("=")
        repos[k] = v
    with open(a.report) as f:
        rep = json.load(f)
    os.makedirs(os.path.join(a.out, "cve-status"), exist_ok=True)

    rows, results, statements = [], [], []
    for p in rep.get("package", []):
        pn = p.get("name", "")
        cves = sorted({i["id"] for i in p.get("issue", []) if i.get("status") == "Unpatched"})
        if not cves or (a.package and pn not in a.package):
            continue
        if pn.startswith("linux-"):
            if not a.include_kernel:
                rows.append((pn, len(cves), "skipped: kernel, add --include-kernel"))
            else:
                rows.append(scan_kernel(a, p, pn, cves, dbs, repos, results, statements))
            continue
        url = repos.get(pn)
        if not url:
            rows.append((pn, len(cves), "skipped: no upstream repository, add --repo"))
            continue
        print(f"== {pn} {p.get('version', '')}: {len(cves)} CVEs", flush=True)
        repo = url if os.path.isdir(url) else ensure_repo(url, a.repos_dir, not a.no_fetch)
        wd = recipe_workdir(a.tmpdir, pn)
        src = recipe_source(wd, pn) if wd else None
        compiled = recipe_compiled(wd, src) if wd else None
        if not repo or not compiled:
            why = "clone failed" if not repo else "no compiled-file data in WORKDIR"
            rows.append((pn, len(cves), "skipped: " + why))
            continue
        print(f"   {len(compiled.files)} compiled files ({compiled.origin}); "
              f"source: {src or 'not found, no backport check'}", flush=True)
        res = []
        for c in cves:
            try:
                r = analyse(c, repo, compiled, {}, dbs, src)
            except Exception as e:  # keep going, report it
                r = {"cve": c, "fixes": [], "verdict": "REVIEW", "why": f"error: {e}"}
            r["package"] = pn
            res.append(r)
            print(f"   {c}  {r['verdict']}: {r['why']}", flush=True)
        results += res
        lines = cve_status_lines(res)
        if lines:
            with open(os.path.join(a.out, "cve-status", pn + ".inc"), "w") as f:
                f.write("\n".join(lines) + "\n")
        cpe = (p.get("cpes") or [f"cpe:2.3:a:*:{pn}:{p.get('version', '*')}:*:*:*:*:*:*:*"])[0]
        statements += openvex(res, cpe, a.author)["statements"]
        counts = {}
        for r in res:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        rows.append((pn, len(cves), ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))))

    doc = openvex([], "", a.author)
    doc["statements"] = statements
    with open(os.path.join(a.out, "openvex.json"), "w") as f:
        json.dump(doc, f, indent=2)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    width = max([len(r[0]) for r in rows] + [7])
    table = [f"{'recipe'.ljust(width)}  CVEs  result", "-" * (width + 40)]
    table += [f"{r[0].ljust(width)}  {str(r[1]).rjust(4)}  {r[2]}" for r in rows]
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        f.write("\n".join(table) + "\n")
    print("\n" + "\n".join(table))
    print(f"\nwritten to {a.out}/: summary.txt, results.json, openvex.json, cve-status/*.inc")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        return scan_main(sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cves", nargs="*", help="CVE IDs")
    ap.add_argument("--repo", required=True, help="upstream git repository")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--yocto-workdir", help="recipe WORKDIR after do_package")
    g.add_argument("--kbuild", help="kbuild output directory (kernel, U-Boot)")
    g.add_argument("--elf", nargs="+", help="ELF files with debug info")
    g.add_argument("--compiled-list", help="file with one compiled path per line")
    ap.add_argument("--source", help="your patched source tree, to detect backports")
    ap.add_argument("--fix", action="append", default=[],
                    help="CVE=SHA[,SHA] to give the fix commits yourself")
    ap.add_argument("--cvelist", help="local cvelistV5 checkout (else fetched)")
    ap.add_argument("--nvd", help="local NVD checkout (fkie-cad nvd-json-data-feeds)")
    ap.add_argument("--yocto-report", help="sbom-cve-check .yocto.json report")
    ap.add_argument("--package", help="package name in --yocto-report")
    ap.add_argument("--cpe", help="product CPE for the OpenVEX statements "
                    "(default: from --yocto-report)")
    ap.add_argument("--author", default="cvereach")
    ap.add_argument("--openvex", help="write an OpenVEX document here")
    ap.add_argument("--cve-status", help="write Yocto CVE_STATUS lines here")
    a = ap.parse_args()

    cves = list(a.cves)
    if a.yocto_report:
        if not a.package:
            sys.exit("error: --yocto-report needs --package")
        more, cpes = cves_from_yocto_report(a.yocto_report, a.package)
        cves += more
        if not a.cpe and cpes:
            a.cpe = cpes[0]
    bad = [c for c in cves if not CVE_RE.match(c)]
    if not cves or bad:
        sys.exit(f"error: give CVE IDs (bad: {bad})" if bad else "error: no CVEs")
    overrides = {}
    for item in a.fix:
        cve, _, shas = item.partition("=")
        overrides[cve] = [s for s in shas.split(",") if s]

    if a.yocto_workdir:
        compiled = compiled_from_yocto(a.yocto_workdir)
    elif a.kbuild:
        compiled = compiled_from_kbuild(a.kbuild)
    elif a.elf:
        compiled = compiled_from_elf(a.elf)
    else:
        compiled = compiled_from_list(a.compiled_list)
    print(f"compiled files: {len(compiled.files)} from {compiled.origin}\n")

    dbs = {"cvelist": a.cvelist, "nvd": a.nvd}
    results = [analyse(c, a.repo, compiled, overrides, dbs, a.source)
               for c in sorted(set(cves))]
    for r in results:
        print(f"{r['cve']}  {r['verdict']}")
        for f in r["fixes"]:
            print(f"    fix {f['sha']} \"{f['subject']}\" ({f['found']})")
        print(f"    {r['why']}\n")
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print("summary: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))

    if a.openvex:
        if not a.cpe:
            sys.exit("error: --openvex needs --cpe (or --yocto-report)")
        with open(a.openvex, "w") as f:
            json.dump(openvex(results, a.cpe, a.author), f, indent=2)
        print(f"OpenVEX written to {a.openvex}")
    if a.cve_status:
        with open(a.cve_status, "w") as f:
            f.write("\n".join(cve_status_lines(results)) + "\n")
        print(f"CVE_STATUS lines written to {a.cve_status}")


if __name__ == "__main__":
    main()
