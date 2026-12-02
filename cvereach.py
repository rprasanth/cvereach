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


def compiled_from_yocto(workdir):
    """Yocto writes the sources found in the debug info of every packaged
    binary to ${WORKDIR}/pkgdata/debugsources/${PN}-debugsources.json.zstd."""
    d = os.path.join(workdir, "pkgdata", "debugsources")
    if not os.path.isdir(d):
        sys.exit(f"error: {d} not found (was do_package run?)")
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
        sys.exit(f"error: no debug sources in {d} (debug info disabled?)")
    return Compiled(files, f"yocto debugsources in {d}", False)


def compiled_from_kbuild(builddir):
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
        sys.exit(f"error: no kbuild .o.cmd files in {builddir}")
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

def cve_record(cve, cvelist_dir):
    year, num = cve.split("-")[1], cve.split("-")[2]
    rel = f"cves/{year}/{num[:-3]}xxx/{cve}.json"
    if cvelist_dir:
        p = os.path.join(cvelist_dir, rel)
        if os.path.exists(p):
            with open(p) as f:
                return json.load(f)
        return None
    url = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/" + rel
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return json.load(r)
    except Exception:
        return None


def record_urls(rec):
    urls = []
    if not rec:
        return urls
    containers = rec.get("containers", {})
    for c in [containers.get("cna", {})] + containers.get("adp", []):
        for ref in c.get("references", []):
            if ref.get("url"):
                urls.append(ref["url"])
    return urls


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
    files = touched_files(repo, sha)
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


def find_fixes(cve, repo, overrides, cvelist_dir):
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
    for url in record_urls(cve_record(cve, cvelist_dir)):
        for rx in SHA_IN_URL:
            for s in rx.findall(url):
                full = commit_exists(repo, s)
                if full:
                    found.setdefault(full, "CVE record reference")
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

def analyse(cve, repo, compiled, overrides, cvelist_dir, srcdir):
    res = {"cve": cve, "fixes": [], "verdict": "REVIEW", "why": ""}
    fixes = find_fixes(cve, repo, overrides, cvelist_dir)
    code, other = set(), set()
    for sha, where in fixes:
        files = touched_files(repo, sha)
        subj = run(["git", "-C", repo, "log", "-1", "--format=%s", sha]).stdout.strip()
        res["fixes"].append({"sha": sha[:12], "subject": subj, "found": where,
                             "files": files})
        for f in files:
            if f.endswith(CODE_EXT) and not SKIP_DIR.search(f):
                code.add(f)
            else:
                other.add(f)
    if not fixes:
        res["why"] = "no fix commit found in the CVE record or commit log"
        return res
    if not code:
        res["why"] = ("the fix commit(s) change no source code ("
                      + ", ".join(sorted(other)[:3])
                      + "); probably not the real fix, check by hand")
        return res

    code = sorted(code)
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


def main():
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

    results = [analyse(c, a.repo, compiled, overrides, a.cvelist, a.source)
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
