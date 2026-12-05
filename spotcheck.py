#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
spotcheck - check a random sample of cvereach verdicts with other evidence

cvereach decides from parsed build data (kbuild .o.cmd files, Yocto debug
sources, pkgdata, the image manifest). This script picks a sample of its
verdicts and checks each one against different evidence:

  kernel, not compiled         no .o file was built for that source file
  kernel, compiled             the .o file exists in the kernel build
  kernel, fixed in mainline    git: the fix commit is an ancestor of the tag
  kernel, fix applied          git apply -R --check (cvereach uses patch -R)
  not installed / not shipped  the file is not in the image's rootfs
  compiled and shipped         the file is in the image's rootfs
  not compiled (user space)    no object file for it in the recipe's build

Usage (from the build directory):
  spotcheck.py --out cvereach-out --tmpdir tmp --kernel-build $KB \\
               --linux-repo ~/.cache/cvereach/repos/linux [--sample 20]
"""

import argparse
import glob
import json
import os
import random
import re
import subprocess
import sys


def sh(cmd, cwd=None, inp=None):
    return subprocess.run(cmd, cwd=cwd, input=inp, capture_output=True, text=True,
                          errors="replace")


def category(r):
    k = r["package"].startswith("linux-")
    w = r["why"]
    if r["verdict"] == "FIXED":
        if "in mainline" in w:
            return "kernel: fixed in mainline"
        if "applied in" in w and k:
            return "kernel: fix applied"
        return None
    if r["verdict"] == "NOT_AFFECTED":
        if r.get("config_off") or w.startswith("OE-core") or "device tree" in w:
            return None   # no independent evidence to check this with yet
        if "no package of this recipe" in w:
            return "not installed"
        if "(host tool)" in w:
            return None   # built, but for the build host: nothing in the rootfs to check
        if "not in the image" in w:
            return "kernel: module not in image" if k else "not shipped"
        if "not compiled" in w:
            return "kernel: not compiled" if k else "not compiled"
        return None
    if r["verdict"] == "AFFECTED" and re.search(r": in \S+ \(", w):
        return "kernel: compiled" if k else "compiled and shipped"
    return None


QUOTA = {"kernel: not compiled": 5, "kernel: compiled": 3, "kernel: fixed in mainline": 2,
         "kernel: fix applied": 1, "kernel: module not in image": 1, "not installed": 2,
         "not shipped": 2, "not compiled": 2, "compiled and shipped": 2}


def find_rootfs(tmpdir, manifest):
    base = os.path.basename(manifest or "")
    cands = [d for d in glob.glob(os.path.join(tmpdir, "work", "*", "*", "*", "rootfs"))
             if base.startswith(d.split(os.sep)[-3])]
    return max(cands, key=lambda d: len(d.split(os.sep)[-3])) if cands else None


def workdir(tmpdir, pn):
    hits = sorted(glob.glob(os.path.join(tmpdir, "work", "*", pn, "*")), key=os.path.getmtime)
    return hits[-1] if hits else None


def objects_for(wd, src):
    """Object files built from a source file anywhere in the WORKDIR."""
    stem = os.path.splitext(os.path.basename(src))[0]
    names = {stem + ".o", stem + ".lo", os.path.basename(src) + ".o", stem + ".obj"}
    hits = []
    for root, dirs, files in os.walk(wd):
        dirs[:] = [d for d in dirs if d not in ("packages-split", "package", "image",
                                                "pkgdata", "sysroot-destdir", "temp",
                                                "recipe-sysroot", "recipe-sysroot-native")]
        hits += [os.path.join(root, f) for f in files if f in names]
    return hits


def check(r, cat, a, rootfs):
    w = r["why"]
    if cat == "kernel: not compiled":
        files = re.findall(r"([\w./+-]+\.[cS]): not compiled", w)
        objs = [os.path.join(a.kernel_build, os.path.splitext(f)[0] + ".o") for f in files]
        built = [o for o in objs if os.path.exists(o)]
        return (not built and bool(objs)), (f"no .o for {', '.join(files[:3])}" if not built
                                            else f"built: {built[0]}")
    if cat == "kernel: compiled":
        m = re.search(r"([\w./+-]+): in (\S+) \(", w)
        o = os.path.join(a.kernel_build, m.group(2))
        return os.path.exists(o), f"{m.group(2)} {'exists' if os.path.exists(o) else 'missing'}"
    if cat == "kernel: module not in image":
        m = re.search(r"module (\S+\.ko), package (\S+)\)", w)
        if not m or not rootfs:
            return None, "no module name or rootfs"
        hits = glob.glob(os.path.join(rootfs, "lib", "modules", "*", "kernel", "**", m.group(1)),
                         recursive=True)
        return not hits, (f"{m.group(1)} not in rootfs" if not hits else f"found {hits[0]}")
    if cat == "kernel: fixed in mainline":
        m = re.search(r"fix ([0-9a-f]{12}) .* in mainline (v[\d.]+)", w)
        if not a.linux_repo:
            return None, "no --linux-repo"
        ok = sh(["git", "-C", a.linux_repo, "merge-base", "--is-ancestor",
                 m.group(1), m.group(2)]).returncode == 0
        first = sh(["git", "-C", a.linux_repo, "describe", "--contains", "--match", "v*",
                    m.group(1)]).stdout.strip().split("~")[0]
        return ok, f"{m.group(1)} first released in {first or '?'}, base {m.group(2)}"
    if cat == "kernel: fix applied":
        m = re.search(r"fix ([0-9a-f]{12}) from the CVE record is applied in (\S+)", w)
        if not a.linux_repo:
            return None, "no --linux-repo"
        patch = sh(["git", "-C", a.linux_repo, "format-patch", "-1", "--stdout", m.group(1)]).stdout
        res = sh(["git", "apply", "-R", "--check", "-"], cwd=m.group(2), inp=patch)
        return res.returncode == 0, "git apply -R --check " + ("passes" if res.returncode == 0
                                                               else res.stderr.strip()[:80])
    if cat in ("not shipped", "compiled and shipped"):
        if not rootfs:
            return None, "no rootfs (rm_work?)"
        if cat == "not shipped":
            b = re.search(r"compiled into (/\S+)", w) or re.search(r"installed as (/\S+)", w)
            if not b:
                return None, "no path in reason"
            there = os.path.lexists(rootfs + b.group(1))
            return not there, f"{b.group(1)} {'IS' if there else 'not'} in rootfs"
        b = re.search(r": in (/\S+) \(", w)
        there = os.path.lexists(rootfs + b.group(1))
        return there, f"{b.group(1)} {'in' if there else 'NOT in'} rootfs"
    if cat == "not installed":
        wd = workdir(a.tmpdir, r["package"])
        img = os.path.join(wd or "", "image")
        if not rootfs or not os.path.isdir(img):
            return None, "no rootfs or WORKDIR/image"
        files = []
        for root, _d, names in os.walk(img):
            files += ["/" + os.path.relpath(os.path.join(root, n), img) for n in names]
        found = [f for f in files if os.path.lexists(rootfs + f)]
        return not found, (f"none of {len(files)} installed files in rootfs" if not found
                           else f"{found[0]} is in rootfs")
    if cat == "not compiled":
        wd = workdir(a.tmpdir, r["package"])
        files = re.findall(r"([\w./+-]+\.c): not compiled", w)
        if not wd or not files:
            return None, "no WORKDIR or file"
        objs = [o for f in files for o in objects_for(wd, f)]
        return not objs, (f"no object file for {', '.join(files[:2])}" if not objs
                          else f"built: {objs[0]}")
    return None, "no check"


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="cvereach output directory")
    ap.add_argument("--tmpdir", required=True)
    ap.add_argument("--kernel-build", help="kernel build directory")
    ap.add_argument("--linux-repo", help="kernel repository cvereach used")
    ap.add_argument("--rootfs", help="image rootfs (default: found in TMPDIR)")
    ap.add_argument("--manifest", help="image manifest (to find the rootfs)")
    ap.add_argument("--sample", type=int, default=20)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()

    with open(os.path.join(a.out, "results.json")) as f:
        results = json.load(f)
    manifest = a.manifest or next(iter(glob.glob(os.path.join(
        a.tmpdir, "deploy", "images", "*", "*.manifest"))), None)
    rootfs = a.rootfs or find_rootfs(a.tmpdir, manifest)
    print(f"rootfs: {rootfs or 'not found (built with rm_work?): image checks skipped'}")

    by = {}
    for r in results:
        cat = category(r)
        if cat:
            by.setdefault(cat, []).append(r)
    rnd = random.Random(a.seed)
    picks = []
    for cat, n in QUOTA.items():
        rs = by.get(cat, [])
        if cat.startswith("kernel") and not a.kernel_build and cat != "kernel: fixed in mainline":
            continue
        picks += [(cat, r) for r in rnd.sample(rs, min(n, len(rs)))]
    rnd.shuffle(picks)
    picks = picks[:a.sample]

    counts = {"PASS": 0, "FAIL": 0, "SKIP": 0}
    for cat, r in sorted(picks, key=lambda x: x[0]):
        try:
            ok, ev = check(r, cat, a, rootfs)
        except Exception as e:  # report, keep going
            ok, ev = None, f"error: {e}"
        tag = "SKIP" if ok is None else "PASS" if ok else "FAIL"
        counts[tag] += 1
        print(f"{tag}  {r['cve']:<16} {r['package']:<14} {cat:<28} {ev}")
    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped "
          f"(sample of {len(picks)}, seed {a.seed})")
    sys.exit(1 if counts["FAIL"] else 0)


if __name__ == "__main__":
    main()
