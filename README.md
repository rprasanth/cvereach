# cvereach

Does a CVE reach your build?

Most CVE scanners match package names and versions, so every CVE for, say,
U-Boot is reported for every product that ships U-Boot, even if the
vulnerable code is not built. sbom-cve-check (the Yocto default since 6.0)
can drop CVEs whose files are not compiled, but only when the CVE record
lists those files, which in practice means only Linux kernel CVEs.

cvereach finds the files from the fix itself:

1. find the upstream fix commit(s) of the CVE: from the CVE record
   references, from commit messages that name the CVE, plus the other
   patches of the same series
2. list the source files those commits change
3. compare them with the files your build compiled (Yocto debug sources,
   kbuild `.o.cmd` files, DWARF, or a plain list)
4. optionally check whether the fix is already applied to your source tree

Each CVE gets a verdict with evidence:

| Verdict        | Meaning                                                    |
|----------------|------------------------------------------------------------|
| `FIXED`        | the fix is already in your source (backport or newer)      |
| `NOT_AFFECTED` | none of the changed files is compiled in your build        |
| `AFFECTED`     | a changed file is compiled and the fix is missing          |
| `REVIEW`       | no usable fix commit found, or the data is not conclusive  |

Outputs: a text table, an OpenVEX document (can be fed to sbom-cve-check as
an `openvex-file` annotation database), and Yocto `CVE_STATUS` lines.

## Requirements

Python 3.8+, git, patch, zstd (for Yocto debug sources). No pip packages.

## Scan a whole image

After building an image with the `core/yocto/sbom-cve-check` fragment:

```
cvereach.py scan --report tmp/deploy/images/MACHINE/IMAGE.sbom-cve-check.yocto.json \
                 --tmpdir tmp --include-kernel
```

For every recipe with Unpatched CVEs it finds the recipe WORKDIR, reads what
was compiled (kbuild `.o.cmd` files if the recipe uses kbuild, else Yocto's
debug sources), finds the patched source to detect backports, clones the
upstream repository once (blobless) and checks each CVE. CVE records are read
from the databases sbom-cve-check already downloaded
(`tmp/deploy/sbom-cve-check/databases/{cvelist,nvd-fkie}`).

Outputs in `cvereach-out/`: `summary.txt` (one line per recipe),
`results.json` (every CVE with its evidence), `openvex.json` (all statements),
`cve-status/<recipe>.inc` (CVE_STATUS lines for NOT_AFFECTED and FIXED).

Kernel recipes use the files the kernel CNA lists in each CVE record and the
kbuild `.o.cmd` files of the kernel build, so no debug info and no kernel
repository are needed. This works for vendor kernels (linux-fslc, linux-imx,
...) too. `--compare` also runs the fix-commit method on the same kernel
CVEs and counts how often the two agree: the kernel is the benchmark for the
fix-commit method used for all other recipes.

Recipes without a known upstream repository are listed as skipped; add one
with `--repo NAME=URL_OR_PATH`.

## Usage (one recipe)

```
cvereach.py --repo UPSTREAM_GIT  <compiled-files source>  [options]  CVE-ID...

compiled-files source (one of):
  --yocto-workdir WORKDIR   recipe WORKDIR after do_package
                            (reads pkgdata/debugsources/*-debugsources.json.zstd)
  --kbuild BUILD_DIR        kernel / U-Boot / BusyBox build directory
  --elf FILE...             ELF files with debug info (not tested yet)
  --compiled-list FILE      one compiled path per line

options:
  --source DIR              your patched source tree, to detect backports
  --fix CVE=SHA[,SHA]       give the fix commits yourself
  --cvelist DIR             local cvelistV5 checkout (else fetched from GitHub)
  --yocto-report FILE --package NAME
                            take the Unpatched CVEs of NAME from a
                            sbom-cve-check .sbom-cve-check.yocto.json report
  --cpe CPE                 product CPE for OpenVEX (default: from the report)
  --openvex FILE            write OpenVEX
  --cve-status FILE         write Yocto CVE_STATUS lines
```

## Example: U-Boot TCP CVEs

`CVE-2026-29007` and `CVE-2026-29008` are in U-Boot's `net/tcp.c`. The CVE
records point to the v2026.04 release commit, which changes no code. The real
fixes are `a0e2935a4bde` (names both CVEs) and `cf248526dbd1` (same series,
names no CVE). cvereach finds both.

| Build                              | Result                                   |
|------------------------------------|------------------------------------------|
| u-boot-tools (`tools-only`)        | NOT_AFFECTED: `net/tcp.c` not compiled   |
| U-Boot with networking and wget    | AFFECTED: backport both commits          |
| same, `--source` with the fixes    | FIXED                                    |
| only the release commit from the record | REVIEW: commit changes no source code |

## Limits

- Fix discovery is heuristic: a fix that names no CVE and is not in the
  series of one that does is missed (REVIEW), and a series can include
  patches not needed for the CVE (conservative: more to backport).
- A missing header is only proof with kbuild dependency files; from debug
  info, a fix that touches only headers ends as REVIEW.
- "Not compiled" is about code presence. A compiled file can still be safe
  (code path not reachable); that needs a human.
- Backport detection reverse-applies the upstream patch without fuzz; a
  backport with different context is reported as not applied.
