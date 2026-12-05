# cvereach

Version 0.9.1

Does a CVE reach your build?

Most CVE scanners match package names and versions, so every CVE for, say,
U-Boot is reported for every product that ships U-Boot, even if the
vulnerable code is not built. sbom-cve-check (the Yocto default since 6.0)
can drop CVEs whose files are not compiled, but only when the CVE record
lists those files, which in practice means only Linux kernel CVEs.

## Results on a real build

Yocto `core-image-minimal` for i.MX6 (`imx6qdlsabresd`), linux-fslc 7.2.15.
sbom-cve-check reported 2,571 Unpatched CVEs. cvereach 0.9.1 found:

| Verdict | CVEs |
|---------|-----:|
| Not affected: not compiled, not in the image, or switched off by the configuration | 1,865 |
| Already fixed | 54 |
| **Need no action** | **1,919 (74%)** |
| Affected: backport or update | 611 |
| Review by hand | 41 |

- 1,797 kernel CVEs are in files this kernel does not build into the image,
  5 of them naming only other boards' device trees.
- 40 more kernel CVEs are in files that are compiled, but every line the
  fix changes is inside an `#if` for an option this kernel leaves out:

  ```
  CVE-2026-138898  NOT_AFFECTED: the fix changes only code this configuration
  does not build: mm/madvise.c inside #ifdef CONFIG_TRANSPARENT_HUGEPAGE
  ```

  The options are x86 or 64-bit only (`ACPI`, `COMPAT`), need LPAE, which
  the Cortex-A9 lacks (`TRANSPARENT_HUGEPAGE`, `HUGETLB_PAGE`), or are off
  in this configuration (`MEMCG`, `IPV6_SEG6_BPF`, `USERFAULTFD`, ...).
  Each verdict names its option; all 40 match the kernel `.config`.
- 8 kernel CVEs are about other systems (RHEL, Android, Ubuntu, a historic
  `cp` bug), as OE-core's `cve-exclusion.inc` records; linux-fslc does not
  include that file, so its build reported them.
- 20 user-space CVEs are in code the image does not ship or build: libssl
  (only libcrypto is installed), python3 and sqlite3 (not installed), a
  glibc gconv module, `xmlwf`, an expat source file the build leaves out,
  and libmount code that util-linux-libuuid does not compile.
- Already fixed: 18 kernel CVEs were fixed in mainline before v7.2, though
  their records' version data says otherwise; one fix was already applied;
  35 more are fixed in a version older than 7.2.15 according to OE-core's
  `cve-exclusion.inc`.

On an earlier run, `spotcheck.py` confirmed 19 of 19 sampled verdicts with
independent evidence: `.o` files in the kernel build, files in the image's
rootfs, object files of the recipe builds, and git.

## How it works

cvereach finds the files from the fix itself:

1. find the upstream fix commit(s) of the CVE: commits the CVE record links
   to, the commits of a pull request or merge request it links to, commits
   that name an issue it links to or the CVE itself, and the `Fix-Commit:`
   lines of an advisory file (glibc)
2. list the source files those commits change; if no fix is found, use the
   files the record points at (`/blob/` links)
3. compare them with the files your build compiled (Yocto debug sources,
   kbuild `.o.cmd` files, DWARF, or a plain list)
4. check the lines the fix changes against the `#if` blocks of your source:
   if every changed line is inside an `#if` that your build's configuration
   leaves out, the code is not built (see below)
5. with the image manifest, check that the binary or script holding that
   code is installed in the image
6. optionally check whether the fix is already applied to your source tree

### Configuration (`#if` blocks)

A file can be compiled while the vulnerable code in it is not:
`#ifdef CONFIG_FOO` around it, and `CONFIG_FOO` is off. cvereach reads what
the build's configuration says:

- Kconfig builds (Linux, U-Boot, BusyBox, barebox): the generated
  `autoconf.h` lists every option that is set; an option it does not list
  is off. `CONFIG_` names that headers or `-D` flags define themselves
  (U-Boot board headers, `CONFIG_SPL_BUILD`) are treated as unknown.
- Other builds with a separate build directory (autotools, meson, cmake):
  the generated configuration headers (`config.h`, `configuration.h`,
  `xmlversion.h`, `*_config.h`); a name is known only if such a header
  defines it or says `/* #undef X */`, and not if the source or a `-D` flag
  defines it too.

It then finds each changed line in your source tree and evaluates the `#if`,
`#ifdef`, `#elif` and `#else` around it (`defined()`, `IS_ENABLED()`,
U-Boot's `CONFIG_IS_ENABLED()`, BusyBox's `ENABLE_X`, arithmetic). Anything
it cannot evaluate counts as built. Example evidence:

```
NOT_AFFECTED: the fix changes only code this configuration does not build:
drivers/foo/foo.c inside #ifdef CONFIG_FOO_DEBUG; fix 2d6747eb01b8
```

For the kernel this needs the fix diffs, so it runs with `--kernel-backports`.
Turn it off with `--no-config`.

Each CVE gets a verdict with evidence:

| Verdict        | Meaning                                                    |
|----------------|------------------------------------------------------------|
| `FIXED`        | the fix is already in your source (backport or newer)      |
| `NOT_AFFECTED` | the changed files are not compiled, or not in the image    |
| `AFFECTED`     | a changed file is compiled and shipped, the fix is missing |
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

It also reads the image `.manifest` next to the report (or `--manifest`) and
the recipe's pkgdata, to see what reaches the device:

- a recipe with no package in the image: all its CVEs are `NOT_AFFECTED`
  (OpenVEX `component_not_present`). Recipes that deploy images (U-Boot,
  kernel, firmware) count as shipped.
- a C file compiled only into a binary whose package is not installed, or a
  Python/shell script whose package is not installed: `NOT_AFFECTED`
- a header that debug info does not list: `NOT_AFFECTED` if no compiled file
  includes it in your source tree

Outputs in `cvereach-out/`:

| File | Format | For |
|------|--------|-----|
| `report.html` | readable report grouped by action, with evidence | customers, managers, auditors |
| `openvex.json` | OpenVEX | sbom-cve-check (as an annotation database), other scanners |
| `csaf-vex.json` | CSAF 2.0, `csaf_vex` profile | CRA / IEC 62443 documentation, PSIRT tools |
| `cyclonedx-vex.json` | CycloneDX 1.6 with vulnerability analysis | CycloneDX tools such as Dependency-Track |
| `cve-report.yocto.json` | the input report in Yocto cve-check JSON, with each verdict applied | Yocto tooling that reads that format |
| `cve-status/<recipe>.inc` | Yocto `CVE_STATUS` lines (NOT_AFFECTED and FIXED) | recipes and layers |
| `results.json`, `summary.txt` | every CVE with its evidence; one line per recipe | scripts, quick look |

The SBOM itself (SPDX 3.0) comes from Yocto. To get the verdicts into an
SPDX 3.0 document, give `openvex.json` to sbom-cve-check, which exports
SPDX 3.0. Use `--publisher-url` to set the CSAF publisher namespace (your
company or project URL).
Verdicts that depend on what one image installs go only to `openvex.json`,
not to `CVE_STATUS`, because a recipe is shared by all your images.

Each recipe in `openvex.json` is identified by its PURL
(`pkg:yocto/LAYER/RECIPE@VERSION`), read from the image `.spdx.json` next to
the report (or `--sbom`), and by all its CPEs. With an sbom-cve-check version
that matches OpenVEX statements by PURL, each recipe gets its own status even
when recipes share a CPE (for example `util-linux` and `util-linux-libuuid`,
or a kernel recipe and `linux-libc-headers`). Older versions match the CPEs.
To use it in the build:

    SBOM_CVE_CHECK_EXTRA_ARGS = "--add-db openvex-file /path/to/cvereach-out/openvex.json"

Kernel recipes use the files the kernel CNA lists in each CVE record and the
kbuild `.o.cmd` files of the kernel build, so no debug info and no kernel
repository are needed. If a fix commit the record links to is in the git
history of your kernel source (the build directory's `source` link, or
`--kernel-source`), the CVE is `FIXED`. Yocto and devtool often give a
shallow clone (a few commits): the tool says so and skips this check. With
`--kernel-backports` it first checks whether the fix was already in the
mainline release your kernel is based on (for example a fix from v6.1 in a
7.2 kernel: some CVE records have wrong version data), then reverse-applies
each remaining fix patch to your kernel source, which also finds vendor backports with other commit ids; it needs a
kernel repository with the fixes (`--repo linux=PATH`, else it clones
torvalds/linux once, blobless). This works for vendor kernels (linux-fslc, linux-imx,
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
records point to the v2026.04 release commit, which changes no code (ignored).
The fix is `a0e2935a4bde`, which names both CVEs. `cf248526dbd1`, the next
patch of the same series, names no CVE: cvereach lists it as "related,
check" and leaves the decision to you (here it is needed too).

| Build                              | Result                                   |
|------------------------------------|------------------------------------------|
| u-boot-tools (`tools-only`)        | NOT_AFFECTED: `net/tcp.c` not compiled   |
| U-Boot with networking and wget    | AFFECTED: backport both commits          |
| same, `--source` with the fixes    | FIXED                                    |
| only the release commit from the record | REVIEW: commit changes no source code |

## Limits

- Fix discovery is heuristic: a fix that names no CVE, no issue and no pull
  request the record links to is missed (REVIEW). Other patches of the same
  series are listed as "related, check", not as fixes.
- If a fix changes headers and C files, and only the headers are used, the
  verdict is REVIEW ("likely not affected"): the header change may matter.
- Debug info does not list scripts, so Python, shell and Perl fixes are
  judged by whether the package that installs the file is in the image.
- "Not compiled" is about code presence. A compiled file can still be safe
  (code path not reachable); that needs a human.
- Backport detection reverse-applies the upstream patch without fuzz; a
  backport with different context is reported as not applied.
- The configuration check sees `#if` blocks only. Code switched off by a C
  `if (IS_ENABLED(...))` or BusyBox `if (ENABLE_X)` is compiled and then
  dropped by the compiler: cvereach still counts it as built. Without a
  separate build directory (in-tree builds) only Kconfig options are known.

## Checking the verdicts

`spotcheck.py` takes a random sample of verdicts and checks each one with
other evidence than cvereach used: the `.o` files of the kernel build, the
files in the image's rootfs, the object files of a recipe's build, git
ancestry, and `git apply -R --check`:

```
spotcheck.py --out cvereach-out --tmpdir tmp --kernel-build $KB \
             --linux-repo ~/.cache/cvereach/repos/linux --sample 20
```

The rootfs is in `tmp/work/MACHINE/IMAGE/*/rootfs` unless the build uses
`rm_work`; without it, the image checks are skipped.

## Tests

```
python3 -m unittest discover -s tests -v
```

The tests build a fake Yocto TMPDIR with upstream repositories and CVE
records (`tests/mkfixture.py`) and check every verdict, plus the parsers and
the output formats.

## Changes

0.9.1
- Kernel: CVEs whose record names only device tree files are `NOT_AFFECTED`
  when none of those `.dts`/`.dtsi` files is built into this build's
  device tree blobs (kbuild `.dtb.cmd` files)
- Kernel: CVEs still in REVIEW use the statuses OE-core keeps by hand
  (`cve-exclusion.inc`, `cve-extra-exclusions.inc`, found through
  `conf/bblayers.conf`), which vendor kernels such as linux-fslc do not
  include: a fixed version this kernel has is `FIXED`, `cpe-incorrect` and
  `not-applicable-platform` are `NOT_AFFECTED`, any other status is shown
  next to the REVIEW for the reviewer
- The `#if` check also covers "only headers are used": a header change
  inside an `#if` the configuration leaves out is `NOT_AFFECTED`
- Tests run on GitHub Actions

0.9
- A CVE whose fix changes only lines inside `#if` blocks that the build's
  configuration leaves out is `NOT_AFFECTED`, with the `#if` as evidence:
  Kconfig `autoconf.h` for the kernel, U-Boot and BusyBox, generated
  configuration headers for other recipes (`--no-config` to turn it off)

0.8
- OpenVEX: identify each recipe by its PURL from the image SPDX SBOM
  (`--sbom`, default next to the report) and by all its CPEs, not only the
  first one, so recipes sharing a CPE no longer get each other's statuses
- CSAF and CycloneDX outputs include the PURL too

0.7.2
- A CVE whose record names only build files (Kconfig, Makefile) is not
  affected when nothing in that directory is compiled (found comparing with
  OE-core's improve_kernel_cve_report.py on a vendor kernel)

0.7.1
- Kernel: always print where the fixes of the AFFECTED CVEs are (newer
  stable release, later mainline only, or no version data)

0.7
- Kernel: says which newer stable release has each fix ("fixed in 7.2.18")
  and how many AFFECTED a stable update would fix; a fix in a stable release
  older than your kernel is `FIXED`
- Debug-info check: only executables and shared libraries, not `.o` files
  or -dev packages (glibc's crt files gave a false note)
- Kernel module count no longer includes debug copies
- `spotcheck.py`: check a sample of verdicts with independent evidence

0.6
- Kernel: a fix that mainline already had at the release your kernel is
  based on is `FIXED` (`fixed-version`); found on a real build, where
  sbom-cve-check reported years-old fixes (for example CVE-2021-20265) as
  missing from a 7.2 kernel

0.5 (accuracy)
- Kernel: a file built into a module whose package is not in the image is
  `NOT_AFFECTED`; files built only into host tools (`scripts/`, `tools/`) too
- U-Boot: host tools built with the boot loader are not counted as the boot
  loader
- Debug info: if a shipped binary has no debug info, "not compiled" is not
  taken as proof (REVIEW instead of NOT_AFFECTED)
- Reverts: a revert is not a fix, and a reverted fix no longer counts
- Test suite

0.4
- New outputs: HTML report, CSAF 2.0 VEX, CycloneDX 1.6 VEX, and the input
  report in Yocto cve-check JSON with each verdict applied
- Kernel results keep the fix commits the CVE record names

0.3.4
- `--kernel-backports` downloads fixes in parallel (`--jobs`, default 8)
  and prints progress

0.3.3
- `--repo` values that are neither a directory nor a git URL are rejected
- Clone progress is shown; a missing kernel repository is reported

0.3.2
- Kernel: a shallow source clone is reported, not taken as full history
- Kernel: `--kernel-backports` finds fixes applied as patches

0.3.1 (after the first real image scan)
- glibc: gconv modules (packaged by glibc-locale) are checked; test files
  such as `tst-*.c` are ignored
- A "related" commit that is a backport of a fix (same subject, or
  "cherry picked from" it) is counted as that fix, not listed for checking
- Headers: only files compiled into binaries in the image count
- Messages name the shared library before a static archive
- A glibc advisory without a fix commit is reported as such
- Kernel: scripts named in a CVE record are not part of the kernel image
- The summary says how many CVEs need no action

0.3
- Image check: reads the image manifest and pkgdata; CVEs of recipes,
  binaries and scripts that are not in the image are `NOT_AFFECTED`
  (OpenVEX `component_not_present`)
- Fix discovery: GitHub pull requests, GitLab merge requests and issues
  linked from the record; glibc advisory `Fix-Commit:` lines; `/blob/`
  links as the affected files when there is no fix
- Patches of the same series are "related, check", no longer fixes; commits
  that change no code are counted, not listed
- Scripts (Python, shell, Perl, ...) are judged, not ignored
- Headers missing from debug info: checked against the includes of the
  compiled files
- Release tarball layouts: upstream paths are mapped to your source tree
  (for example SQLite's amalgamation)
- Kernel: `FIXED` when the fix commit is in your kernel's git history
- Backports of one fix to several branches count as one fix
- Fixed: OpenSSL source tree not found; crash on commits without an author
  e-mail; CVE-2026-1234 also matching CVE-2026-12345

## Related work

- [sbom-cve-check](https://github.com/bootlin/sbom-cve-check) (Bootlin),
  the Yocto CVE checker: cvereach reads its report and writes OpenVEX it
  can read back.
- `scripts/contrib/improve_kernel_cve_report.py` in OpenEmbedded-Core
  (Daniel Turull, Ericsson) filters kernel CVEs by the files the CVE record
  names and the compiled sources. cvereach uses the same idea for the
  kernel and extends it to all recipes and to what the image installs.

## Author

Prasanth R, embedded Linux engineer. Written with help from Claude (AI);
every version was run and checked on a real Yocto build.
