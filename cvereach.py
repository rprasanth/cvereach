#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
cvereach - does a CVE reach your build?

For each CVE it finds the upstream fix commit(s), lists the source files the
fix changes, and checks them against the files your build really compiled
and, with an image manifest, the packages your image really installs.
It also checks whether the fix is already applied to your source tree.

Verdicts:
  FIXED         the fix is already in your source (backport or newer version)
  NOT_AFFECTED  the files the fix changes are not compiled, not shipped in
                the image, or the changed lines are inside #if blocks the
                build's configuration leaves out
  AFFECTED      at least one changed file is compiled and shipped, and the
                fix is missing
  REVIEW        no usable fix commit found, or the data is not conclusive

Outputs: a table, an OpenVEX document (for sbom-cve-check and others) and
Yocto CVE_STATUS lines, each verdict with its evidence.
"""

import argparse
import concurrent.futures
import datetime as dt
import glob
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request

VERSION = "0.9.1"

CODE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".S", ".s",
            ".rs", ".go")
HEADER_EXT = (".h", ".hh", ".hpp")
DT_EXT = (".dts", ".dtsi", ".dtso")
# interpreted code: not in debug info, shipped as files
SCRIPT_EXT = (".py", ".pl", ".pm", ".sh", ".lua", ".rb", ".tcl", ".js", ".php")
SKIP_DIR = re.compile(r"(^|/)(tests?|testing|testdata|doc|docs|Doc|Documentation|"
                      r"examples?|selftests?|NEWS\.d)/")
SHA_IN_URL = [
    re.compile(r"/commits?/([0-9a-f]{7,40})\b"),
    re.compile(r"[?&;]id=([0-9a-f]{7,40})\b"),
    re.compile(r"[?&;]h=([0-9a-f]{7,40})\b"),
    re.compile(r"git\.kernel\.org/stable/c/([0-9a-f]{12,40})\b"),
]
# pull requests, merge requests and issues on GitHub / GitLab
TICKET_URL = re.compile(r"https?://(?:github\.com|gitlab\.[^/]+)/(.+?)/(?:-/)?"
                        r"(pull|merge_requests|issues)/(\d+)")
# a file at a given version: the record points at the vulnerable code
BLOB_URL = re.compile(r"https?://(?:github\.com|gitlab\.[^/]+)/(.+?)/(?:-/)?"
                      r"blob/[^/]+/([^#?]+)")
SKIP_FILE = re.compile(r"(^|/)(tst|test)-[^/]*$")
# glibc gconv modules are packaged by glibc-locale: iconvdata/x.c -> gconv/X.so
GCONV_SRC = re.compile(r"^iconvdata/([^/]+)\.c$")
# recipes that package binaries another recipe compiled
EXTRA_RECIPES = {"glibc": ("glibc-locale",)}
ADVISORY = re.compile(r"(^|/)advisories/[^/]+$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
MAX_TICKET_COMMITS = 15


def run(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                       errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip()}")
    return r


def short_list(items, n=3):
    items = list(items)
    return ", ".join(items[:n]) + (f" (+{len(items) - n} more)" if len(items) > n else "")


def is_code(path):
    return path.endswith(CODE_EXT) and not SKIP_DIR.search(path) and not SKIP_FILE.search(path)


def is_script(path):
    return path.endswith(SCRIPT_EXT) and not SKIP_DIR.search(path) and not SKIP_FILE.search(path)


def is_relevant(path):
    """Source a build can ship; a generated file 'x.c.in' counts as 'x.c'."""
    p = path[:-3] if path.endswith(".in") else path
    return is_code(p) or is_script(p)


# ---------------------------------------------------------------- compiled set

class Compiled:
    """Set of compiled files. 'complete_headers' says whether a missing
    header really means it is not used (true for kbuild dependency files).
    'bins' maps a compiled file to the binaries it went into, when known."""

    def __init__(self, files, origin, complete_headers, bins=None):
        self.files = set(f for f in files if f and not f.endswith("/"))
        self.origin = origin
        self.complete_headers = complete_headers
        self.bins = bins or {}
        self.by_name = {}
        for f in self.files:
            self.by_name.setdefault(os.path.basename(f), []).append(f)

    def matches(self, path):
        return [f for f in self.by_name.get(os.path.basename(path), [])
                if f == path or f.endswith("/" + path)]

    def has(self, path):
        return bool(self.matches(path))

    def merge(self, other):
        bins = {k: set(v) for k, v in self.bins.items()}
        for k, v in other.bins.items():
            bins.setdefault(k, set()).update(v)
        return Compiled(self.files | other.files, f"{self.origin} + {other.origin}",
                        self.complete_headers and other.complete_headers, bins)


def fail(strict, msg):
    if strict:
        sys.exit("error: " + msg)
    return None


def compiled_from_yocto(workdir, strict=True):
    """Yocto writes the sources found in the debug info of every packaged
    binary to ${WORKDIR}/pkgdata/debugsources/${PN}-debugsources.json.zstd,
    as {binary: [sources]}."""
    d = os.path.join(workdir, "pkgdata", "debugsources")
    if not os.path.isdir(d):
        return fail(strict, f"{d} not found (was do_package run?)")
    bins = {}
    for name in os.listdir(d):
        p = os.path.join(d, name)
        if name.endswith(".json.zstd"):
            data = run(["zstd", "-dc", p]).stdout
        elif name.endswith(".json"):
            with open(p) as f:
                data = f.read()
        else:
            continue
        for binary, srcs in json.loads(data).items():
            for s in srcs:
                bins.setdefault(s, set()).add("/" + binary.lstrip("/"))
    if not bins:
        return fail(strict, f"no debug sources in {d} (debug info disabled?)")
    return Compiled(bins, f"yocto debugsources in {d}", False, bins)


def compiled_from_kbuild(builddir, strict=True, objects=False):
    """Kbuild (Linux, U-Boot, BusyBox) keeps a .<obj>.o.cmd file per object
    with the source and every header it included, and a .<name>.dtb.cmd
    file per device tree blob with its .dts and .dtsi files. With
    objects=True, also remember which objects each file went into."""
    files, bins, defines = set(), {}, set()
    src_re = re.compile(r"^source_\S+\s*:=\s*(\S+)")
    dflag = re.compile(r"-D\s*((?:CONFIG|ENABLE)_\w+)")
    for root, _dirs, names in os.walk(builddir):
        for n in names:
            if not (n.startswith(".") and n.endswith((".o.cmd", ".dtb.cmd", ".dtbo.cmd"))):
                continue
            obj = os.path.normpath(os.path.join(os.path.relpath(root, builddir), n[1:-4]))
            with open(os.path.join(root, n), errors="replace") as f:
                in_deps = False
                for line in f:
                    m = src_re.match(line)
                    tok = None
                    if m:
                        tok = m.group(1)
                    elif line.startswith(("cmd_", "savedcmd_")):
                        defines.update(dflag.findall(line))
                    elif line.startswith("deps_"):
                        in_deps = True
                    elif in_deps:
                        tok = line.strip().rstrip("\\").strip()
                        if not tok:
                            in_deps = False
                        if tok.startswith("$(wildcard"):
                            tok = None
                    if tok:
                        path = os.path.normpath(tok)
                        files.add(path)
                        if objects:
                            bins.setdefault(path, set()).add(obj)
    if not files:
        return fail(strict, f"no kbuild .o.cmd files in {builddir}")
    c = Compiled(files, f"kbuild .o.cmd files in {builddir}", True, bins)
    c.cmd_defines = defines
    return c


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


# ---------------------------------------------------------------- source tree

class Source:
    """Your patched source tree. Maps upstream git paths to it (release
    tarballs can lay files out differently) and finds the headers that
    compiled files include."""

    INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', re.M)

    def __init__(self, root):
        self.root = root
        self.rel, self.by_name = set(), {}
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if d not in (".git", ".pc")]
            for n in names:
                r = os.path.relpath(os.path.join(dirpath, n), root)
                self.rel.add(r)
                self.by_name.setdefault(n, []).append(r)
        self._reach = {}

    def map(self, path):
        if path in self.rel:
            return path
        c = self.by_name.get(os.path.basename(path), [])
        return c[0] if len(c) == 1 else None

    def reachable(self, compiled, ship=None):
        """Files included, directly or not, by the compiled files that go
        into a shipped binary (all compiled files without image data).
        Includes are matched by file name, so this errs on the side of
        'included'."""
        key = ship is not None
        if key not in self._reach:
            todo = []
            for f in compiled.files:
                bins = compiled.bins.get(f)
                if ship is not None and bins and not any(
                        ship.binary(b) is None or ship.binary(b)[1] for b in bins):
                    continue
                parts = f.split("/")
                for i in range(len(parts)):
                    s = "/".join(parts[i:])
                    if s in self.rel:
                        todo.append(s)
                        break
            seen = set(todo)
            while todo:
                try:
                    with open(os.path.join(self.root, todo.pop()), errors="replace") as f:
                        text = f.read()
                except OSError:
                    continue
                for inc in self.INCLUDE.findall(text):
                    for h in self.by_name.get(os.path.basename(inc), []):
                        if h not in seen:
                            seen.add(h)
                            todo.append(h)
            self._reach[key] = seen
        return self._reach[key]


# ---------------------------------------------------------------- configuration

# A value the build's configuration does not tell. Three-valued logic: an
# #if block is "not built" only when its condition is surely false.
UNKNOWN = type("Unknown", (), {"__repr__": lambda self: "UNKNOWN"})()

# generated headers that hold the build configuration
CONFIG_HEADER = re.compile(r"(config|configuration|conf)\.h$|^xmlversion\.h$")
CODE_TEXT = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
                       re.S)
DIRECTIVE = re.compile(r"^\s*#\s*(\w+)\s*(.*?)\s*$")
COMMENT_UNDEF = re.compile(r"^\s*/\*\s*#\s*undef\s+(\w+)\s*\*/", re.M)
TOKEN = re.compile(r"\s*(?:(0[xX][0-9a-fA-F]+|\d+)[uUlL]*|([A-Za-z_]\w*)|"
                   r"(&&|\|\||==|!=|<=|>=|<<|>>|[!~()<>+\-*/%&|^?:,]))")
BINARY = {"*": 10, "/": 10, "%": 10, "+": 9, "-": 9, "<<": 8, ">>": 8,
          "<": 7, "<=": 7, ">": 7, ">=": 7, "==": 6, "!=": 6, "&": 5, "^": 4,
          "|": 3, "&&": 2, "||": 1}


def strip_comments(text):
    """Comments out (newlines kept, so line numbers stay), strings kept."""
    def repl(m):
        s = m.group(0)
        return s if s[0] in "\"'" else " " + "\n" * s.count("\n")
    return CODE_TEXT.sub(repl, text)


def c_int(text):
    """The integer a macro value stands for, or None."""
    t = (text or "").strip()
    while t.startswith("(") and t.endswith(")"):
        t = t[1:-1].strip()
    m = re.fullmatch(r"(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9]\d*)[uUlL]*", t)
    if not m:
        return None
    v = m.group(1)
    return int(v, 16) if v[:2].lower() == "0x" else int(v, 8) if v.startswith("0") else int(v)


class Macros:
    """What the build configuration says about macros: an int or a string
    when defined, None when surely not defined, UNKNOWN otherwise. Names with
    a 'complete' prefix (CONFIG_ in a Kconfig build) are not defined when the
    generated header does not list them."""

    def __init__(self):
        self.vals, self.complete, self.headers = {}, (), []

    def get(self, name):
        if name in self.vals:
            return self.vals[name]
        if self.complete and name.startswith(self.complete):
            return None
        return UNKNOWN

    def set(self, name, value):
        old = self.vals.get(name, value)
        self.vals[name] = value if old == value or old is value else UNKNOWN

    def forget(self, names):
        """Names something else may define: their value is not known."""
        for n in names:
            self.vals[n] = UNKNOWN

    def read_header(self, path):
        try:
            with open(path, errors="replace") as f:
                text = f.read()
        except OSError:
            return
        self.headers.append(path)
        for n in COMMENT_UNDEF.findall(text):   # autotools/cmake: /* #undef X */
            self.set(n, None)
        _states, defs = config_regions(text, self, dead_defines=True)
        for n, v in defs:
            self.set(n, v)


class _Expr:
    """#if expression evaluator; a value is an int or UNKNOWN."""

    def __init__(self, text, lookup):
        self.toks, pos = [], 0
        text = text.strip()
        while pos < len(text):
            m = TOKEN.match(text, pos)
            if not m or m.end() == pos:
                raise ValueError(text)
            if m.group(1):
                n = c_int(m.group(1))
                if n is None:
                    raise ValueError(m.group(1))
                self.toks.append(("num", n))
            elif m.group(2):
                self.toks.append(("id", m.group(2)))
            else:
                self.toks.append(("op", m.group(3)))
            pos = m.end()
        self.i, self.lookup = 0, lookup

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else ("end", None)

    def take(self, op=None):
        t = self.peek()
        if op and t != ("op", op):
            raise ValueError(op)
        self.i += 1
        return t

    def args(self):
        """Raw tokens of a function-like macro's arguments."""
        self.take("(")
        depth, cur, out = 1, [], []
        while True:
            t = self.take()
            if t[0] == "end":
                raise ValueError("(")
            if t == ("op", "("):
                depth += 1
            elif t == ("op", ")"):
                depth -= 1
                if depth == 0:
                    out.append(cur)
                    return out
            elif t == ("op", ",") and depth == 1:
                out.append(cur)
                cur = []
                continue
            cur.append(t)

    def primary(self):
        kind, v = self.take()
        if kind == "num":
            return v
        if kind == "op":
            if v == "(":
                r = self.expr(0)
                self.take(")")
                return r
            if v in "!~-+":
                x = self.primary()
                if x is UNKNOWN:
                    return UNKNOWN
                return {"!": int(not x), "~": ~x, "-": -x, "+": x}[v]
            raise ValueError(v)
        if kind != "id":
            raise ValueError(v)
        if v == "defined":
            if self.peek() == ("op", "("):
                self.take("(")
                name = self.take()
                self.take(")")
            else:
                name = self.take()
            return self.lookup(name[1], True)
        if self.peek() == ("op", "("):
            a = self.args()
            name = a[0][0][1] if a and a[0] and a[0][0][0] == "id" else None
            return self.function(v, name)
        return self.lookup(v, False)

    def function(self, fn, name):
        if not name:
            return UNKNOWN

        def one(n):   # Kconfig: 1 when set to y (or m for the _MODULE name)
            x = self.lookup(n, False)
            return x if x is UNKNOWN else int(x == 1)

        if fn == "IS_BUILTIN":
            return one(name)
        if fn == "IS_MODULE":
            return one(name + "_MODULE")
        if fn in ("IS_ENABLED", "IS_REACHABLE"):
            return _or(one(name), one(name + "_MODULE"))
        if fn == "CONFIG_IS_ENABLED":   # U-Boot: any build phase
            r = 0
            for p in ("CONFIG_", "CONFIG_SPL_", "CONFIG_TPL_", "CONFIG_VPL_"):
                r = _or(r, one(p + name))
            return r
        return UNKNOWN

    def expr(self, prec):
        left = self.primary()
        while True:
            kind, op = self.peek()
            if kind != "op" or (op not in BINARY and op != "?"):
                return left
            p = 0 if op == "?" else BINARY[op]
            if p < prec or (op == "?" and prec > 0):
                return left
            self.take()
            if op == "?":
                a = self.expr(0)
                self.take(":")
                b = self.expr(0)
                left = (a if a == b else UNKNOWN) if left is UNKNOWN else (a if left else b)
                continue
            right = self.expr(p + 1)
            if op == "&&":
                left = _and(left, right)
            elif op == "||":
                left = _or(left, right)
            elif left is UNKNOWN or right is UNKNOWN:
                left = UNKNOWN
            elif op in "/%" and right == 0:
                left = UNKNOWN
            else:
                left = {"*": lambda: left * right, "/": lambda: int(left / right),
                        "%": lambda: left % right, "+": lambda: left + right,
                        "-": lambda: left - right, "<<": lambda: left << right,
                        ">>": lambda: left >> right, "<": lambda: int(left < right),
                        "<=": lambda: int(left <= right), ">": lambda: int(left > right),
                        ">=": lambda: int(left >= right), "==": lambda: int(left == right),
                        "!=": lambda: int(left != right), "&": lambda: left & right,
                        "^": lambda: left ^ right, "|": lambda: left | right}[op]()


def _and(a, b):
    if a == 0 or b == 0:
        return 0
    return UNKNOWN if UNKNOWN in (a, b) else 1


def _or(a, b):
    if (a is not UNKNOWN and a) or (b is not UNKNOWN and b):
        return 1
    return UNKNOWN if UNKNOWN in (a, b) else 0


def eval_if(text, lookup):
    """True, False or UNKNOWN for an #if expression."""
    try:
        e = _Expr(text, lookup)
        v = e.expr(0)
        if e.peek()[0] != "end":
            return UNKNOWN
    except Exception:   # anything this small evaluator cannot read
        return UNKNOWN
    return v if v is UNKNOWN else bool(v)


def config_regions(text, macros, dead_defines=False):
    """For each line of a C file: True (built), False (inside an #if that is
    false in this build: then the line is (False, why)) or UNKNOWN. Also the
    #define/#undef the file itself does, as [(name, value)]; with
    dead_defines, a #define inside a false #if as (name, None): in a
    generated config header (xmlversion.h: #if 0 / #define X) that is how
    an option says it is off."""
    lines = strip_comments(text).split("\n")
    states = [True] * len(lines)
    local, defs, stack = {}, [], []

    def lookup(name, is_defined):
        v = local[name] if name in local else macros.get(name)
        if v is UNKNOWN:
            return UNKNOWN
        if is_defined:
            return int(v is not None)
        if v is None:
            return 0
        if isinstance(v, int):
            return v
        n = c_int(v)
        return UNKNOWN if n is None else n

    def state(frames):
        for f in frames:
            if f["val"] is False:
                return (False, f["why"])
        return UNKNOWN if any(f["val"] is UNKNOWN for f in frames) else True

    # an include guard (#ifndef G / #define G ... #endif around the whole
    # file) is true when the file is compiled
    dirs = [d.group(1) for d in (DIRECTIVE.match(l) for l in lines) if d]
    names = [d.group(2).split()[:1] for d in (DIRECTIVE.match(l) for l in lines) if d]
    guard = None
    if len(dirs) >= 3 and dirs[:2] == ["ifndef", "define"] and names[0] and names[0] == names[1]:
        depth = 0
        for k, d in enumerate(dirs):
            depth += d in ("if", "ifdef", "ifndef")
            depth -= d == "endif"
            if depth == 0:
                if k == len(dirs) - 1:
                    guard = names[0][0]
                break

    i = 0
    while i < len(lines):
        j, logical = i, lines[i]
        while logical.endswith("\\") and j + 1 < len(lines):
            j += 1
            logical = logical[:-1] + " " + lines[j]
        m = DIRECTIVE.match(logical)
        if not m:
            st = state(stack)
        else:
            d, rest = m.group(1), m.group(2)
            outer = state(stack[:-1] if d in ("elif", "elifdef", "elifndef", "else", "endif")
                          else stack)
            st = outer
            if d in ("if", "ifdef", "ifndef"):
                if d == "ifndef" and guard and rest.split()[:1] == [guard]:
                    v, guard = True, None
                elif d == "if":
                    v = eval_if(rest, lookup)
                else:
                    n = lookup(rest.split()[0], True) if rest.split() else UNKNOWN
                    v = UNKNOWN if n is UNKNOWN else (bool(n) if d == "ifdef" else not n)
                stack.append({"val": v, "taken": v is True, "open": v is UNKNOWN,
                              "first": f"#{d} {rest}", "why": f"#{d} {rest}"})
            elif d in ("elif", "elifdef", "elifndef", "else") and stack:
                f = stack[-1]
                if d == "else":
                    c = True
                elif d == "elif":
                    c = eval_if(rest, lookup)
                else:
                    n = lookup(rest.split()[0], True) if rest.split() else UNKNOWN
                    c = UNKNOWN if n is UNKNOWN else (bool(n) if d == "elifdef" else not n)
                if f["taken"]:
                    v = False
                elif f["open"]:
                    v = False if c is False else UNKNOWN
                else:
                    v = c
                why = f"#{d} {rest}".strip()
                if f["taken"]:
                    why = f"the {'#else' if d == 'else' else '#' + d} side of {f['first']}"
                f.update(val=v, taken=f["taken"] or v is True, open=f["open"] or v is UNKNOWN,
                         why=why)
            elif d == "endif" and stack:
                stack.pop()
            elif d == "define" and isinstance(outer, tuple) and dead_defines:
                dm = re.match(r"(\w+)", rest)
                if dm:
                    defs.append((dm.group(1), None))
            elif d in ("define", "undef") and not isinstance(outer, tuple):
                dm = re.match(r"(\w+)(\()?\s*(.*)$", rest)
                if dm:
                    name = dm.group(1)
                    if (outer is UNKNOWN and d == "define" and stack
                            and stack[-1]["first"].split() == ["#ifndef", name]
                            and state(stack[:-1]) is True):
                        val = "?"   # #ifndef X / #define X: X is defined either way
                    elif outer is UNKNOWN:
                        val = UNKNOWN
                    elif d == "undef":
                        val = None
                    elif dm.group(2):
                        val = "()"           # function-like: defined, no number
                    else:
                        n = c_int(dm.group(3))
                        val = dm.group(3) if n is None else n
                    local[name] = val
                    defs.append((name, val))
        for k in range(i, j + 1):
            states[k] = st
        i = j + 1
    return states, defs


def kbuild_macros(builddir, compiled, srcdirs=()):
    """Kconfig builds (Linux, U-Boot, BusyBox, barebox): the generated
    autoconf.h lists every option that is set. CONFIG_ names that compiled
    headers or command lines define themselves (U-Boot board headers,
    -DCONFIG_SPL_BUILD) are left unknown."""
    m = Macros()
    # U-Boot in Yocto builds each UBOOT_CONFIG in its own subdirectory; with
    # several, an option they set differently stays unknown
    for depth in ("", "*", "*/*"):
        for rel in ("include/generated/autoconf.h", "include/autoconf.h"):
            for p in sorted(glob.glob(os.path.join(builddir, depth, rel))):
                m.read_header(p)
    if not m.headers:
        return None
    m.complete = ("CONFIG_",) + (("ENABLE_",) if any(k.startswith("ENABLE_") for k in m.vals)
                                 else ())
    own = set(getattr(compiled, "cmd_defines", ()))
    define = re.compile(r"^[ \t]*#[ \t]*(?:define|undef)[ \t]+((?:CONFIG|ENABLE)_\w+)", re.M)
    roots = [re.sub(r"/include(/generated)?/autoconf\.h$", "", h) for h in m.headers]
    roots = list(dict.fromkeys(roots + [builddir] + [d for d in srcdirs if d]))
    headers = [f for f in compiled.files if f.endswith(HEADER_EXT)
               and not f.endswith("autoconf.h") and "include/config/" not in f]
    missing = 0
    for f in headers:
        for p in ([f] if os.path.isabs(f) else [os.path.join(r, f) for r in roots]):
            try:
                with open(p, errors="replace") as fh:
                    own.update(define.findall(fh.read()))
                break
            except OSError:
                continue
        else:
            missing += 1
    if missing > max(5, len(headers) // 100):
        # cannot see which CONFIG_ names the code defines itself: trust only
        # what autoconf.h says is set
        m.complete = ()
        print(f"   note: {missing} compiled headers not found, unset options are "
              "treated as unknown", flush=True)
    m.forget(own)
    return m


def header_macros(workdir, builddir, srcdir):
    """Other builds (autotools, meson, cmake): the configuration headers the
    build generated (config.h, configuration.h, xmlversion.h, ...), read only
    from a build directory separate from the source. Names that the source
    code or the compiler flags (-D) define themselves are left unknown."""
    if not builddir or not os.path.isdir(builddir) or (
            srcdir and os.path.realpath(builddir) == os.path.realpath(srcdir)):
        return None
    m = Macros()
    flags = []
    for root, dirs, names in os.walk(builddir):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for n in names:
            if CONFIG_HEADER.search(n):
                m.read_header(os.path.join(root, n))
            elif n in ("Makefile", "build.ninja", "flags.make", "compile_commands.json"):
                flags.append(os.path.join(root, n))
    if not m.vals:
        return None
    flags.append(os.path.join(workdir, "temp", "run.do_compile"))
    own = set()
    dflag = re.compile(r"-D\s*([A-Za-z_]\w*)")
    for p in flags:
        try:
            with open(p, errors="replace") as f:
                own.update(dflag.findall(f.read()))
        except OSError:
            pass
    known = {k for k, v in m.vals.items() if v is not UNKNOWN}
    if srcdir and known:
        redef = re.compile(r"^[ \t]*#[ \t]*(?:define|undef)[ \t]+(\w+)", re.M)
        for root, dirs, names in os.walk(srcdir):
            dirs[:] = [d for d in dirs if d not in (".git", ".pc")]
            for n in names:
                if n.endswith((".c", ".h", ".cc", ".cpp", ".hpp")):
                    try:
                        with open(os.path.join(root, n), errors="replace") as f:
                            own.update(set(redef.findall(f.read())) & known)
                    except OSError:
                        pass
    m.forget(own & set(m.vals))
    return m


def fix_hunks(repo, sha, path):
    """The hunks commit `sha` makes in `path`, each as the lines before the
    fix: [(text, changed)], 'changed' for a removed line or a line next to
    an insertion."""
    diff = run(["git", "-C", repo, "diff", "-U3", "--no-color", "--no-ext-diff",
                sha + "^", sha, "--", path], check=False).stdout
    hunks, cur, gap = [], None, False
    for line in diff.splitlines():
        if line.startswith("@@"):
            cur, gap = [], False
            hunks.append(cur)
        elif cur is None or line.startswith("\\"):
            continue
        elif line.startswith("+"):
            if cur:
                cur[-1] = (cur[-1][0], True)
            gap = True
        elif line[:1] in (" ", "-"):
            cur.append((line[1:], line[0] == "-" or gap))
            gap = False
    return [h for h in hunks if h]


def locate(hunk, lines):
    """Candidate places of a hunk in `lines`: lists of the changed lines'
    indexes. The whole hunk first, then from its first to its last changed
    line (the context may differ in your version)."""
    norm = [l.strip() for l in lines]
    changed = [k for k, (_t, c) in enumerate(hunk) if c]
    if not changed:
        return []
    first, last = changed[0], changed[-1]
    for whole, part in ((True, hunk), (False, hunk[first:last + 1])):
        want = [t.strip() for t, _c in part]
        # a short piece of code can be anywhere: only the whole hunk, or
        # two real lines found exactly once
        if not whole and sum(len(w) >= 8 for w in want) < 2:
            continue
        n = len(want)
        hits = [i for i in range(len(norm) - n + 1)
                if norm[i] == want[0] and norm[i:i + n] == want]
        if hits and (whole or len(hits) == 1):
            return [[i + k for k, (_t, c) in enumerate(part) if c] for i in hits]
    return []


class ConfigCheck:
    """Is the code a fix changes built with this configuration?"""

    def __init__(self, macros):
        self.macros, self._regions = macros, {}

    def regions(self, path):
        if path not in self._regions:
            try:
                with open(path, errors="replace") as f:
                    text = f.read()
                self._regions[path] = (text.split("\n"), config_regions(text, self.macros)[0])
            except OSError:
                self._regions[path] = None
        return self._regions[path]

    def commit_off(self, repo, sha, files, path_of):
        """{file: why} if every line `sha` changes in `files` is inside an
        #if that is false in this build, else None."""
        out = {}
        for f in files:
            p = path_of(f)
            r = self.regions(p) if p else None
            hunks = fix_hunks(repo, sha, f) if r else []
            if not hunks:
                return None
            lines, states = r
            whys = []
            for h in hunks:
                places = locate(h, lines)
                if not places:
                    return None
                for idx in places:
                    for k in idx:
                        st = states[k] if k < len(states) else UNKNOWN
                        if not isinstance(st, tuple):
                            return None
                        if st[1] not in whys:
                            whys.append(st[1])
            out[f] = whys
        return out

    def off(self, repo, groups, files, path_of):
        """A text for the verdict if, for every fix (group of backports),
        one commit changes only code this configuration does not build."""
        parts = []
        for shas in groups:
            for sha in shas:
                r = self.commit_off(repo, sha, files, path_of)
                if r:
                    parts += [f"{f} inside {w[0]}" + (f" (+{len(w) - 1} more)" if len(w) > 1 else "")
                              for f, w in r.items()]
                    break
            else:
                return None
        return "; ".join(dict.fromkeys(parts)) if parts else None


# ---------------------------------------------------------------- image

class KernelShip:
    """Where a kernel object ends up: in the kernel image (always on the
    device), in a module (on the device only if its package is installed),
    or in a host tool built during the build (never on the device)."""

    HOST = ("scripts", "tools")
    # top directories of kernel and U-Boot sources (anything else may be a
    # per-configuration build directory, as U-Boot uses)
    TOP = {"arch", "block", "board", "certs", "cmd", "common", "crypto", "disk", "drivers",
           "dts", "env", "fs", "include", "init", "io_uring", "ipc", "kernel", "lib", "mm",
           "net", "post", "rust", "samples", "security", "sound", "spl", "test", "tpl",
           "usr", "virt", "api", "boot"}

    def __init__(self, builddir, pkgs, installed, origin, image="kernel image"):
        self.installed, self.origin, self.image = installed, origin, image
        self.mod_of = {}
        for root, _dirs, names in os.walk(builddir):
            for n in names:
                if not n.endswith(".mod"):
                    continue
                ko = os.path.normpath(os.path.join(os.path.relpath(root, builddir), n[:-4] + ".ko"))
                with open(os.path.join(root, n), errors="replace") as f:
                    for tok in f.read().split():
                        if tok.endswith(".o"):
                            self.mod_of[os.path.normpath(tok)] = ko
        self.ko_pkg = {}
        for _p, (name, files) in (pkgs or {}).items():
            for f in files:
                m = re.search(r"/kernel/(.+\.ko)(\.(xz|gz|zst))?$", f)
                if m and "/.debug/" not in f:
                    self.ko_pkg[m.group(1)] = name

    def any_in_image(self):
        return True

    def installed_as(self, _src):
        return []

    def binary(self, obj):
        parts = obj.split("/")
        if parts[0] in self.HOST or (len(parts) > 2 and parts[1] in self.HOST
                                     and parts[0] not in self.TOP):
            return ("host tool", False)
        ko = self.mod_of.get(obj)
        if not ko:
            return (self.image, True)
        name = self.ko_pkg.get(ko)
        if self.installed is None or not name:
            return None
        return (f"module {os.path.basename(ko)}, package {name}", name in self.installed)


def read_manifest(path):
    """Installed package names from an image .manifest (name arch version)."""
    with open(path) as f:
        return set(l.split()[0] for l in f if l.split())


def read_pkgdata(path, pkg):
    """(name in the image, [files]) from a pkgdata runtime file."""
    name, files = pkg, []
    key = re.compile(r"^(PKG|FILES_INFO)[:_]" + re.escape(pkg) + r":\s?(.*)$")
    with open(path, errors="replace") as f:
        for line in f:
            m = key.match(line.rstrip("\n"))
            if not m:
                continue
            if m.group(1) == "PKG" and m.group(2).strip():
                name = m.group(2).strip()
            elif m.group(1) == "FILES_INFO":
                try:
                    files = list(json.loads(m.group(2)))
                except ValueError:
                    pass
    return name, files


def recipe_packages(wd, tmpdir, pn):
    """{package: (name in the image, [files])} of one recipe."""
    pkgs = {}
    rt = os.path.join(wd, "pkgdata", "runtime") if wd else None
    if rt and os.path.isdir(rt):
        for n in os.listdir(rt):
            if not n.endswith(".packaged"):
                pkgs[n] = read_pkgdata(os.path.join(rt, n), n)
    if pkgs or not tmpdir:
        return pkgs
    for pf in glob.glob(os.path.join(tmpdir, "pkgdata", "*", pn)):
        with open(pf, errors="replace") as f:
            names = [l.split(":", 1)[1].split() for l in f if l.startswith("PACKAGES:")]
        for p in (names[0] if names else []):
            rf = os.path.join(os.path.dirname(pf), "runtime", p)
            if os.path.exists(rf):
                pkgs[p] = read_pkgdata(rf, p)
        if pkgs:
            break
    return pkgs


class Ship:
    """What one recipe ships in the image: its packages, which of them the
    image installs, and whether the recipe deploys images (boot loader,
    kernel, firmware), which reach the device without a package."""

    def __init__(self, pkgs, installed, deployed, origin):
        self.pkgs, self.installed = pkgs, installed
        self.deployed, self.origin = deployed, origin
        self.file_pkg, self.by_name = {}, {}
        for p, (_name, files) in pkgs.items():
            for f in files:
                self.file_pkg[f] = p
                self.by_name.setdefault(os.path.basename(f), []).append(f)

    def in_image(self, pkg):
        return self.pkgs[pkg][0] in self.installed

    def any_in_image(self):
        return self.deployed or any(self.in_image(p) for p in self.pkgs)

    def binary(self, path):
        """(package, in image) of an installed binary, or None if unknown."""
        p = self.file_pkg.get(path)
        return (self.pkgs[p][0], self.deployed or self.in_image(p)) if p else None

    def installed_as(self, src):
        """[(installed path, package, in image)] for a source file: the
        longest tail of its path that some package installs."""
        parts = src.split("/")
        for i in range(len(parts)):
            tail = "/".join(parts[i:])
            hits = [f for f in self.by_name.get(parts[-1], [])
                    if f == "/" + tail or f.endswith("/" + tail)]
            if hits:
                return [(f, self.pkgs[self.file_pkg[f]][0],
                         self.deployed or self.in_image(self.file_pkg[f])) for f in hits]
        return []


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
    return list(dict.fromkeys(out))


def record_program_files(recs):
    """Files the CVE record itself names (the kernel CNA fills this in)."""
    files = set()
    for rec in recs:
        for aff in rec.get("containers", {}).get("cna", {}).get("affected", []):
            files.update(aff.get("programFiles") or [])
    return sorted(files)


def repo_slug(url):
    """'owner/name' of a repository URL, lower case."""
    parts = re.sub(r"\.git$", "", (url or "").rstrip("/")).split("/")
    return "/".join(parts[-2:]).lower() if len(parts) >= 2 else ""


def same_repo(path, repo_url):
    return not repo_url or repo_slug(path) == repo_slug(repo_url)


def record_tickets(urls, repo_url):
    """(kind, number) of the pull requests and issues of this repository."""
    out = []
    for u in urls:
        m = TICKET_URL.match(u)
        if m and same_repo(m.group(1), repo_url) and (m.group(2), m.group(3)) not in out:
            out.append((m.group(2), m.group(3)))
    return out


def record_blob_files(urls, repo_url):
    """Files of this repository the record points at (the vulnerable code)."""
    out = []
    for u in urls:
        m = BLOB_URL.match(u)
        if m and same_repo(m.group(1), repo_url) and m.group(2) not in out:
            out.append(m.group(2))
    return out


def commit_exists(repo, sha):
    r = run(["git", "-C", repo, "rev-parse", "--verify", "-q",
             sha + "^{commit}"], check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def search_refs(repo):
    """Search upstream branches, not local work branches."""
    r = run(["git", "-C", repo, "for-each-ref", "--count=1", "refs/remotes"],
            check=False)
    return ["--remotes"] if r.stdout.strip() else ["HEAD"]


def git_grep_log(repo, refs, pattern, merges=False):
    r = run(["git", "-C", repo, "log"] + refs +
            ["--merges" if merges else "--no-merges", "--format=%H", "-E", "-i",
             "--grep", pattern], check=False)
    return r.stdout.split()


def commits_for_ticket(repo, refs, kind, num):
    """Commits of a GitHub pull request or GitLab merge request, or commits
    that name an issue."""
    out = []
    if kind == "pull":
        # merge commit: the commits of the PR are between its parents
        for m in git_grep_log(repo, refs, f"^Merge pull request #{num}( |$)", True)[:1]:
            out += run(["git", "-C", repo, "rev-list", "--no-merges",
                        f"{m}^1..{m}^2"], check=False).stdout.split()
        # squash merge: "subject (#N)" or "(GH-N)"
        out += git_grep_log(repo, refs, f"\\((#|[Gg][Hh]-){num}\\)")
    elif kind == "merge_requests":
        for m in git_grep_log(repo, refs, f"merge request [^ ]*!{num}($|[^0-9])", True)[:1]:
            out += run(["git", "-C", repo, "rev-list", "--no-merges",
                        f"{m}^1..{m}^2"], check=False).stdout.split()
        if not out:  # fast-forward merge: commits may say "!N"
            out = git_grep_log(repo, refs, f"!{num}($|[^0-9])")
        return list(dict.fromkeys(out))
    if not out:
        out = git_grep_log(repo, refs, f"(^|[^0-9A-Za-z_])(#|[Gg][Hh]-|issues/|"
                                       f"[Ii]ssue #?|[Bb]ug #?|[Cc]loses:? #?){num}($|[^0-9])")
    return list(dict.fromkeys(out))


def series_siblings(repo, sha, refs):
    """Other patches of the same series: same author, within two days,
    touching the same code files. A CVE fix is often split over a series,
    and only one patch may name the CVE."""
    info = run(["git", "-C", repo, "log", "-1", "--format=%at%x00%ae", sha]).stdout.strip()
    t, _, email = info.partition("\0")
    if not email or not t.isdigit():
        return []
    t = int(t)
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
        parts = line.split()
        if len(parts) == 2 and parts[0] != sha and abs(int(parts[1]) - t) <= 2 * 86400:
            out.append(parts[0])
    return out


def patch_id(repo, sha):
    show = run(["git", "-C", repo, "show", "--format=", sha]).stdout
    r = subprocess.run(["git", "-C", repo, "patch-id", "--stable"],
                       input=show, capture_output=True, text=True, errors="replace")
    return r.stdout.split()[0] if r.stdout.split() else sha


def dedupe(repo, found):
    """The same patch can be on several branches (stable backports)."""
    seen, out = set(), []
    for s, where in found.items():
        pid = patch_id(repo, s)
        if pid not in seen:
            seen.add(pid)
            out.append((s, where))
    return out


def find_fixes(cve, repo, overrides, recs, kernel=False, repo_url=None):
    """Return ([(full_sha, where_found)], [(related_sha, why)])."""
    if cve in overrides:
        out = []
        for s in overrides[cve]:
            full = commit_exists(repo, s)
            if not full:
                sys.exit(f"error: {s} for {cve} is not in {repo}")
            out.append((full, "given with --fix"))
        return out, []
    refs = search_refs(repo)
    found = {}
    urls = record_urls(recs)
    for url in urls:
        for rx in SHA_IN_URL:
            for s in rx.findall(url):
                full = commit_exists(repo, s)
                if full:
                    found.setdefault(full, "CVE record reference")
    if kernel:  # the kernel CNA lists the exact fixes; history is huge
        return list(found.items()), []
    for kind, num in record_tickets(urls, repo_url):
        shas = commits_for_ticket(repo, refs, kind, num)
        label = {"pull": "pull request", "merge_requests": "merge request"}.get(kind, "issue")
        if len(shas) <= MAX_TICKET_COMMITS:
            for s in shas:
                found.setdefault(s, f"{label} #{num} in the CVE record")
    for s in git_grep_log(repo, refs, cve.replace("-", "[-_]") + "($|[^0-9])"):
        found.setdefault(s, "commit message names the CVE")
    # an advisory file (glibc advisories/GLIBC-SA-*) lists the fix commits
    for s in list(found):
        for adv in [f for f in touched_files(repo, s) if ADVISORY.search(f)]:
            text = run(["git", "-C", repo, "show", f"{s}:{adv}"], check=False).stdout
            if cve not in text:
                continue
            for m in re.findall(r"^Fix-Commit:\s*([0-9a-f]{7,40})", text, re.M):
                full = commit_exists(repo, m)
                if full:
                    found.setdefault(full, "advisory " + os.path.basename(adv))
    related = {}
    for s in list(found):
        for sib in series_siblings(repo, s, refs):
            if sib not in found:
                related.setdefault(sib, f"same author and files as {s[:12]}, within 2 days")
    return dedupe(repo, found), dedupe(repo, related)


def touched_files(repo, sha):
    r = run(["git", "-C", repo, "show", "--format=", "--name-only", sha])
    return [l for l in r.stdout.splitlines() if l]


def fix_in_source(repo, sha, srcdir, files):
    """True if the fix can be reverse-applied to srcdir, i.e. it is there."""
    patch = run(["git", "-C", repo, "format-patch", "-1", "--stdout", sha]
                + ["--"] + files).stdout
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as t:
        t.write(patch)
    try:
        r = run(["patch", "-R", "-p1", "--dry-run", "--fuzz=0", "-f", "-s",
                 "-d", srcdir, "-i", t.name], check=False)
        return r.returncode == 0
    finally:
        os.unlink(t.name)


def subject_key(subject):
    """Backports keep the subject, maybe with a '[3.14]' prefix or a
    '(GH-N)' suffix: one key for the fix and its backports."""
    s = re.sub(r"^(\[[^\]]*\]\s*)+", "", subject)
    s = re.sub(r"\s*\((#|[Gg][Hh]-)\d+\)\s*$", "", s)
    return s.strip().lower()


# ---------------------------------------------------------------- analysis

def file_status(f, compiled, src, ship):
    """('used' | 'unused' | 'not-shipped' | 'unknown', evidence) of one
    changed file."""
    if f.endswith(".in"):
        names = [f[:-3]]
    else:
        names = [f]
    if is_script(names[0]):
        if ship is None:
            return "unknown", "script; no package data to see if it is installed"
        inst = ship.installed_as(names[0])
        if not inst:
            return "unused", "not installed by any package"
        img = [x for x in inst if x[2]]
        if img:
            return "used", f"installed as {img[0][0]} ({img[0][1]})"
        return "not-shipped", f"installed as {inst[0][0]} by {inst[0][1]}, not in the image"
    hits = compiled.matches(names[0])
    if not hits and src:
        t = src.map(f) or src.map(names[0])
        if t:
            t = t[:-3] if t.endswith(".in") else t
            hits = compiled.matches(t)
    if not hits and f.endswith(".in"):  # generated file, matched by name
        h = compiled.by_name.get(os.path.basename(names[0]), [])
        hits = h if len(h) == 1 else []
    if hits:
        bins = set()
        for h in hits:
            bins |= compiled.bins.get(h, set())
        if ship is not None and bins:
            # shared objects and programs first, static archives last
            info = [(b, ship.binary(b)) for b in sorted(bins, key=lambda b: (b.endswith(".a"), b))]
            if all(i for _b, i in info):
                img = [(b, i[0]) for b, i in info if i[1]]
                if img:
                    return "used", f"in {img[0][0]} ({img[0][1]})"
                tail = (f" and {len(info) - 1} more, none in the image" if len(info) > 1
                        else ", not in the image")
                return "not-shipped", f"compiled into {info[0][0]} ({info[0][1][0]}){tail}"
        return "used", "compiled"
    m = GCONV_SRC.match(f)
    if m and ship is not None:
        mods = [p for p in getattr(ship, "by_name", {}).get(m.group(1).upper() + ".so", [])
                if "/gconv/" in p]
        if mods:
            pkg, inimg = ship.binary(mods[0])
            if inimg:
                return "used", f"gconv module {mods[0]} ({pkg})"
            return "not-shipped", f"gconv module {mods[0]} ({pkg}), not in the image"
    if f.endswith(HEADER_EXT) and not compiled.complete_headers:
        if not src:
            return "unknown", "headers are not fully listed in debug info"
        t = src.map(f)
        if not t:
            return "unused", "not in your source tree"
        if t in src.reachable(compiled, ship):
            return "used", "included by compiled files" + ("" if ship is None else " in the image")
        return "unused", ("not included by any compiled file"
                          + ("" if ship is None else " in the image"))
    if src and not src.map(f) and not src.map(names[0]):
        return "unused", "not in your source tree"
    return "unused", "not compiled"


def decide(res, files, compiled, src, ship, origin):
    """Verdict from the files a fix changes (or the record names)."""
    rel = [f for f in files if is_relevant(f)]
    dts = [f for f in files if f.endswith(DT_EXT)]
    if not rel and dts and compiled.complete_headers and any(
            x.endswith(DT_EXT) for x in compiled.files):
        # kbuild lists the .dts/.dtsi files of every device tree blob it built
        built = [f for f in dts if compiled.has(f)]
        if not built:
            res["verdict"] = "NOT_AFFECTED"
            res["why"] = (f"{origin} only device tree files ({short_list(dts)}): none is "
                          "built into a device tree blob of this build")
            return res
        blobs = sorted({b for f in built for m in compiled.matches(f)
                        for b in compiled.bins.get(m, ())})
        res["verdict"] = "AFFECTED"
        res["why"] = (f"{short_list(built)}: built into "
                      f"{short_list(blobs, 2) if blobs else 'a device tree blob'}")
        return res
    if not rel:
        # only build files (Kconfig, Makefile): with a complete kbuild list,
        # a directory where nothing is compiled is not part of this build
        dirs = sorted({os.path.dirname(f) for f in files
                       if os.path.basename(f).startswith(("Kconfig", "Makefile", "Kbuild"))})
        if dirs and compiled.complete_headers:
            built = [d for d in dirs if any(("/" + d + "/") in ("/" + x) for x in compiled.files)]
            if not built:
                res["verdict"] = "NOT_AFFECTED"
                res["why"] = (f"{origin} only {short_list(files)}: nothing in "
                              f"{short_list([d + '/' for d in dirs])} is compiled")
                return res
            res["why"] = (f"{origin} only build files ({short_list(files)}), and "
                          f"{short_list([d + '/' for d in built])} is compiled: "
                          "check the configuration change")
            return res
        res["why"] = f"{origin} no source code files ({short_list(files)})"
        return res
    st = {f: file_status(f, compiled, src, ship) for f in rel}
    used = [f for f in rel if st[f][0] == "used"]
    used_body = [f for f in used if not f.endswith(HEADER_EXT)]
    body = [f for f in rel if not f.endswith(HEADER_EXT)]
    unknown = [f for f in rel if st[f][0] == "unknown"]
    gone = [f for f in rel if st[f][0] == "not-shipped"]

    res["_used"] = used

    def ev(fs):
        return "; ".join(f"{f}: {st[f][1]}" for f in fs[:3]) + (
            f" (+{len(fs) - 3} more)" if len(fs) > 3 else "")

    if used_body or (used and not body):
        res["verdict"] = "AFFECTED"
        res["why"] = ev(used)
    elif used:
        res["why"] = (f"only headers are used ({ev(used)}); the changed "
                      f"{short_list(body)} {'is' if len(body) == 1 else 'are'} not: "
                      "likely not affected, check the header change")
    elif unknown:
        res["why"] = ev(unknown)
    else:
        why = f"{origin} {ev(gone + [f for f in rel if f not in gone])}"
        nodebug = getattr(compiled, "uncovered", None)
        guessed = [f for f in rel if st[f][1] == "not compiled"
                   or st[f][1].startswith("not included by any compiled file")]
        if nodebug and guessed:
            res["why"] = (f"{why}; but {len(nodebug)} shipped binar"
                          f"{'y has' if len(nodebug) == 1 else 'ies have'} no debug info "
                          f"({short_list(nodebug, 2)}), so 'not compiled' is not certain")
            return res
        res["verdict"] = "NOT_AFFECTED"
        res["why"] = why
        if gone:
            res["justification"] = "component_not_present"
            res["image_specific"] = True
    return res


def kernel_base_tag(ktree, version):
    """Mainline tag the kernel source is based on (v7.2 for 7.2.15), from
    its Makefile, else from the recipe version."""
    found = {}
    try:
        with open(os.path.join(ktree, "Makefile"), errors="replace") as f:
            for line in f:
                m = re.match(r"^(VERSION|PATCHLEVEL)\s*=\s*(\d+)", line)
                if m:
                    found[m.group(1)] = m.group(2)
                if len(found) == 2:
                    break
    except OSError:
        pass
    if len(found) < 2:
        m = re.match(r"(\d+)\.(\d+)", version or "")
        if not m:
            return None
        found = {"VERSION": m.group(1), "PATCHLEVEL": m.group(2)}
    return f"v{found['VERSION']}.{found['PATCHLEVEL']}"


def kernel_version(ktree, version):
    """(major, minor, sublevel) of the kernel source, from its Makefile,
    else from the recipe version."""
    found = {}
    try:
        with open(os.path.join(ktree, "Makefile"), errors="replace") as f:
            for line in f:
                m = re.match(r"^(VERSION|PATCHLEVEL|SUBLEVEL)\s*=\s*(\d+)", line)
                if m:
                    found[m.group(1)] = int(m.group(2))
                if len(found) == 3:
                    break
    except (OSError, TypeError):
        pass
    if len(found) == 3:
        return (found["VERSION"], found["PATCHLEVEL"], found["SUBLEVEL"])
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def kernel_fixed_in(recs, major, minor):
    """(stable release of this branch with the fix, mainline release with
    the fix), from the kernel CNA record's version ranges."""
    branch, stable, mainline = f"{major}.{minor}", None, None
    for rec in recs:
        for aff in rec.get("containers", {}).get("cna", {}).get("affected", []):
            for v in aff.get("versions") or []:
                if v.get("status") != "unaffected" or v.get("versionType") == "git":
                    continue
                ver, upto = str(v.get("version", "")), str(v.get("lessThanOrEqual", ""))
                if upto == f"{branch}.*" and ver.startswith(branch + "."):
                    stable = ver
                elif upto == "*" and re.match(r"^\d+\.\d+", ver):
                    mainline = ver
    return stable, mainline


def ensure_commit_graph(repo):
    """Ancestry checks on the kernel history are slow without one."""
    info = os.path.join(repo, ".git", "objects", "info")
    if not os.path.isdir(info):
        info = os.path.join(repo, "objects", "info")
    if os.path.exists(os.path.join(info, "commit-graph")) or \
            os.path.isdir(os.path.join(info, "commit-graphs")):
        return
    print(f"   writing a commit-graph for {repo} (once, about a minute) ...", flush=True)
    run(["git", "-C", repo, "commit-graph", "write", "--reachable"], check=False)


def mainline_fixed(krepo, tag, recs):
    """A fix commit from the record that mainline already had at `tag`:
    every kernel based on that release has it."""
    for url in record_urls(recs):
        for rx in SHA_IN_URL:
            for s in rx.findall(url):
                full = commit_exists(krepo, s)
                if full and run(["git", "-C", krepo, "merge-base", "--is-ancestor", full, tag],
                                check=False).returncode == 0:
                    return full
    return None


def kernel_patch_fixed(krepo, ktree, recs):
    """A fix commit from the record whose patch is already applied to the
    kernel source tree (a backport with another commit id)."""
    for url in record_urls(recs):
        for rx in SHA_IN_URL:
            for s in rx.findall(url):
                full = commit_exists(krepo, s)
                files = [f for f in touched_files(krepo, full) if is_code(f)] if full else []
                if files and fix_in_source(krepo, full, ktree, files):
                    return full
    return None


class History:
    """Commits in the history of HEAD of a (kernel) source tree, read once."""

    def __init__(self, path):
        self.path, self._set = path, None

    def has(self, sha):
        if self._set is None:
            print(f"   reading the git history of {self.path} (once) ...", flush=True)
            self._set = set(run(["git", "-C", self.path, "rev-list", "HEAD"],
                                check=False).stdout.split())
        if len(sha) < 40:
            full = commit_exists(self.path, sha)
            return bool(full) and full in self._set
        return sha in self._set

    def fixed(self, recs):
        """A fix commit from the record that is in the history."""
        for url in record_urls(recs):
            for rx in SHA_IN_URL:
                for s in rx.findall(url):
                    if self.has(s):
                        return s
        return None


def analyse(cve, repo, compiled, overrides, dbs, srcdir, kernel=False,
            record_files=False, ship=None, repo_url=None, src=None, kgit=None,
            config=None):
    res = {"cve": cve, "fixes": [], "related": [], "verdict": "REVIEW", "why": ""}
    if ship is not None and not ship.any_in_image():
        res.update(verdict="NOT_AFFECTED", justification="component_not_present",
                   image_specific=True, method="image",
                   why=f"no package of this recipe is installed in the image ({ship.origin})")
        return res
    recs = cve_records(cve, dbs)
    if record_files:
        fixed = kgit.fixed(recs) if kgit else None
        if fixed:
            res.update(verdict="FIXED", method="record",
                       why=f"fix {fixed[:12]} from the CVE record is in the history of {kgit.path}")
            return res
        res["fix_refs"] = list(dict.fromkeys(
            s[:12] for u in record_urls(recs) for rx in SHA_IN_URL for s in rx.findall(u)))
        files = record_program_files(recs)
        if files:
            res["method"] = "record"
            # scripts in the kernel tree are not part of the kernel image
            return decide(res, [f for f in files if not is_script(f)] or files,
                          compiled, None, ship, "the CVE record names")
        if not repo:
            res["why"] = "the CVE record names no files"
            return res
    if src is None and srcdir and os.path.isdir(srcdir):
        src = Source(srcdir)
    if repo_url is None and repo:
        repo_url = run(["git", "-C", repo, "remote", "get-url", "origin"],
                       check=False).stdout.strip() or None
    res["method"] = "fix-commit"
    fixes, related = find_fixes(cve, repo, overrides, recs, kernel, repo_url)
    for sha, where in fixes + related:
        entry = {"sha": sha[:12], "found": where, "files": touched_files(repo, sha),
                 "subject": run(["git", "-C", repo, "log", "-1", "--format=%s",
                                 sha]).stdout.strip()}
        (res["fixes"] if (sha, where) in fixes else res["related"]).append(entry)
    # a "related" commit with a fix's subject, or cherry-picked from a fix,
    # is a backport of that fix to another branch
    keys = {subject_key(f["subject"]): f["sha"] for f in res["fixes"]}
    key_of = {f["sha"]: subject_key(f["subject"]) for f in res["fixes"]}
    full = [s for s, _w in fixes]
    for (sha, _w), entry in zip(related, list(res["related"])):
        body = run(["git", "-C", repo, "log", "-1", "--format=%B", sha]).stdout
        picked = re.findall(r"cherry picked from commit ([0-9a-f]{7,40})", body)
        src_fix = keys.get(subject_key(entry["subject"])) or next(
            (f[:12] for f in full for p in picked if f.startswith(p)), None)
        if src_fix:
            entry["found"] = f"backport of {src_fix}"
            entry["group"] = key_of[src_fix]
            res["related"].remove(entry)
            res["fixes"].append(entry)
    blobs = record_blob_files(record_urls(recs), repo_url)

    # a revert is not a fix, and a fix that was reverted no longer counts
    reverts = [f for f in res["fixes"] if f["subject"].startswith("Revert ")]
    undone = set()
    for f in reverts:
        body = run(["git", "-C", repo, "log", "-1", "--format=%B", f["sha"]]).stdout
        undone |= {s[:12] for s in re.findall(r"reverts commit ([0-9a-f]{12,40})", body)}
    dropped = [f for f in res["fixes"] if f in reverts or f["sha"] in undone]
    res["fixes"] = [f for f in res["fixes"] if f not in dropped]
    noise = [f for f in res["fixes"] if not any(is_relevant(x) for x in f["files"])]
    res["fixes"] = [f for f in res["fixes"] if f not in noise]
    note = ""
    if noise:
        note = (f"; ignored {len(noise)} commit{'s that change' if len(noise) > 1 else ' that changes'}"
                " no source code")
    if dropped:
        note += f"; ignored {len(dropped)} reverted or revert commit{'s' if len(dropped) > 1 else ''}"
    if res["related"]:
        note += "; related, check: " + short_list([f["sha"] for f in res["related"]])

    if not res["fixes"]:
        if blobs:
            res["method"] = "record-files"
            decide(res, blobs, compiled, src, ship, "the CVE record points at")
            res["why"] += "; no fix commit found" + note
        elif dropped:
            res["why"] = ("the fix was reverted (" + short_list([f["sha"] for f in dropped])
                          + "); check whether it was fixed again")
        elif any(ADVISORY.search(x) for f in noise for x in f["files"]):
            adv = sorted({os.path.basename(x) for f in noise for x in f["files"]
                          if ADVISORY.search(x)})
            res["why"] = (f"advisory {', '.join(adv)} names no fix commit in this "
                          "repository (not fixed yet?); check by hand")
        elif noise:
            res["why"] = ("the commits found change no source code ("
                          + short_list(sorted({x for f in noise for x in f["files"]}))
                          + "); check by hand")
        else:
            res["why"] = "no fix commit found in the CVE record or commit log"
        return res

    files = sorted({x for f in res["fixes"] for x in f["files"] if is_relevant(x)})
    # one group per fix; backports of the same fix to other branches share it
    groups = {}
    for f in res["fixes"]:
        groups.setdefault(f.get("group") or subject_key(f["subject"]), []).append(f)
    if srcdir:
        def applied(f):
            fs = [x for x in f["files"] if is_relevant(x)]
            return fs and fix_in_source(repo, f["sha"], srcdir, fs)
        if all(any(applied(f) for f in g) for g in groups.values()):
            res["verdict"] = "FIXED"
            res["why"] = (f"the fix ({', '.join(g[0]['sha'] for g in groups.values())}) "
                          f"is already applied in {srcdir}")
            return res

    decide(res, files, compiled, src, ship, "the fix changes")
    header_only = res["verdict"] == "REVIEW" and res["why"].startswith("only headers are used")
    if (res["verdict"] == "AFFECTED" or header_only) and config and src:
        off = config.off(repo, [[f["sha"] for f in g] for g in groups.values()],
                         res.get("_used", []),
                         lambda f: os.path.join(src.root, src.map(f)) if src.map(f) else None)
        if off:
            res.update(verdict="NOT_AFFECTED", config_off=True,
                       why="the fix changes only code this configuration does not build: " + off
                       + (" (its other files are not compiled)" if header_only else ""))
    shas = ", ".join(g[0]["sha"] + (f" (or {len(g) - 1} backport{'s' if len(g) > 2 else ''})"
                                    if len(g) > 1 else "")
                     for g in groups.values())
    if res["verdict"] == "AFFECTED":
        res["why"] += f"; backport {shas}"
    else:
        res["why"] += f"; fix {shas}"
    res["why"] += note
    return res


# ---------------------------------------------------------------- output

VEX_STATUS = {"FIXED": "fixed", "NOT_AFFECTED": "not_affected",
              "AFFECTED": "affected", "REVIEW": "under_investigation"}


def vex_products(cpes, purl=None):
    """OpenVEX products for one recipe. With a PURL, sbom-cve-check (with PURL
    matching) gives the status to this recipe only, even when other recipes
    share its CPE; older versions match the CPEs."""
    cpes = [c for c in ([cpes] if isinstance(cpes, str) else cpes or []) if c]
    if not purl:
        return [{"@id": c, "identifiers": {"cpe23": c}} for c in cpes]
    first = {"@id": purl, "identifiers": {"purl": purl}}
    if cpes:
        first["identifiers"]["cpe23"] = cpes[0]
    return [first] + [{"identifiers": {"cpe23": c}} for c in cpes[1:]]


def openvex(results, cpes, author, purl=None):
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    products = vex_products(cpes, purl)
    stmts = []
    for r in results:
        s = {"vulnerability": {"name": r["cve"]}, "products": products,
             "status": VEX_STATUS[r["verdict"]], "timestamp": now}
        if r["verdict"] == "NOT_AFFECTED":
            s["justification"] = r.get("justification", "vulnerable_code_not_present")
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
    """Recipe-level statuses only: a verdict that depends on what one image
    installs belongs in that image's OpenVEX, not in the recipe."""
    out = []
    for r in results:
        if r.get("image_specific"):
            continue
        why = r["why"].replace('"', "'")
        if r["verdict"] == "NOT_AFFECTED":
            out.append(f'CVE_STATUS[{r["cve"]}] = "not-applicable-config: {why}"')
        elif r["verdict"] == "FIXED":
            kind = "fixed-version" if r.get("fixed_version") else "backported-patch"
            out.append(f'CVE_STATUS[{r["cve"]}] = "{kind}: {why}"')
    return out


# ---------------------------------------------------------------- more formats

def has_fix(r):
    return bool(r.get("fixes") or r.get("fix_refs"))


def report_issues(rep):
    """(recipe, CVE) -> issue entry of the sbom-cve-check Yocto report."""
    return {(p.get("name"), i.get("id")): i
            for p in rep.get("package", []) for i in p.get("issue", [])}


def cvss(issue):
    for k in ("scorev4", "scorev3", "scorev2"):
        try:
            v = float((issue or {}).get(k))
        except (TypeError, ValueError):
            continue
        if v > 0:
            return v
    return None


# Yocto cve-check statuses (CVE_STATUS details mapped as Yocto maps them)
YOCTO_STATUS = {"NOT_AFFECTED": ("Ignored", "not-applicable-config"),
                "FIXED": ("Patched", "backported-patch"),
                "REVIEW": ("Unpatched", "vulnerable-investigating")}


def yocto_report(rep, results):
    """The input report with each verdict applied, in Yocto's cve-check
    JSON format, for tools that read that format."""
    out = json.loads(json.dumps(rep))
    by = {(r["package"], r["cve"]): r for r in results}
    for p in out.get("package", []):
        for i in p.get("issue", []):
            r = by.get((p.get("name"), i.get("id")))
            if not r:
                continue
            if r["verdict"] in YOCTO_STATUS:
                i["status"], i["detail"] = YOCTO_STATUS[r["verdict"]]
                if r.get("fixed_version"):
                    i["detail"] = "fixed-version"
            i["description"] = f"cvereach {r['verdict']}: {r['why']}"
    return out


CPE_PART = re.compile(r"^(\*|-|([A-Za-z0-9._-]|\\[^A-Za-z0-9])+)$")


def valid_cpe(cpe):
    """A CPE 2.3 formatted string whose characters CSAF accepts (for
    example '+' must be escaped)."""
    parts = (cpe or "").split(":")
    return (len(parts) == 13 and parts[:2] == ["cpe", "2.3"] and parts[2] in "aho*-"
            and all(CPE_PART.match(x) for x in parts[3:]))


def fix_text(r):
    shas = [f["sha"] for f in r.get("fixes", [])] or r.get("fix_refs", [])
    return "backport upstream fix " + ", ".join(shas[:4]) if shas else ""


def csaf_vex(results, products, author, namespace):
    """CSAF 2.0 document, profile csaf_vex (OASIS CSAF 2.0, section 4.5)."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    pid = {pn: "CSAFPID-" + re.sub(r"[^A-Za-z0-9._-]", "-", pn) for pn in products}
    names = []
    for pn, (ver, cpe, purl) in sorted(products.items()):
        e = {"product_id": pid[pn], "name": f"{pn} {ver}".strip()}
        helper = {}
        if valid_cpe(cpe):
            helper["cpe"] = cpe
        if purl:
            helper["purl"] = purl
        if helper:
            e["product_identification_helper"] = helper
        names.append(e)
    status = {"FIXED": "fixed", "NOT_AFFECTED": "known_not_affected",
              "AFFECTED": "known_affected", "REVIEW": "under_investigation"}
    vulns = {}
    for r in results:
        v = vulns.setdefault(r["cve"], {"cve": r["cve"], "notes": [], "product_status": {},
                                        "flags": [], "threats": [], "remediations": []})
        p = pid[r["package"]]
        v["product_status"].setdefault(status[r["verdict"]], []).append(p)
        v["notes"].append({"category": "details", "title": f"Analysis for {r['package']}",
                           "text": r["why"]})
        if r["verdict"] == "NOT_AFFECTED":
            v["flags"].append({"label": r.get("justification", "vulnerable_code_not_present"),
                               "product_ids": [p]})
            v["threats"].append({"category": "impact", "details": r["why"], "product_ids": [p]})
        elif r["verdict"] == "AFFECTED":
            v["remediations"].append(
                {"category": "vendor_fix", "details": fix_text(r), "product_ids": [p]}
                if has_fix(r) else
                {"category": "none_available", "details": "No upstream fix found yet",
                 "product_ids": [p]})
    for v in vulns.values():
        for k in ("flags", "threats", "remediations"):
            if not v[k]:
                del v[k]
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "Vulnerability status of the image components",
            "publisher": {"category": "vendor", "name": author, "namespace": namespace},
            "notes": [{"category": "summary", "title": "How this was made",
                       "text": "Generated by cvereach: each CVE was checked against the files "
                               "the build compiled, the packages the image installs and the "
                               "patched sources."}],
            "tracking": {"id": "cvereach-" + now.replace(":", "").replace("-", ""),
                         "status": "final", "version": "1",
                         "initial_release_date": now, "current_release_date": now,
                         "revision_history": [{"date": now, "number": "1",
                                               "summary": "Initial version"}],
                         "generator": {"date": now,
                                       "engine": {"name": "cvereach", "version": VERSION}}},
        },
        "product_tree": {"full_product_names": names},
        "vulnerabilities": [vulns[c] for c in sorted(vulns)],
    }


CDX_STATE = {"FIXED": "resolved", "NOT_AFFECTED": "not_affected",
             "AFFECTED": "exploitable", "REVIEW": "in_triage"}


def cyclonedx_vex(results, products):
    """CycloneDX 1.6 BOM with the components that have CVEs and one
    vulnerability entry with its analysis per component and CVE."""
    import uuid
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    comps, ref = [], {}
    for pn, (ver, cpe, purl) in sorted(products.items()):
        ref[pn] = f"{pn}@{ver}" if ver else pn
        kind = ("operating-system" if pn.startswith("linux-") else
                "firmware" if pn.startswith("u-boot") else "application")
        c = {"type": kind, "bom-ref": ref[pn], "name": pn}
        if ver:
            c["version"] = ver
        if cpe and cpe.startswith("cpe:2.3:"):
            c["cpe"] = cpe
        if purl:
            c["purl"] = purl
        comps.append(c)
    vulns = []
    for r in results:
        an = {"state": CDX_STATE[r["verdict"]], "detail": r["why"]}
        if r["verdict"] == "NOT_AFFECTED":
            an["justification"] = "code_not_present"
        elif r["verdict"] == "AFFECTED" and has_fix(r):
            an["response"] = ["update"]
        vulns.append({"bom-ref": f"{r['cve']}@{r['package']}", "id": r["cve"],
                      "source": {"name": "NVD",
                                 "url": f"https://nvd.nist.gov/vuln/detail/{r['cve']}"},
                      "analysis": an, "affects": [{"ref": ref[r["package"]]}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
            "metadata": {"timestamp": now,
                         "tools": {"components": [{"type": "application", "name": "cvereach",
                                                   "version": VERSION}]}},
            "components": comps, "vulnerabilities": vulns}


HTML_STYLE = """
body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1d1d1f}
h1{font-size:1.5rem;margin-bottom:.2rem}h2{font-size:1.15rem;margin-top:2rem}
.sub{color:#666;margin-top:0}.cards{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}
.card{border:1px solid #ddd;border-radius:8px;padding:.7rem 1rem;min-width:9rem}
.card b{display:block;font-size:1.6rem}.ok b{color:#1a7f37}.bad b{color:#b42318}.rev b{color:#9a6700}
table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{text-align:left;padding:.35rem .5rem;
border-bottom:1px solid #eee;vertical-align:top}th{background:#f6f6f6;font-weight:600}
td.why{font-size:12.5px;color:#333;word-break:break-word}input{padding:.4rem .6rem;width:20rem;
border:1px solid #ccc;border-radius:6px}details{margin:.5rem 0}summary{cursor:pointer;font-weight:600}
a{color:#0b57d0;text-decoration:none}td:first-child{white-space:nowrap}
"""


def html_report(results, rows, issues, image):
    import html as H
    e = H.escape
    total = len(results)
    no_action = [r for r in results if r["verdict"] in ("NOT_AFFECTED", "FIXED")]
    backport = [r for r in results if r["verdict"] == "AFFECTED" and has_fix(r)]
    nofix = [r for r in results if r["verdict"] == "AFFECTED" and not has_fix(r)]
    review = [r for r in results if r["verdict"] == "REVIEW"]

    def score(r):
        return cvss(issues.get((r["package"], r["cve"])))

    def table(rs):
        show_score = any(score(r) is not None for r in rs)
        rs = sorted(rs, key=lambda r: (-(score(r) or 0), r["package"], r["cve"]))
        out = ["<table><tr><th>CVE</th><th>Recipe</th>"
               + ("<th>CVSS</th>" if show_score else "") + "<th>Evidence</th></tr>"]
        for r in rs:
            s = score(r)
            out.append(
                f"<tr><td><a href='https://www.cve.org/CVERecord?id={e(r['cve'])}'>"
                f"{e(r['cve'])}</a></td><td>{e(r['package'])}</td>"
                + (f"<td>{s if s is not None else ''}</td>" if show_score else "")
                + f"<td class='why'>{e(r['why'])}</td></tr>")
        return "\n".join(out) + "</table>"

    def section(title, rs, note, open_=True):
        if not rs:
            return ""
        return (f"<details{' open' if open_ else ''}><summary>{e(title)} ({len(rs)})</summary>"
                f"<p>{e(note)}</p>{table(rs)}</details>")

    pct = 100 * len(no_action) // total if total else 0
    recipe_rows = "".join(f"<tr><td>{e(r[0])}</td><td>{r[1]}</td><td>{e(r[2])}</td></tr>"
                          for r in rows)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>CVE report: {e(image)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>{HTML_STYLE}</style></head>
<body><h1>Which CVEs reach this image</h1>
<p class="sub">{e(image)} &middot; cvereach {VERSION} &middot; {now}</p>
<div class="cards">
<div class="card"><b>{total}</b>CVEs reported</div>
<div class="card ok"><b>{len(no_action)}</b>need no action ({pct}%)</div>
<div class="card bad"><b>{len(backport)}</b>to backport</div>
<div class="card bad"><b>{len(nofix)}</b>no fix yet</div>
<div class="card rev"><b>{len(review)}</b>to review</div>
</div>
<p><input id="q" placeholder="Filter by CVE, recipe or file" oninput="f(this.value)"></p>
{section("Backport these", backport, "The vulnerable code is compiled and shipped in the image, "
         "and an upstream fix exists.")}
{section("No upstream fix yet", nofix, "The vulnerable code is compiled and shipped, but no fix "
         "was found upstream: mitigate, or follow the issue.")}
{section("Review by hand", review, "The data was not conclusive.")}
{section("No action needed", no_action, "Not compiled, not installed in the image, or the fix "
         "is already applied. The evidence is in each row.", open_=False)}
<h2>Per recipe</h2><table><tr><th>Recipe</th><th>CVEs</th><th>Result</th></tr>{recipe_rows}</table>
<script>
function f(q){{q=q.toLowerCase();document.querySelectorAll('tr').forEach(function(t){{
if(t.querySelector('th'))return;t.style.display=t.textContent.toLowerCase().indexOf(q)<0?'none':'';}});
if(q)document.querySelectorAll('details').forEach(function(d){{d.open=true;}});}}
</script></body></html>
"""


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
               "meson.build", "Makefile.in", "Kconfig", "setup.py",
               "Configure", "build.info", "README", "README.md", "LICENSE",
               "COPYING")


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
    key = re.sub(r"\d+$", "", pn.split("-")[0]).lower()
    for base in (os.path.join(wd, "sources"), wd):
        if not os.path.isdir(base):
            continue
        if os.path.isdir(os.path.join(base, "git")):
            return os.path.join(base, "git")
        dirs = [os.path.join(base, d) for d in sorted(os.listdir(base))
                if d not in OE_DIRS and not d.startswith((".", "deploy-"))
                and os.path.isdir(os.path.join(base, d))]
        cands = [d for d in dirs
                 if any(os.path.exists(os.path.join(d, m)) for m in SRC_MARKERS)]
        named = [d for d in (cands or dirs) if os.path.basename(d).lower().startswith(key)]
        if named or cands:
            return (named or cands)[0]
    return None


def elf_without_debug(wd, compiled):
    """Shipped ELF files that Yocto's debug sources do not cover (built
    without debug info): for those, "not compiled" is not certain."""
    ps = os.path.join(wd, "packages-split") if wd else ""
    if not compiled or not compiled.bins or not os.path.isdir(ps):
        return []
    covered = set()
    for b in compiled.bins.values():
        covered |= b
    missing = []
    for pkg in os.listdir(ps):
        if pkg.endswith(("-dbg", "-src", "-staticdev", "-ptest", "-dev")):
            continue
        base = os.path.join(ps, pkg)
        for root, dirs, names in os.walk(base):
            dirs[:] = [d for d in dirs if d != ".debug"]
            for n in names:
                p = os.path.join(root, n)
                if os.path.islink(p):
                    continue
                try:
                    with open(p, "rb") as f:
                        head = f.read(18)
                except OSError:
                    continue
                if len(head) < 18 or head[:4] != b"\x7fELF":
                    continue
                # e_type: 2 executable, 3 shared object (skip .o files such as crt1.o)
                if int.from_bytes(head[16:18], "little" if head[5] == 1 else "big") not in (2, 3):
                    continue
                rel = "/" + os.path.relpath(p, base)
                if rel not in covered:
                    missing.append(rel)
    return sorted(missing)


def recipe_compiled(wd, src):
    """Kbuild dependency files are complete (headers too), so use them when
    the recipe has them; else the debug sources Yocto recorded."""
    for b in (os.path.join(wd, "build"), src):
        if b and os.path.isdir(b):
            c = compiled_from_kbuild(b, strict=False, objects=True)
            if c:
                c.builddir = b
                return c
    return compiled_from_yocto(wd, strict=False)


def recipe_ship(a, wds, installed):
    """Ship data for [(WORKDIR, PN)]: a recipe and the recipes that package
    its binaries."""
    if installed is None:
        return None
    pkgs, deployed = {}, False
    for wd, pn in wds:
        pkgs.update(recipe_packages(wd, a.tmpdir, pn))
        deployed = deployed or (bool(wd) and any(
            os.listdir(d) for d in glob.glob(os.path.join(wd, "deploy-*"))
            if os.path.isdir(d) and not d.endswith(
                ("-rpms", "-ipks", "-debs", "-source-date-epoch"))))
    if not pkgs:
        return None
    return Ship(pkgs, installed, deployed, os.path.basename(a.manifest))


def ensure_repo(url, cache, fetch):
    name = re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1])
    path = os.path.join(cache, name)
    if os.path.exists(os.path.join(path, "HEAD")) or os.path.isdir(os.path.join(path, ".git")):
        if fetch:
            run(["git", "-C", path, "fetch", "-q", "origin"], check=False)
        return path
    os.makedirs(cache, exist_ok=True)
    print(f"   cloning {url} into {path} (blobless, once) ...", flush=True)
    r = subprocess.run(["git", "clone", "--filter=blob:none", "--no-checkout", url, path])
    return path if r.returncode == 0 else None


def count(res):
    counts = {}
    for r in res:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))


def sbom_purls(path):
    """Recipe name -> pkg:yocto PURLs found in the image SPDX SBOM. OE-core
    writes pkg:yocto/LAYER/BPN@PV for every recipe (SPDX_PACKAGE_URLS)."""
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    found, todo = {}, [data]
    while todo:
        x = todo.pop()
        if isinstance(x, dict):
            todo.extend(x.values())
        elif isinstance(x, list):
            todo.extend(x)
        elif isinstance(x, str) and x.startswith("pkg:yocto/"):
            name = x.split("?", 1)[0].split("#", 1)[0].rsplit("/", 1)[-1].split("@", 1)[0]
            found.setdefault(name, set()).add(x)
    return found


def recipe_purl(purls, pn, version):
    """The recipe's PURL: the one with its version, or the only one."""
    cands = sorted((purls or {}).get(pn, ()))
    for u in cands:
        ver = u.split("?", 1)[0].split("#", 1)[0].rpartition("@")[2]
        if urllib.parse.unquote(ver) == version:
            return u
    return cands[0] if len(cands) == 1 else None


def write_recipe(a, pn, p, res, results, statements, default_cpe):
    for r in res:
        r.pop("_used", None)
    results += res
    lines = cve_status_lines(res)
    if lines:
        with open(os.path.join(a.out, "cve-status", pn + ".inc"), "w") as f:
            f.write("\n".join(lines) + "\n")
    cpes = p.get("cpes") or [default_cpe]
    purl = recipe_purl(a.purls, pn, p.get("version", ""))
    a.products[pn] = (p.get("version", ""), cpes[0], purl)
    statements += openvex(res, cpes, a.author, purl)["statements"]


def kernel_config_pass(bdir, ktree, krepo, compiled, cves, first):
    """AFFECTED kernel CVEs whose fix only changes lines inside #if blocks
    this kernel configuration leaves out."""
    macros = kbuild_macros(bdir, compiled, [ktree])
    if not macros:
        print("   configuration check skipped: no include/generated/autoconf.h in "
              f"{bdir}", flush=True)
        return
    config, n = ConfigCheck(macros), 0
    for c in cves:
        r = first[c]
        header_only = r["verdict"] == "REVIEW" and r["why"].startswith("only headers are used")
        if (r["verdict"] != "AFFECTED" and not header_only) or not r.get("_used"):
            continue
        shas = [x for x in (commit_exists(krepo, s) for s in r.get("fix_refs", [])) if x]
        if not shas:
            continue
        try:
            off = config.off(krepo, [shas], r["_used"],
                             lambda f: os.path.join(ktree, f)
                             if os.path.isfile(os.path.join(ktree, f)) else None)
        except Exception as e:  # keep the verdict, report it
            print(f"   {c}: configuration check failed: {e}", flush=True)
            continue
        if off:
            n += 1
            r.update(verdict="NOT_AFFECTED", config_off=True,
                     why="the fix changes only code this configuration does not build: "
                         f"{off}" + (" (its other files are not compiled)" if header_only else "")
                         + f"; fix {shas[0][:12]}")
            print(f"   {c}  NOT_AFFECTED: {r['why']}", flush=True)
    print(f"   configuration check: {n} CVEs change only code inside #if blocks "
          "this configuration leaves out", flush=True)


def oe_core_layers(tmpdir):
    """OE-core 'meta' layers of the build, from conf/bblayers.conf of the
    build directory (the parent of TMPDIR, $BUILDDIR or the current one)."""
    out = []
    tops = [os.path.dirname(os.path.abspath(tmpdir.rstrip("/"))), os.environ.get("BUILDDIR"),
            os.getcwd()]
    for top in dict.fromkeys(t for t in tops if t):
        try:
            with open(os.path.join(top, "conf", "bblayers.conf"), errors="replace") as f:
                text = f.read().replace("${TOPDIR}", top)
        except OSError:
            continue
        for tok in re.findall(r"[^\s\"'\\]+", text):
            d = os.path.normpath(tok if os.path.isabs(tok) else os.path.join(top, tok))
            if os.path.isfile(os.path.join(d, "recipes-kernel", "linux", "cve-exclusion.inc")):
                out.append(d)
    return list(dict.fromkeys(out))


OE_STATUS_FILES = ("recipes-kernel/linux/cve-exclusion.inc",
                   "conf/distro/include/cve-extra-exclusions.inc")


def oe_core_statuses(layers):
    """{CVE: (status, reason, file)} from the CVE statuses OE-core keeps by
    hand: recipes-kernel/linux/cve-exclusion.inc (linux-yocto includes it,
    vendor kernels usually do not) and the distro opt-in list
    cve-extra-exclusions.inc. Both CVE_STATUS[CVE-x] and status groups."""
    out = {}
    for layer in layers:
        for rel in OE_STATUS_FILES:
            try:
                with open(os.path.join(layer, rel), errors="replace") as f:
                    text = re.sub(r"\\\n\s*", " ", f.read())
            except OSError:
                continue
            found = [(m.group(1), m.group(2)) for m in re.finditer(
                r'^\s*CVE_STATUS\[(CVE-\d+-\d+)\]\s*=\s*"([^"]*)"', text, re.M)]
            groups = {}
            for m in re.finditer(r'^\s*(\w+)\s*\+?=\s*"([^"]*)"', text, re.M):
                ids = re.findall(r"CVE-\d+-\d+", m.group(2))
                if ids:
                    groups.setdefault(m.group(1), []).extend(ids)
            for m in re.finditer(r'^\s*(\w+)\[status\]\s*=\s*"([^"]*)"', text, re.M):
                found += [(c, m.group(2)) for c in groups.get(m.group(1), [])]
            for c, value in found:
                status, _, reason = value.partition(":")
                out.setdefault(c, (status.strip(), " ".join(reason.split()),
                                   os.path.basename(rel)))
    return out


def kernel_curated_pass(a, cves, first, kver):
    """REVIEW kernel CVEs that OE-core has already triaged by hand: a fixed
    version this kernel has is FIXED, a CVE that is not about this code at
    all (cpe-incorrect, not-applicable-platform) is NOT_AFFECTED, anything
    else stays REVIEW with OE-core's assessment added for the reviewer."""
    layers = oe_core_layers(a.tmpdir)
    st = oe_core_statuses(layers)
    if not st:
        print("   OE-core CVE statuses: not found (no conf/bblayers.conf next to TMPDIR)",
              flush=True)
        return
    n = {"FIXED": 0, "NOT_AFFECTED": 0, "REVIEW": 0}
    for c in cves:
        r = first[c]
        if r["verdict"] != "REVIEW" or c not in st:
            continue
        status, reason, src = st[c]
        note = f"OE-core {src}: {status}: {reason}"
        if status == "fixed-version":
            m = re.search(r"(?:[Ff]ix|[Pp]atch)\w*\D{0,20}?(\d+)\.(\d+)(?:\.(\d+))?", reason)
            fixed = tuple(int(x or 0) for x in m.groups()) if m else None
            if fixed and kver and fixed <= tuple(kver):
                first[c] = {"cve": c, "fixes": [], "related": [], "verdict": "FIXED",
                            "method": "record", "fixed_version": True,
                            "why": f"{note}; this kernel is {'.'.join(map(str, kver))}"}
                n["FIXED"] += 1
                continue
        elif status in ("cpe-incorrect", "not-applicable-platform"):
            first[c] = {"cve": c, "fixes": [], "related": [], "verdict": "NOT_AFFECTED",
                        "method": "record", "why": note,
                        "justification": ("component_not_present" if status == "cpe-incorrect"
                                          else "vulnerable_code_not_present")}
            n["NOT_AFFECTED"] += 1
            continue
        r["why"] = f"{r['why']}; {note}"
        n["REVIEW"] += 1
    print(f"   OE-core CVE statuses ({short_list(layers, 1)}): {n['FIXED']} FIXED, "
          f"{n['NOT_AFFECTED']} NOT_AFFECTED, {n['REVIEW']} REVIEW with OE-core's note",
          flush=True)


def scan_kernel(a, p, pn, cves, dbs, repos, results, statements):
    """Kernel: the CVE record names the affected files, and the kbuild
    .o.cmd files list everything compiled, headers included, without
    debug info. A fix commit from the record that is in the kernel source's
    git history means FIXED; with --kernel-backports, so does a fix patch
    that is already applied to the source tree. With --compare, also run
    the fix-commit method on the same CVEs to measure how well it agrees."""
    wd = recipe_workdir(a.tmpdir, pn)
    bdir = a.kernel_build or (os.path.join(wd, "build") if wd else None)
    compiled = (compiled_from_kbuild(bdir, strict=False, objects=True)
                if bdir and os.path.isdir(bdir) else None)
    if not compiled:
        return (pn, len(cves), "skipped: no kernel build with .o.cmd files, add --kernel-build")
    kship = KernelShip(bdir, recipe_packages(wd, a.tmpdir, pn), a.installed,
                       os.path.basename(a.manifest or ""))
    kgit, ktree, hist = None, None, "no git history"
    for cand in ([a.kernel_source] if a.kernel_source else
                 [os.path.realpath(os.path.join(bdir, "source")), bdir]):
        if not ktree and os.path.isfile(os.path.join(cand, "Makefile")) and \
                os.path.isdir(os.path.join(cand, "kernel")):
            ktree = cand
        top = run(["git", "-C", cand, "rev-parse", "--show-toplevel"], check=False).stdout.strip()
        if top and os.path.realpath(top) == os.path.realpath(cand):
            ktree = ktree or cand
            if run(["git", "-C", cand, "rev-parse", "--is-shallow-repository"],
                   check=False).stdout.strip() == "true":
                n = run(["git", "-C", cand, "rev-list", "--count", "HEAD"], check=False).stdout.strip()
                hist = f"{cand} is a shallow clone ({n} commits), history check skipped"
            else:
                kgit = History(cand)
                hist = f"git history: {cand}"
            break
    print(f"== {pn} {p.get('version', '')}: {len(cves)} CVEs, "
          f"{len(compiled.files)} compiled files ({compiled.origin}); {hist}", flush=True)
    print(f"   {len(kship.mod_of)} objects in {len(set(kship.mod_of.values()))} modules"
          + ("" if a.installed is None else
             f"; {sum(1 for n in kship.ko_pkg.values() if n in a.installed)} of "
             f"{len(kship.ko_pkg)} packaged modules are in the image"), flush=True)
    krepo = None
    if a.compare or a.kernel_backports:
        url = repos.get(pn) or repos.get("linux")
        krepo = url if url and os.path.isdir(url) else (
            ensure_repo(url, a.repos_dir, not a.no_fetch) if url else None)
        if not krepo:
            print(f"   kernel repository {url} not available: backport check and "
                  "--compare skipped", flush=True)
        elif a.kernel_backports and not ktree:
            print("   no kernel source tree found: backport check skipped, "
                  "add --kernel-source", flush=True)
    res, agree = [], {}
    first = {c: analyse(c, None, compiled, {}, dbs, None, kernel=True, record_files=True,
                        kgit=kgit, ship=kship) for c in cves}
    if a.kernel_backports and krepo and ktree:
        todo = [c for c in cves if first[c]["verdict"] in ("AFFECTED", "REVIEW")]
        tag = kernel_base_tag(ktree, p.get("version"))
        if tag and commit_exists(krepo, tag):
            ensure_commit_graph(krepo)
            hits = 0
            for c in todo:
                sha = mainline_fixed(krepo, tag, cve_records(c, dbs))
                if sha:
                    hits += 1
                    first[c] = {"cve": c, "fixes": [], "related": [], "verdict": "FIXED",
                                "method": "record", "fixed_version": True,
                                "why": f"fix {sha[:12]} from the CVE record is in mainline "
                                       f"{tag}, which this kernel is based on"}
            todo = [c for c in todo if first[c]["verdict"] != "FIXED"]
            print(f"   {hits} CVEs fixed in mainline before {tag} (the version record is "
                  "wrong for them)", flush=True)
        else:
            print(f"   mainline tag {tag} not in {krepo}: version check skipped", flush=True)
        print(f"   backport check: {len(todo)} CVEs against {ktree} (downloads each fix "
              "once, several at a time; this takes a while)", flush=True)
        done = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=a.jobs) as pool:
            futs = {pool.submit(kernel_patch_fixed, krepo, ktree, cve_records(c, dbs)): c
                    for c in todo}
            for fut in concurrent.futures.as_completed(futs):
                c, done = futs[fut], done + 1
                try:
                    sha = fut.result()
                except Exception as e:
                    sha = None
                    print(f"   {c}: backport check failed: {e}", flush=True)
                if sha:
                    first[c] = {"cve": c, "fixes": [], "related": [], "verdict": "FIXED",
                                "method": "record",
                                "why": f"fix {sha[:12]} from the CVE record is applied in {ktree}"}
                    print(f"   {c}  FIXED: {first[c]['why']}", flush=True)
                if done % 25 == 0 or done == len(todo):
                    print(f"   backport check: {done}/{len(todo)} done", flush=True)
    if not a.no_config and krepo and ktree:
        kernel_config_pass(bdir, ktree, krepo, compiled, cves, first)
    elif not a.no_config:
        print("   configuration check skipped: needs the kernel repository and source "
              "(--kernel-backports)", flush=True)
    # what OE-core has triaged by hand (vendor kernels do not include it)
    kver = kernel_version(ktree, p.get("version"))
    kernel_curated_pass(a, cves, first, kver)
    # where is the fix? a newer stable release of this branch, or mainline only
    newer, later = [], 0
    if kver:
        branch = f"{kver[0]}.{kver[1]}"
        for c in cves:
            r = first[c]
            if r["verdict"] not in ("AFFECTED", "REVIEW"):
                continue
            stable, mainline = kernel_fixed_in(cve_records(c, dbs), kver[0], kver[1])
            if stable and vtuple(stable) <= kver:
                first[c] = {"cve": c, "fixes": [], "related": [], "verdict": "FIXED",
                            "method": "record", "fixed_version": True,
                            "why": f"fixed in {stable} per the CVE record; this kernel is "
                                   f"{'.'.join(map(str, kver))}"}
            elif stable:
                r["fixed_in"] = stable
                r["why"] += f"; fixed in {stable}"
                if r["verdict"] == "AFFECTED":
                    newer.append(stable)
            elif mainline:
                r["fixed_in"] = mainline
                r["why"] += f"; fixed in mainline {mainline}, not in {branch}.y yet"
                later += r["verdict"] == "AFFECTED"
        affected = sum(1 for c in cves if first[c]["verdict"] == "AFFECTED")
        top = f" (all by {max(newer, key=vtuple)}: update {pn})" if newer else ""
        print(f"   AFFECTED by where the fix is: {len(newer)} in a newer {branch}.y release{top}, "
              f"{later} only in a later mainline release, {affected - len(newer) - later} "
              "with no fixed version in the record", flush=True)
    for c in cves:
        r = first[c]
        if a.compare and krepo and r.get("method") == "record" and r["verdict"] != "FIXED":
            try:
                r2 = analyse(c, krepo, compiled, {}, dbs, None, kernel=True)
            except Exception as e:
                r2 = {"verdict": "REVIEW", "why": f"error: {e}"}
            r["fix_commit_verdict"] = r2["verdict"]
            k = (r["verdict"], r2["verdict"])
            agree[k] = agree.get(k, 0) + 1
        r["package"] = pn
        res.append(r)
    write_recipe(a, pn, p, res, results, statements,
                 "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*")
    if agree:
        lines = ["record files vs fix commit (same CVEs):"]
        lines += [f"  record {k[0]:<13} fix-commit {k[1]:<13} {v}"
                  for k, v in sorted(agree.items())]
        with open(os.path.join(a.out, "compare-" + pn + ".txt"), "w") as f:
            f.write("\n".join(lines) + "\n")
        print("\n".join(lines))
    extra = (f" (AFFECTED: {len(newer)} fixed in a newer {branch}.y, {later} only in mainline)"
             if kver else "")
    return (pn, len(cves), count(res) + extra)


def scan_main(argv):
    ap = argparse.ArgumentParser(
        prog="cvereach.py scan",
        description="Check every Unpatched CVE of an image report from sbom-cve-check")
    ap.add_argument("--report", required=True,
                    help="the image .sbom-cve-check.yocto.json report")
    ap.add_argument("--tmpdir", required=True, help="the build TMPDIR")
    ap.add_argument("--manifest", help="the image .manifest (default: next to --report); "
                    "'none' to not check what the image installs")
    ap.add_argument("--sbom", help="the image .spdx.json SBOM, for the recipe PURLs in the "
                    "OpenVEX output (default: next to --report; 'none' for CPEs only)")
    ap.add_argument("--repos-dir", default=os.path.expanduser("~/.cache/cvereach/repos"),
                    help="where upstream repositories are cloned")
    ap.add_argument("--repo", action="append", default=[],
                    help="NAME=URL_OR_PATH, add or override a recipe's upstream repository")
    ap.add_argument("--package", action="append", default=[], help="only these recipes")
    ap.add_argument("--include-kernel", action="store_true",
                    help="also check linux-* recipes (files named in the CVE records)")
    ap.add_argument("--kernel-build", help="kernel build directory with .o.cmd files "
                    "(default: WORKDIR/build)")
    ap.add_argument("--kernel-source", help="kernel source git tree, for the backport "
                    "check (default: the build directory's 'source' link)")
    ap.add_argument("--kernel-backports", action="store_true",
                    help="kernel: mark a CVE FIXED when the fix patch from its record is already "
                    "applied to the kernel source (needs a kernel repository: clones "
                    "torvalds/linux unless --repo linux=PATH)")
    ap.add_argument("--jobs", type=int, default=8,
                    help="parallel downloads for --kernel-backports (default 8)")
    ap.add_argument("--compare", action="store_true",
                    help="kernel: also run the fix-commit method and compare "
                    "(clones torvalds/linux unless --repo linux=PATH)")
    ap.add_argument("--no-fetch", action="store_true", help="do not update the repositories")
    ap.add_argument("--no-config", action="store_true",
                    help="do not check whether the lines a fix changes are inside #if blocks "
                    "this build's configuration leaves out")
    ap.add_argument("--out", default="cvereach-out", help="output directory")
    ap.add_argument("--author", default="cvereach", help="author for OpenVEX and CSAF")
    ap.add_argument("--publisher-url", default="urn:cvereach:publisher",
                    help="CSAF publisher namespace, e.g. your company or GitHub URL")
    a = ap.parse_args(argv)

    dbroot = os.path.join(a.tmpdir, "deploy", "sbom-cve-check", "databases")
    dbs = {k: os.path.join(dbroot, d) for k, d in (("cvelist", "cvelist"), ("nvd", "nvd-fkie"))
           if os.path.isdir(os.path.join(dbroot, d))}
    print(f"cvereach {VERSION}")
    print("CVE records: " + (", ".join(f"{k} ({v})" for k, v in dbs.items())
                             or "no local databases, fetching cvelistV5 from GitHub"))
    if not a.manifest:
        guess = re.sub(r"\.sbom-cve-check\.yocto\.json$", ".manifest", a.report)
        a.manifest = guess if guess != a.report and os.path.exists(guess) else None
    elif a.manifest == "none":
        a.manifest = None
    installed = read_manifest(a.manifest) if a.manifest else None
    a.installed = installed
    print("Image: " + (f"{a.manifest} ({len(installed)} packages)" if installed is not None
                       else "no manifest, not checking what the image installs"))
    repos = dict(REPOS)
    for item in a.repo:
        k, _, v = item.partition("=")
        v = os.path.expanduser(v)
        if not os.path.isdir(v) and not re.match(r"^(https?|git|ssh|file)://|^[^/\s]+@[^:\s]+:", v):
            sys.exit(f"error: --repo {k}={v}: not a directory or a git URL")
        repos[k] = v
    with open(a.report) as f:
        rep = json.load(f)
    a.products = {}
    sbom = a.sbom or re.sub(r"\.sbom-cve-check\.yocto\.json$", ".spdx.json", a.report)
    a.purls = {} if sbom == "none" or sbom == a.report else sbom_purls(sbom)
    print(f"recipe PURLs: {len(a.purls)} from {sbom}" if a.purls else
          "recipe PURLs: none (no SPDX SBOM next to the report), OpenVEX uses CPEs only",
          flush=True)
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
        default_cpe = f"cpe:2.3:a:*:{pn}:{p.get('version', '*')}:*:*:*:*:*:*:*"
        wd = recipe_workdir(a.tmpdir, pn)
        extra = [(recipe_workdir(a.tmpdir, x), x) for x in EXTRA_RECIPES.get(pn, ())]
        extra = [(w, x) for w, x in extra if w]
        ship = recipe_ship(a, [(wd, pn)] + extra, installed)
        print(f"== {pn} {p.get('version', '')}: {len(cves)} CVEs", flush=True)
        if ship is not None and not ship.any_in_image():
            res = [analyse(c, None, None, {}, dbs, None, ship=ship) for c in cves]
            for r in res:
                r["package"] = pn
            print(f"   no package of {pn} is installed in the image: "
                  f"{len(cves)} CVEs NOT_AFFECTED", flush=True)
            write_recipe(a, pn, p, res, results, statements, default_cpe)
            rows.append((pn, len(cves), count(res) + " (not installed)"))
            continue
        url = repos.get(pn)
        if not url:
            rows.append((pn, len(cves), "skipped: no upstream repository, add --repo"))
            continue
        local = os.path.isdir(url)
        repo = url if local else ensure_repo(url, a.repos_dir, not a.no_fetch)
        srcdir = recipe_source(wd, pn) if wd else None
        compiled = recipe_compiled(wd, srcdir) if wd else None
        for w, _x in extra:
            c = compiled_from_yocto(w, strict=False)
            if compiled and c:
                compiled = compiled.merge(c)
        if not repo or not compiled:
            why = "clone failed" if not repo else "no compiled-file data in WORKDIR"
            rows.append((pn, len(cves), "skipped: " + why))
            continue
        print(f"   {len(compiled.files)} compiled files ({compiled.origin}); "
              f"source: {srcdir or 'not found, no backport check'}"
              + ("" if ship is None else f"; {len(ship.pkgs)} packages"), flush=True)
        if compiled and compiled.bins and not compiled.complete_headers:
            compiled.uncovered = sorted(set(elf_without_debug(wd, compiled)).union(
                *[elf_without_debug(w, compiled) for w, _x in extra]))
            if compiled.uncovered:
                print(f"   note: {len(compiled.uncovered)} shipped binaries have no debug info "
                      f"({short_list(compiled.uncovered, 2)})", flush=True)
        src = Source(srcdir) if srcdir else None
        config = None
        if not a.no_config and src:
            bdir = getattr(compiled, "builddir", None)
            macros = (kbuild_macros(bdir, compiled, [srcdir]) if bdir
                      else header_macros(wd, os.path.join(wd, "build"), srcdir))
            if macros:
                config = ConfigCheck(macros)
                print(f"   configuration: {short_list([os.path.relpath(h, wd) for h in macros.headers], 2)}",
                      flush=True)
        if pn.startswith("u-boot") and "tools" not in pn and getattr(compiled, "builddir", None):
            # objects under tools/ and scripts/ are host programs, not the boot loader
            ship = KernelShip(compiled.builddir, {}, installed, "", image="boot loader image")
        res = []
        for c in cves:
            try:
                r = analyse(c, repo, compiled, {}, dbs, srcdir, ship=ship,
                            repo_url=None if local else url, src=src, config=config)
            except Exception as e:  # keep going, report it
                r = {"cve": c, "fixes": [], "related": [], "verdict": "REVIEW",
                     "why": f"error: {type(e).__name__}: {e}"}
            r["package"] = pn
            res.append(r)
            print(f"   {c}  {r['verdict']}: {r['why']}", flush=True)
        write_recipe(a, pn, p, res, results, statements, default_cpe)
        rows.append((pn, len(cves), count(res)))

    doc = openvex([], "", a.author)
    doc["statements"] = statements
    with open(os.path.join(a.out, "openvex.json"), "w") as f:
        json.dump(doc, f, indent=2)
    with open(os.path.join(a.out, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    width = max([len(r[0]) for r in rows] + [7])
    table = [f"{'recipe'.ljust(width)}  CVEs  result", "-" * (width + 40)]
    table += [f"{r[0].ljust(width)}  {str(r[1]).rjust(4)}  {r[2]}" for r in rows]
    total = {}
    for r in results:
        total[r["verdict"]] = total.get(r["verdict"], 0) + 1
    table += ["-" * (width + 40),
              f"{'total'.ljust(width)}  {str(len(results)).rjust(4)}  {count(results)}"]
    if results:
        done = sum(1 for r in results if r["verdict"] in ("NOT_AFFECTED", "FIXED"))
        table.append(f"\n{done} of {len(results)} CVEs ({100 * done // len(results)}%) "
                     "need no action: not affected or already fixed")
    with open(os.path.join(a.out, "summary.txt"), "w") as f:
        f.write("\n".join(table) + "\n")
    image = re.sub(r"\.sbom-cve-check\.yocto\.json$", "", os.path.basename(a.report))
    outputs = {
        "cve-report.yocto.json": yocto_report(rep, results),
        "csaf-vex.json": csaf_vex(results, a.products, a.author, a.publisher_url),
        "cyclonedx-vex.json": cyclonedx_vex(results, a.products),
    }
    for name, data in outputs.items():
        with open(os.path.join(a.out, name), "w") as f:
            json.dump(data, f, indent=2)
    with open(os.path.join(a.out, "report.html"), "w") as f:
        f.write(html_report(results, rows, report_issues(rep), image))
    print("\n" + "\n".join(table))
    print(f"\nwritten to {a.out}/: report.html, summary.txt, results.json, openvex.json, "
          "csaf-vex.json, cyclonedx-vex.json, cve-report.yocto.json, cve-status/*.inc")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "scan":
        return scan_main(sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cves", nargs="*", help="CVE IDs")
    ap.add_argument("--version", action="version", version="cvereach " + VERSION)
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
    src = Source(a.source) if a.source else None
    results = [analyse(c, a.repo, compiled, overrides, dbs, a.source, src=src)
               for c in sorted(set(cves))]
    for r in results:
        print(f"{r['cve']}  {r['verdict']}")
        for f in r["fixes"]:
            print(f"    fix {f['sha']} \"{f['subject']}\" ({f['found']})")
        for f in r["related"]:
            print(f"    related {f['sha']} \"{f['subject']}\" ({f['found']})")
        print(f"    {r['why']}\n")
    print("summary: " + count(results))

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
