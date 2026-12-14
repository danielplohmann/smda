"""Rebuild the truth corpus: fetch third-party sources, build the 30 binaries, write fixtures and truth.json.

usage: python rebuild.py [--out DIR] [--work DIR] [--only REGEX] [-j N]

--out    where the *_xored fixtures and truth.json go (default: the directory above this one)
--work   scratch directory for downloads, sources and build trees (default: ./work next to this file)
--only   rebuild only the fixtures whose name matches REGEX; other truth.json entries are kept

The `known` lists of an existing truth.json are kept as they are; `tests/testTruthCorpus.py --update`
rewrites them. Toolchains: see README.md. Needs llvm-dwarfdump and llvm-pdbutil on PATH or in LLVM_BIN.

The two UPX fixtures need a dump taken under emulation, which this script does not run: it writes
<work>/packed/<name>.exe and expects <work>/dump/<name>.dump (see README.md). Without the dump they are skipped.
"""

import argparse
import concurrent.futures as cf
import functools
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LLVM_BIN = os.environ.get("LLVM_BIN", "/usr/lib/llvm-18/bin")
ENV = dict(os.environ, PATH=os.pathsep.join([LLVM_BIN, os.environ["PATH"], str(Path.home() / ".cargo" / "bin")]))

SOURCES = {
    "zlib-1.3.1": (
        "https://zlib.net/fossils/zlib-1.3.1.tar.gz",
        "9a93b2b7dfdac77ceba5a558a580e74667dd6fede4585b91eefb60f03b72df23",
    ),
    "lua-5.4.7": (
        "https://www.lua.org/ftp/lua-5.4.7.tar.gz",
        "9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30",
    ),
    "lz4-1.10.0": (
        "https://github.com/lz4/lz4/releases/download/v1.10.0/lz4-1.10.0.tar.gz",
        "537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b",
    ),
}
SWIFT = (
    "https://download.swift.org/swift-6.4.3-release/ubuntu2404/swift-6.4.3-RELEASE/swift-6.4.3-RELEASE-ubuntu24.04.tar.gz",
    "9456e95bcbf73849dde44c90e94c6e4f747f72b35f70891eb7ea8562a2aea202",
)

# fixtures, in truth.json order. A name ending in _upx is the stripped build of the name without it,
# UPX-packed and dumped at its original entry point.
FIXTURES = [
    "cxx_elf_x64_clang_Os",
    "cxx_elf_x64_gcc_O2",
    "zlib_elf_x64_gcc_O2",
    "lua_elf_x64_clang_O2_cet",
    "rust_elf_x64_rustc_O",
    "swift_elf_x64_swiftc_O",
    "dlang_elf_x64_gdc_O2",
    "fortran_elf_x64_gfortran_O2",
    "cxx_elf_x86_gcc_O2",
    "zlib_elf_x86_clang_O2",
    "cxx_elf_aarch64_clang_O2",
    "zlib_elf_aarch64_gcc_O2",
    "cxx_elf_arm_gcc_O2",
    "zlib_elf_arm_gcc_O2",
    "cxx_elf_thumb_gcc_Os",
    "zlib_elf_thumb_clang_O2",
    "lz4bare_elf_thumb1_clang_Os",
    "cxx_pe_x64_mingw_O2",
    "zlib_pe_x64_clang_O2_hotpatch",
    "mszlib_pe_x64_clangcl_O2_gs",
    "mscxx_pe_x64_clangcl_O2",
    "mseh_pe_x64_clangcl_O2",
    "zlib_pe_x64_mingw_O2_upx",
    "cxx_pe_x86_mingw_O2",
    "zlib_pe_x86_clang_O2_hotpatch",
    "mszlib_pe_x86_clangcl_O2_hotpatch",
    "mslz4_pe_x86_clangcl_O1",
    "mscxx_pe_x86_clangcl_O2",
    "mseh_pe_x86_clangcl_O2",
    "cxx_pe_x86_mingw_O2_upx",
]

# gcc/clang builds of cxx, zlib and lua: name -> (compiler, flags, strip). Language and format follow from the name.
ARM = "arm-linux-gnueabihf-"
AA64 = "aarch64-linux-gnu-"
MW = "x86_64-w64-mingw32-"
C_BUILDS = {
    "cxx_elf_x64_clang_Os": ("clang", ["-Os"], "strip"),
    "cxx_elf_x64_gcc_O2": ("gcc", ["-O2"], "strip"),
    "zlib_elf_x64_gcc_O2": ("gcc", ["-O2"], "strip"),
    "lua_elf_x64_clang_O2_cet": ("clang", ["-O2", "-fcf-protection=full"], "strip"),
    "cxx_elf_x86_gcc_O2": ("gcc", ["-m32", "-O2"], "strip"),
    "zlib_elf_x86_clang_O2": ("clang", ["-m32", "-O2"], "strip"),
    "cxx_elf_aarch64_clang_O2": ("clang", ["--target=aarch64-linux-gnu", "-fuse-ld=lld", "-O2"], AA64 + "strip"),
    "zlib_elf_aarch64_gcc_O2": (AA64 + "gcc", ["-O2"], AA64 + "strip"),
    "cxx_elf_arm_gcc_O2": (ARM + "gcc", ["-marm", "-O2"], ARM + "strip"),
    "zlib_elf_arm_gcc_O2": (ARM + "gcc", ["-marm", "-O2"], ARM + "strip"),
    "cxx_elf_thumb_gcc_Os": (ARM + "gcc", ["-mthumb", "-Os"], ARM + "strip"),
    "zlib_elf_thumb_clang_O2": (
        "clang",
        ["--target=armv7a-linux-gnueabihf", "-mthumb", "-fuse-ld=lld", "-O2"],
        ARM + "strip",
    ),
    "cxx_pe_x64_mingw_O2": ("x86_64-w64-mingw32-gcc", ["-O2"], MW + "strip"),
    "zlib_pe_x64_mingw_O2": ("x86_64-w64-mingw32-gcc", ["-O2"], MW + "strip"),  # base of the UPX fixture
    "cxx_pe_x86_mingw_O2": ("i686-w64-mingw32-gcc", ["-O2"], MW + "strip"),
    "zlib_pe_x64_clang_O2_hotpatch": (
        "clang",
        ["--target=x86_64-w64-mingw32", "-fuse-ld=lld", "-O2", "-fms-hotpatch"],
        MW + "strip",
    ),
    "zlib_pe_x86_clang_O2_hotpatch": (
        "clang",
        ["--target=i686-w64-mingw32", "-fuse-ld=lld", "-O2", "-fms-hotpatch"],
        MW + "strip",
    ),
}
# Panic-location strings embed the source path and their length shifts .text, so the path is remapped to a
# fixed one of the length the committed fixture was built with.
RUST_SRC_DIR = "/usr/src/corpus-rebuild/rs/own"
ZLIB_C = (
    "adler32 compress crc32 deflate gzclose gzlib gzread gzwrite infback inffast inflate inftrees trees uncompr zutil"
)
MS_VARIANTS = {
    "O1": ["/O1", "/GS-"],
    "O2": ["/O2", "/GS-"],
    "O2_gs": ["/O2", "/GS"],
    "O2_hotpatch": ["/O2", "/GS-", "/hotpatch", "/Gy"],
}


def run(argv, cwd=None):
    p = subprocess.run(argv, cwd=cwd, env=ENV, capture_output=True, text=True)
    if p.returncode:
        sys.exit("failed: " + " ".join(map(str, argv)) + "\n" + p.stdout[-2000:] + p.stderr[-2000:])
    return p.stdout + p.stderr


def tool_version(tool):
    """First line of `tool --version` up to the parenthesis, as it appears in truth.json `build`."""
    return run([tool, "--version"]).splitlines()[0].split("(")[0].strip()


def fetch(url, sha, dest):
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        print("fetch", url, flush=True)
        with urllib.request.urlopen(url) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f)
    h = hashlib.sha256()
    with open(dest, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != sha:
        sys.exit(f"sha256 mismatch for {dest}: {h.hexdigest()}")


def untar(tgz, dest, strip=0):
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tgz) as t:
        members = t.getmembers()
        for m in members:
            parts = Path(m.name).parts[strip:]
            m.name = str(Path(*parts)) if parts else "."
        t.extractall(dest, members=members, **({"filter": "data"} if hasattr(tarfile, "data_filter") else {}))


def prepare_sources(work):
    src = work / "src"
    for name, (url, sha) in SOURCES.items():
        if not (src / name).exists():
            tgz = work / "dl" / Path(url).name
            fetch(url, sha, tgz)
            untar(tgz, src)
    return src


def find_swiftc(work):
    swiftc = shutil.which("swiftc", path=ENV["PATH"]) or str(work / "swift" / "usr" / "bin" / "swiftc")
    if not Path(swiftc).exists():
        tgz = work / "dl" / Path(SWIFT[0]).name
        fetch(*SWIFT, tgz)
        untar(tgz, work / "swift", strip=1)
    return swiftc


# ---------------------------------------------------------------- build jobs
# A job is a dict: steps (argv lists, run in order), out (built file), strip (tool or None), pdb (path or None),
# compiler (tool for the version), flags (display), arch (arm/thumb/thumb1 get the ARM fields).


def job(**kw):
    kw.setdefault("pdb", None)
    return kw


def make_jobs(src, work, want):
    own, lang, bm, ms = (HERE / d for d in ("own", "lang", "baremetal", "msvc"))
    zl, lua, lz = src / "zlib-1.3.1", src / "lua-5.4.7" / "src", src / "lz4-1.10.0"
    jobs = {}

    def wd(name):
        d = work / "build" / name
        d.mkdir(parents=True, exist_ok=True)
        return d

    for name, (cc, flags, strip) in C_BUILDS.items():
        prog, fmt, arch = name.split("_")[:3]
        d = wd(name)
        out = d / ("prog.exe" if fmt == "pe" else "prog")
        inc, extra, srcs, tail = [], [], [], []
        if prog == "cxx":
            cc = cc.replace("gcc", "g++").replace("clang", "clang++")
            srcs = [own / "cxxprog.cpp"]
        elif prog == "zlib":
            inc = [f"-I{zl}"]
            srcs = [zl / f"{n}.c" for n in ZLIB_C.split()] + [zl / "test" / "minigzip.c"]
            if fmt == "elf":
                extra = ["-DHAVE_UNISTD_H", "-D_LARGEFILE64_SOURCE=1"]
        else:
            inc = [f"-I{lua}"]
            srcs = sorted(p for p in lua.glob("*.c") if p.name != "luac.c")
            extra, tail = ["-DLUA_USE_POSIX"], ["-lm"]
        if fmt == "elf" and arch == "x86":
            extra += ["-idirafter", "/usr/include/x86_64-linux-gnu"]  # asm/errno.h for -m32
        argv = [cc, *flags, "-g", "-w", *inc, *extra, *map(str, srcs), "-o", str(out), *tail]
        jobs[name] = job(steps=[argv], out=out, strip=strip, compiler=cc, flags=" ".join(flags), arch=arch)

    # bare-metal Thumb-1 lz4
    name = "lz4bare_elf_thumb1_clang_Os"
    d = wd(name)
    base = ["clang", "--target=thumbv6m-none-eabi", "-mcpu=cortex-m0", "-Os", "-g", "-w"]
    cflags = base + ["-ffreestanding", "-fno-builtin", f"-I{bm}/include", f"-I{lz}/lib"]
    cs = [lz / "lib" / "lz4.c", bm / "main.c", bm / "stub.c"]
    objs = [d / (c.name + ".o") for c in cs]
    steps = [[*cflags, "-c", str(c), "-o", str(o)] for c, o in zip(cs, objs, strict=True)]
    steps.append(["ld.lld", "-nostdlib", "--entry=main", "-o", str(d / "prog"), *map(str, objs)])
    jobs[name] = job(
        steps=steps,
        out=d / "prog",
        strip="llvm-strip",
        compiler="clang",
        flags=" ".join(base[1:]) + " ; ld.lld -nostdlib --entry=main",
        arch="thumb1",
    )

    # other languages
    name = "rust_elf_x64_rustc_O"
    out = wd(name) / "prog"
    rflags = [
        "--edition",
        "2021",
        "--target",
        "x86_64-unknown-linux-gnu",
        "-O",
        "-C",
        "debuginfo=2",
        "-C",
        "strip=none",
    ]
    jobs[name] = job(
        steps=[
            ["rustc", *rflags, f"--remap-path-prefix={own}={RUST_SRC_DIR}", str(own / "rustprog.rs"), "-o", str(out)]
        ],
        out=out,
        strip="strip",
        compiler="rustc",
        flags=" ".join(rflags),
        arch="x64",
    )
    name = "swift_elf_x64_swiftc_O"
    out = wd(name) / "prog"
    swiftc = find_swiftc(work) if name in want else "swiftc"
    jobs[name] = job(
        steps=[[swiftc, "-g", "-O", str(lang / "prog.swift"), "-o", str(out)]],
        out=out,
        strip="llvm-strip",
        compiler=swiftc,
        flags="-g -O",
        arch="x64",
    )
    name = "dlang_elf_x64_gdc_O2"
    out = wd(name) / "prog"
    jobs[name] = job(
        steps=[["gdc", "-g", "-O2", str(lang / "prog.d"), "-o", str(out)]],
        out=out,
        strip="llvm-strip",
        compiler="gdc",
        flags="-g -O2",
        arch="x64",
    )
    name = "fortran_elf_x64_gfortran_O2"
    d = wd(name)
    jobs[name] = job(
        steps=[["gfortran", "-g", "-O2", f"-J{d}", str(lang / "prog.f90"), "-o", str(d / "prog")]],
        out=d / "prog",
        strip="llvm-strip",
        compiler="gfortran",
        flags="-g -O2",
        arch="x64",
    )

    # clang-cl + lld-link against the stub runtime in msvc/crt.c; no strip step, the PDB is not shipped
    mssrc = {
        "mseh": [ms / "sehprog.c"],
        "mscxx": [ms / "cxxprog.cpp"],
        "mslz4": [lz / "lib" / f for f in ("lz4.c", "lz4hc.c", "lz4frame.c", "xxhash.c")] + [ms / "lz4main.c"],
        "mszlib": [zl / f"{n}.c" for n in ZLIB_C.split() if not n.startswith("gz")] + [ms / "zmain.c"],
    }
    msinc = {"mslz4": [lz / "lib"], "mszlib": [zl]}
    for name in FIXTURES:
        m = re.fullmatch(r"(ms\w+?)_pe_(x86|x64)_clangcl_(\w+)", name)
        if not m:
            continue
        prog, arch, var = m.groups()
        d = wd(name)
        tgt = {"x86": "i686", "x64": "x86_64"}[arch] + "-pc-windows-msvc"
        flags = MS_VARIANTS[var]
        cflags = [f"--target={tgt}", "/Z7", "/EHsc", "/W0", "/DNDEBUG", f"/I{ms / 'include'}", *flags]
        cflags += [f"/I{i}" for i in msinc.get(prog, [])]
        objs, steps = [], []
        for c in [ms / "crt.c", *mssrc[prog]]:
            o = d / (c.name + ".obj")
            steps.append(["clang-cl", *cflags, "/c", str(c), f"/Fo{o}"])
            objs.append(str(o))
        link = ["lld-link", "/nologo", "/nodefaultlib", "/entry:mainCRTStartup", "/subsystem:console", "/debug"]
        link += ["/opt:ref", "/opt:icf", f"/pdb:{d / 'prog.pdb'}", f"/out:{d / 'prog.exe'}"]
        if "/hotpatch" in flags:
            link.append("/functionpadmin")
        steps.append(link + objs)
        jobs[name] = job(
            steps=steps,
            out=d / "prog.exe",
            strip=None,
            pdb=d / "prog.pdb",
            compiler="clang-cl",
            flags=" ".join(flags),
            arch=arch,
        )
    return jobs


# ---------------------------------------------------------------- truth extraction
# Truth from an unstripped build: DWARF subprograms (llvm-dwarfdump), ELF FUNC symbols, PE COFF function
# symbols, PDB procedures (llvm-pdbutil) and x64 .pdata. Functions split into ranges keep all of them;
# the extra ranges' starts are listed as fragments.

_RANGE_RE = re.compile(r"\[0x([0-9a-f]+), 0x([0-9a-f]+)\)")
_ATTR_RE = re.compile(r"^\s*(DW_AT_\w+)\s+\((.*)$")
_PROC_RE = re.compile(
    r"S_[GL]PROC32\w* \[size = \d+\] `([^`]*)`\s*\n\s*parent = \d+, end = \d+, addr = (\d+):(\d+), code size = (\d+)"
)
_PUB_RE = re.compile(r"S_PUB32 \[size = \d+\] `([^`]*)`\s*\n\s*flags = ([^,]*), addr = (\d+):(\d+)")


def _dwarf(path):
    out = run(["llvm-dwarfdump", "--debug-info", str(path)])
    dies, cur, last = [], None, None
    for line in out.splitlines():
        if "DW_TAG_" in line:
            cur = {"tag": line.split("DW_TAG_", 1)[1].split()[0], "attrs": {}, "ranges": []}
            dies.append(cur)
            last = None
            continue
        if cur is None:
            continue
        m = _ATTR_RE.match(line)
        if m:
            last = m.group(1)
            cur["attrs"][last] = m.group(2)
            if last == "DW_AT_ranges":
                cur["ranges"] += [(int(a, 16), int(b, 16)) for a, b in _RANGE_RE.findall(m.group(2))]
        elif last == "DW_AT_ranges":
            cur["ranges"] += [(int(a, 16), int(b, 16)) for a, b in _RANGE_RE.findall(line)]
    funcs = []
    for die in dies:
        if die["tag"] != "subprogram":
            continue
        a = die["attrs"]
        ranges = [r for r in die["ranges"] if r[1] > r[0]]
        entry = None
        if "DW_AT_low_pc" in a and "DW_AT_high_pc" in a:
            lo = int(re.match(r"0x([0-9a-f]+)", a["DW_AT_low_pc"]).group(1), 16)
            hi = int(re.match(r"0x([0-9a-f]+)", a["DW_AT_high_pc"]).group(1), 16)
            if hi < lo:  # offset form printed raw
                hi = lo + hi
            if hi > lo:
                ranges = [(lo, hi)]
                entry = lo
        elif "DW_AT_entry_pc" in a:
            m = re.match(r"0x([0-9a-f]+)", a["DW_AT_entry_pc"])
            entry = int(m.group(1), 16) if m else None
        if not ranges or (ranges[0][0] == 0 and "DW_AT_low_pc" in a and ranges == [(0, 0)]):
            continue
        if all(lo == 0 for lo, _ in ranges):
            continue  # discarded by the linker, left at 0
        name = re.search(r'"([^"]*)"', a.get("DW_AT_name", "") or a.get("DW_AT_abstract_origin", "") or "")
        funcs.append({"name": name.group(1) if name else None, "ranges": ranges, "entry": entry})
    return funcs


class Elf:
    def __init__(self, data):
        self.data = data
        self.is64 = data[4] == 2
        self.machine = struct.unpack_from("<H", data, 0x12)[0]
        if self.is64:
            shoff = struct.unpack_from("<Q", data, 0x28)[0]
            shentsize, shnum, shstr = struct.unpack_from("<HHH", data, 0x3A)
            fmt = "<IIQQQQI"
        else:
            shoff = struct.unpack_from("<I", data, 0x20)[0]
            shentsize, shnum, shstr = struct.unpack_from("<HHH", data, 0x2E)
            fmt = "<IIIIIII"
        # (name, type, flags, addr, offset, size, link)
        self.sections = [list(struct.unpack_from(fmt, data, shoff + i * shentsize)) for i in range(shnum)]
        names = self.sections[shstr][4]
        for s in self.sections:
            s[0] = data[names + s[0] : data.index(b"\0", names + s[0])].decode()

    def symbols(self, kinds=(2, 11)):
        """(name, value, size, type, shndx) for .symtab and .dynsym entries, in that order."""
        d = self.data
        for want in kinds:
            for _, typ, _, _, off, size, link in self.sections:
                if typ != want:
                    continue
                stroff = self.sections[link][4]
                step = 24 if self.is64 else 16
                for i in range(0, size, step):
                    if self.is64:
                        nm, info, _o, shndx, value, sz = struct.unpack_from("<IBBHQQ", d, off + i)
                    else:
                        nm, value, sz, info, _o, shndx = struct.unpack_from("<IIIBBH", d, off + i)
                    end = d.index(b"\0", stroff + nm)
                    yield d[stroff + nm : end].decode(errors="replace"), value, sz, info & 15, shndx


class Pe:
    def __init__(self, data):
        self.data = data
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        self.machine, nsec, _t, self.symptr, self.nsyms, optsize, _c = struct.unpack_from("<HHIIIHH", data, pe + 4)
        opt = pe + 24
        plus = struct.unpack_from("<H", data, opt)[0] == 0x20B
        self.base = struct.unpack_from("<Q", data, opt + 24)[0] if plus else struct.unpack_from("<I", data, opt + 28)[0]
        self.exc = struct.unpack_from("<II", data, opt + (112 if plus else 96) + 3 * 8)
        self.sections = []  # (name, vsize, va, rawsize, rawptr, characteristics)
        for i in range(nsec):
            nm, vs, va, rs, rp = struct.unpack_from("<8sIIII", data, opt + optsize + i * 40)
            ch = struct.unpack_from("<I", data, opt + optsize + i * 40 + 36)[0]
            self.sections.append((nm.rstrip(b"\0").decode(errors="replace"), vs, va, rs, rp, ch))

    def read_rva(self, rva, n):
        for _, vs, va, rs, rp, _ in self.sections:
            if va <= rva < va + max(vs, rs):
                return self.data[rp + rva - va : rp + min(rva - va + n, rs)]
        return b""

    def symbols(self):
        """(name, value, section (1-based), type, storage class) for COFF symbols, aux records skipped."""
        d = self.data
        if not self.symptr:
            return
        strtab = self.symptr + 18 * self.nsyms
        i = 0
        while i < self.nsyms:
            at = self.symptr + 18 * i
            raw, value, sec, typ, cls, naux = struct.unpack_from("<8sIhHBB", d, at)
            if raw[:4] == b"\0\0\0\0":
                off = strtab + struct.unpack_from("<I", raw, 4)[0]
                name = d[off : d.index(b"\0", off)].decode(errors="replace")
            else:
                name = raw.rstrip(b"\0").decode(errors="replace")
            yield name, value, sec, typ, cls
            i += 1 + naux


def _pdata_x64(pe):
    """(start, end, chained_parent_or_None) for every x64 RUNTIME_FUNCTION."""
    rva, size = pe.exc
    res = []
    if not rva or not size:
        return res
    raw = pe.read_rva(rva, size)
    for off in range(0, len(raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", raw, off)
        if not b:
            continue
        parent = None
        if not (u & 1):
            hdr = pe.read_rva(u, 4)
            if len(hdr) == 4 and (hdr[0] >> 3) & 4:  # UNW_FLAG_CHAININFO
                ch = 4 + ((hdr[2] + 1) & ~1) * 2
                cf = pe.read_rva(u + ch, 12)
                if len(cf) == 12:
                    parent = struct.unpack_from("<I", cf, 0)[0] + pe.base
        res.append((b + pe.base, e + pe.base, parent))
    return res


def _pdb(pdb_path, pe):
    """address -> (end or None, name) from a PDB: procedures with sizes, then function publics."""
    secs = [s[2] for s in pe.sections]
    res = {}
    out = run(["llvm-pdbutil", "dump", "--symbols", "--publics", str(pdb_path)])
    for name, sec, off, size in _PROC_RE.findall(out):
        sec, off, size = int(sec), int(off), int(size)
        if 0 < sec <= len(secs):
            a = pe.base + secs[sec - 1] + off
            res[a] = (a + size if size else None, name)
    procs = sorted((a, e) for a, (e, _n) in res.items() if e)
    execs = [bool(s[5] & 0x20000000) for s in pe.sections]
    for name, flags, sec, off in _PUB_RE.findall(out):
        sec, off = int(sec), int(off)
        if not 0 < sec <= len(secs):
            continue
        a = pe.base + secs[sec - 1] + off
        if "function" not in flags and (not execs[sec - 1] or any(lo <= a < hi for lo, hi in procs)):
            continue  # untyped public: a routine only when it is in code outside every procedure
        res.setdefault(a, (None, name))
    return res


def extract(path, pdb=None):
    """-> (functions {addr: {"ranges", "thumb"}}, fragments {addr: parent}, code, stubs, complete)."""
    data = Path(path).read_bytes()
    funcs, fragments, code, stubs = {}, {}, [], []
    srcs = set()
    is_elf = data[:4] == b"\x7fELF"
    if is_elf:
        elf = Elf(data)
        arm = elf.machine == 40
        for name, _t, flags, addr, _o, size, _l in elf.sections:
            if flags & 4 and size and _t != 8:  # SHF_EXECINSTR, not NOBITS
                code.append([addr, addr + size])
            if name in (".plt", ".plt.sec", ".plt.got", ".iplt", ".plt.bt"):
                stubs.append([addr, addr + size])
        for name, value, size, typ, shndx in elf.symbols():
            if typ == 2 and value and shndx != 0:
                a = value & ~1 if arm else value
                f = funcs.setdefault(
                    a, {"name": name, "ranges": [], "src": set(), "thumb": bool(value & 1) if arm else None}
                )
                f["src"].add("sym")
                if size and not f["ranges"]:
                    f["ranges"] = [(a, a + size)]
        has_symtab = any(s[1] == 2 for s in elf.sections)
        base = 0
    else:
        pe = Pe(data)
        base = pe.base
        has_symtab = False
        for _n, vs, va, _rs, _rp, ch in pe.sections:
            if ch & 0x20000000:
                code.append([base + va, base + va + vs])
        syms = list(pe.symbols())
        for name, value, sec, typ, _cls in syms:
            if (typ >> 4) & 3 == 2 and 0 < sec <= len(pe.sections):  # function, any storage class
                a = base + pe.sections[sec - 1][2] + value
                funcs.setdefault(a, {"name": name, "ranges": [], "src": set()})["src"].add("sym")
        # hand-written assembly (___chkstk_ms, __alloca) has untyped external symbols; count one as a
        # function only when the image calls it directly
        untyped = {}
        for name, value, sec, typ, cls in syms:
            if (typ >> 4) & 3 == 2 or cls != 2 or not 0 < sec <= len(pe.sections):
                continue
            if pe.sections[sec - 1][5] & 0x20000000:
                untyped.setdefault(base + pe.sections[sec - 1][2] + value, name)
        if untyped:
            for _n, _vs, sva, rs, rp, ch in pe.sections:
                if not ch & 0x20000000:
                    continue
                raw = data[rp : rp + rs]
                va = base + sva
                i = raw.find(b"\xe8")
                while 0 <= i <= len(raw) - 5:
                    t = (va + i + 5 + int.from_bytes(raw[i + 1 : i + 5], "little", signed=True)) & 0xFFFFFFFFFFFFFFFF
                    if t in untyped and t not in funcs and raw[t - va : t - va + 2] != b"\xff\x25":
                        funcs[t] = {"name": untyped[t], "ranges": [], "src": {"sym"}}
                    i = raw.find(b"\xe8", i + 1)
        if pdb:
            for a, (end, name) in _pdb(pdb, pe).items():
                f = funcs.setdefault(a, {"name": name, "ranges": [], "src": set()})
                f["src"].add("pdb")
                if end:
                    f["ranges"] = [(a, end)]
        if pe.machine == 0x8664:
            chained = []
            for b, e, parent in _pdata_x64(pe):
                if parent is not None and parent != b:
                    fragments[b] = parent
                    chained.append((parent, b, e))
                    continue
                f = funcs.setdefault(b, {"name": None, "ranges": [], "src": set()})
                f["src"].add("pdata")
                if not f["ranges"]:
                    f["ranges"] = [(b, e)]
            for parent, b, e in chained:
                seen = set()
                while parent in fragments and fragments[parent] is not None and parent not in seen:
                    seen.add(parent)
                    parent = fragments[parent]
                fragments[b] = parent
                f = funcs.get(parent)
                # a chained record is the parent's own code, whatever named it
                if f is not None and "pdata" in f["src"] and not any(lo < e and b < hi for lo, hi in f["ranges"]):
                    f["ranges"] = sorted(set(f["ranges"]) | {(b, e)})
    sym_starts = set(funcs)
    for df in _dwarf(path):
        ranges, entry = df["ranges"], df["entry"]
        if not is_elf and ranges and ranges[0][0] < base:
            ranges = [(lo + base, hi + base) for lo, hi in ranges]
        if entry is None:
            hits = [lo for lo, _ in ranges if lo in sym_starts and not (funcs[lo]["name"] or "").endswith(".cold")]
            entry = hits[0] if hits else ranges[0][0]
        elif not is_elf and entry < base:
            entry += base
        f = funcs.setdefault(entry, {"name": df["name"], "ranges": [], "src": set()})
        f["src"].add("dwarf")
        f["ranges"] = sorted(ranges)
        for lo, _ in ranges:
            if lo != entry:
                fragments[lo] = entry
    # .cold symbols that DWARF does not cover
    for a, f in list(funcs.items()):
        if ".cold" in (f.get("name") or "") and a not in fragments and f["src"] == {"sym"}:
            fragments[a] = None
    for a in fragments:
        if a in funcs and "dwarf" not in funcs[a]["src"]:
            funcs.pop(a)
    for f in funcs.values():
        srcs |= f["src"]
    complete = bool(srcs & {"dwarf", "pdb"}) or has_symtab or (not is_elf and "sym" in srcs)

    def in_code(a):
        return any(lo <= a < hi for lo, hi in code)

    return (
        {a: f for a, f in funcs.items() if in_code(a)},
        {a: p for a, p in fragments.items() if in_code(a)},
        sorted(code),
        sorted(stubs),
        complete,
    )


def truth_entry(path, pdb, build, arm):
    funcs, frags, code, stubs, complete = extract(path, pdb)
    h = hex
    e = {
        "build": build,
        "functions": {h(a): [[h(lo), h(hi)] for lo, hi in f["ranges"]] for a, f in sorted(funcs.items())},
        "fragments": sorted(h(a) for a in frags),
        "code": [[h(lo), h(hi)] for lo, hi in code],
        "stubs": [[h(lo), h(hi)] for lo, hi in stubs],
        "complete": complete,
    }
    if arm:
        e["arm"] = True
        e["thumb"] = sorted(h(a) for a, f in funcs.items() if f.get("thumb"))
    return e


# ---------------------------------------------------------------- driver
def xor(data):
    return bytes(b ^ (i % 256) for i, b in enumerate(data))


def build_one(job):
    """Build, strip, extract truth. -> (stripped file, truth entry)."""
    for argv in job["steps"]:
        run(argv)
    out = job["out"]
    stripped = out.with_name("prog.stripped")
    if job["strip"]:
        run([job["strip"], "--strip-all", "-o", str(stripped), str(out)])
    else:
        shutil.copyfile(out, stripped)
    build = (tool_version(job["compiler"]) + " " + job["flags"]).strip()
    e = truth_entry(out, job.get("pdb"), build, job["arch"] in ("arm", "thumb", "thumb1"))
    return stripped, e


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=HERE.parent)
    ap.add_argument("--work", type=Path, default=HERE / "work")
    ap.add_argument("--only", help="regex on fixture names")
    ap.add_argument("-j", type=int, default=os.cpu_count() or 1)
    args = ap.parse_args()
    work, out = args.work.resolve(), args.out.resolve()
    want = [n for n in FIXTURES if re.search(args.only or "", n)]
    jobs = make_jobs(prepare_sources(work), work, want)
    for needed in {n.removesuffix("_upx") for n in want}:
        if needed not in jobs:
            sys.exit("no job for " + needed)
    out.mkdir(parents=True, exist_ok=True)
    tf = out / "truth.json"
    truth = json.loads(tf.read_text()) if tf.exists() else {}
    old_truth = truth
    old_known = {k: v.get("known", {}) for k, v in truth.items()}
    if not args.only:
        truth = {}
    todo = sorted({n.removesuffix("_upx") for n in want})
    built = {}
    with cf.ThreadPoolExecutor(args.j) as ex:
        futs = {ex.submit(build_one, jobs[n]): n for n in todo}
        for f in cf.as_completed(futs):
            built[futs[f]] = f.result()
            print("built", futs[f], flush=True)
    for name in want:
        if name.endswith("_upx"):
            stripped, e = built[name.removesuffix("_upx")]
            packed = work / "packed" / (name + ".exe")
            packed.parent.mkdir(parents=True, exist_ok=True)
            if not packed.exists():
                run(["upx", "-q", "--best", "-o", str(packed), str(stripped)])
            dump = work / "dump" / (name + ".dump")
            base = Pe(stripped.read_bytes()).base
            fixture = f"{name}_dump_0x{base:08x}"
            if not dump.exists():
                # the dump is made by hand: keep the entry there is rather than drop it
                if fixture in old_truth:
                    truth[fixture] = old_truth[fixture]
                print(f"skip {name}: no {dump}; dump {packed} as described in README.md")
                continue
            e = dict(e, build=e["build"] + " ; upx --best ; dumped at OEP")
            data = dump.read_bytes()
        else:
            stripped, e = built[name]
            fixture, data = name, stripped.read_bytes()
        (out / (fixture + "_xored")).write_bytes(xor(data))
        e["known"] = old_known.get(fixture, {})
        truth[fixture] = e
    # same layout as testTruthCorpus.dumps: one line per field of each binary
    compact = functools.partial(json.dumps, separators=(",", ":"), sort_keys=True)
    entries = (
        compact(name) + ":{\n" + ",\n".join(f" {compact(k)}:{compact(v)}" for k, v in sorted(e.items())) + "\n}"
        for name, e in sorted(truth.items())
    )
    tf.write_text("{\n" + ",\n".join(entries) + "\n}\n")
    print(len(truth), "entries in", tf)


if __name__ == "__main__":
    main()
