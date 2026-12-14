"""Function boundaries against ground truth from the builds' own symbols, for a small corpus.

``truth_corpus/`` holds stripped builds of open-source code (zlib, lz4, lua, small programs
written for the corpus) across compilers, architectures and formats, and ``truth.json`` the
truth taken from the unstripped builds: DWARF subprograms, symbol tables, PDB procedures,
``.pdata``, Go's symbol table. Each entry also lists the mismatches SMDA is known to have on it
(``known``). The test fails on any mismatch outside that list, so a change that loses a function,
adds a split, or lets a function run into its neighbour shows up here. A change that fixes a
known mismatch passes; refresh the lists with ``python tests/testTruthCorpus.py --update`` on
master, or ``--prune`` on a branch, which only drops what the branch fixes.

Mismatch kinds, per binary:
  missed     a truth function SMDA does not start a function at
  extra      an SMDA function start inside the code that is no truth function or part of one
             (only judged where the truth is complete)
  overreach  an SMDA function at a truth start that owns instructions outside that function
  mode       ARM: a function found in the wrong instruction set
  uncovered  x86: a truth function with code no SMDA function decoded (lost landing pads)

The known lists are seeded from master, so anything a change makes worse fails here.
"""

import bisect
import json
import re
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "truth_corpus"
TRUTH_FILE = FIXTURES / "truth.json"
TRUTH = json.loads(TRUTH_FILE.read_text())
NAMES = sorted(name for name in TRUTH if not name.startswith("_"))
DUMP = re.compile(r"_dump_0x([0-9a-fA-F]{8,16})$")

pytestmark = pytest.mark.slow


def _load(name):
    data = (FIXTURES / (name + "_xored")).read_bytes()
    return bytes(byte ^ (index % 256) for index, byte in enumerate(data))


def _disassemble(name):
    from smda.Disassembler import Disassembler
    from smda.SmdaConfig import SmdaConfig

    config = SmdaConfig()
    config.TIMEOUT = 0
    buffer = _load(name)
    disassembler = Disassembler(config)
    dump = DUMP.search(name)
    if dump:
        report = disassembler.disassembleBuffer(buffer, int(dump.group(1), 16))
    else:
        report = disassembler.disassembleFile(name, buffer=buffer)
    return report, disassembler.disassembly.getBytes


def _ranges(spans):
    return [(int(lo, 16), int(hi, 16)) for lo, hi in spans]


def _uncovered(functions, report, get_bytes):
    """Truth starts whose ranges hold code that no SMDA function decoded (a lost landing pad).

    A leftover run that decodes to nothing but nops and traps is alignment, not lost code."""
    if report.architecture != "intel":
        return []
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

    md = Cs(CS_ARCH_X86, CS_MODE_64 if report.bitness == 64 else CS_MODE_32)
    covered = set()
    for f in report.getFunctions():
        for ins in f.getInstructions():
            covered.update(range(ins.offset, ins.offset + len(ins.bytes) // 2))
    lost = []
    for start, spans in functions.items():
        runs = []
        for lo, hi in spans:
            for a in range(lo, hi):
                if a in covered:
                    continue
                if runs and runs[-1][1] == a:
                    runs[-1][1] = a + 1
                else:
                    runs.append([a, a + 1])
        for lo, hi in runs:
            data = get_bytes(lo, hi - lo) or b""
            if any(mnemonic not in ("nop", "int3") for _, _, mnemonic, _ in md.disasm_lite(bytes(data), lo)):
                lost.append(start)
                break
    return sorted(lost)


def mismatches(truth, report, get_bytes):
    """{kind: sorted hex addresses} for one binary; `get_bytes(address, size)` reads the image."""
    functions = {int(start, 16): _ranges(spans) for start, spans in truth["functions"].items()}
    fragments = {int(a, 16) for a in truth.get("fragments", [])}
    code = _ranges(truth["code"])
    stubs = _ranges(truth.get("stubs", []))
    thumb = {int(a, 16) for a in truth.get("thumb", [])}

    def inside(address, spans):
        return any(lo <= address < hi for lo, hi in spans)

    spans = sorted((lo, hi, start) for start, rs in functions.items() for lo, hi in rs)
    lows = [lo for lo, _, _ in spans]

    def owner(address):
        i = bisect.bisect_right(lows, address) - 1
        for j in range(i, max(i - 64, -1), -1):
            lo, hi, start = spans[j]
            if lo <= address < hi:
                return start
        return None

    found = {f.offset: f for f in report.getFunctions() if inside(f.offset, code)}
    result = {"missed": sorted(set(functions) - set(found))}
    extra = set(found) - set(functions) - fragments
    extra = {a for a in extra if not inside(a, stubs)}
    if not truth.get("complete", True):
        extra = {a for a in extra if owner(a) is not None}
    result["extra"] = sorted(extra)
    over = []
    for start in sorted(set(found) & set(functions)):
        own = functions[start]
        for ins in found[start].getInstructions():
            a = ins.offset
            other = owner(a)
            # a truth function without ranges (CRT code known only by its symbol) still must
            # not own what the truth gives to another function
            if inside(a, code) and not inside(a, own) and other != start and (own or other is not None):
                over.append(start)
                break
    result["overreach"] = over
    result["uncovered"] = _uncovered(functions, report, get_bytes)
    mode = []
    for start in sorted(set(found) & set(functions)):
        metadata = found[start].architecture_metadata or {}
        if truth.get("arm") and "thumb" in metadata and bool(metadata["thumb"]) != (start in thumb):
            mode.append(start)
    result["mode"] = mode
    return {kind: [hex(a) for a in addresses] for kind, addresses in result.items()}


@pytest.mark.parametrize("name", NAMES)
def test_no_new_mismatches(name):
    truth = TRUTH[name]
    report, get_bytes = _disassemble(name)
    assert report.status == "ok"
    got = mismatches(truth, report, get_bytes)
    new = {kind: sorted(set(got[kind]) - set(truth["known"].get(kind, []))) for kind in got}
    new = {kind: addresses for kind, addresses in new.items() if addresses}
    assert not new, f"{name}: mismatches against the truth that are not in the known list: {new}"


def _update(prune):
    for name in NAMES:
        report, get_bytes = _disassemble(name)
        # a failed analysis has no functions: everything would read as missed, nothing as extra
        if report.status != "ok":
            sys.exit(f"{name}: analysis {report.status}, nothing written")
        got = mismatches(TRUTH[name], report, get_bytes)
        if prune:
            known = TRUTH[name]["known"]
            got = {kind: [a for a in known.get(kind, []) if a in found] for kind, found in got.items()}
        TRUTH[name]["known"] = {kind: addresses for kind, addresses in got.items() if addresses}
        print(name, {kind: len(addresses) for kind, addresses in got.items()}, flush=True)
    TRUTH_FILE.write_text(dumps(TRUTH))


def dumps(truth):
    """One line per field of each binary, so a refresh diffs to the `known` lists it changed."""

    def compact(value):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)

    entries = (
        compact(name) + ":{\n" + ",\n".join(f" {compact(k)}:{compact(v)}" for k, v in sorted(e.items())) + "\n}"
        for name, e in sorted(truth.items())
    )
    return "{\n" + ",\n".join(entries) + "\n}\n"


if __name__ == "__main__":
    if sys.argv[1:] not in (["--update"], ["--prune"]):
        sys.exit("usage: python tests/testTruthCorpus.py --update | --prune")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    _update(prune=sys.argv[1] == "--prune")
