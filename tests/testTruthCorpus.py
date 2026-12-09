"""Function boundaries against ground truth from the builds' own symbols, for a small corpus.

``truth_corpus/`` holds stripped builds of open-source code (zlib, lz4, lua, small programs
written for the corpus) across compilers, architectures and formats, and ``truth.json`` the
truth taken from the unstripped builds: DWARF subprograms, symbol tables, PDB procedures,
``.pdata``, Go's symbol table. Each entry also lists the mismatches SMDA is known to have on it
(``known``). The test fails on any mismatch outside that list, so a change that loses a function,
adds a split, or lets a function run into its neighbour shows up here. A change that fixes a
known mismatch passes; refresh the list with ``python tests/testTruthCorpus.py --update``.

Mismatch kinds, per binary:
  missed     a truth function SMDA does not start a function at
  extra      an SMDA function start inside the code that is no truth function or part of one
             (only judged where the truth is complete)
  overreach  an SMDA function at a truth start that owns instructions outside that function
  mode       ARM: a function found in the wrong instruction set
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
        return disassembler.disassembleBuffer(buffer, int(dump.group(1), 16))
    return disassembler.disassembleFile(name, buffer=buffer)


def _ranges(spans):
    return [(int(lo, 16), int(hi, 16)) for lo, hi in spans]


def mismatches(truth, report):
    """{kind: sorted hex addresses} for one binary."""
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
        if not own:
            continue
        for ins in found[start].getInstructions():
            a = ins.offset
            if inside(a, code) and not inside(a, own) and owner(a) != start:
                over.append(start)
                break
    result["overreach"] = over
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
    report = _disassemble(name)
    assert report.status == "ok"
    got = mismatches(truth, report)
    new = {kind: sorted(set(got[kind]) - set(truth["known"].get(kind, []))) for kind in got}
    new = {kind: addresses for kind, addresses in new.items() if addresses}
    assert not new, f"{name}: mismatches against the truth that are not in the known list: {new}"


def _update():
    for name in NAMES:
        got = mismatches(TRUTH[name], _disassemble(name))
        TRUTH[name]["known"] = {kind: addresses for kind, addresses in got.items() if addresses}
        print(name, {kind: len(addresses) for kind, addresses in got.items()}, flush=True)
    TRUTH_FILE.write_text(json.dumps(TRUTH, indent=None, separators=(",", ":"), sort_keys=True) + "\n")


if __name__ == "__main__":
    if sys.argv[1:] != ["--update"]:
        sys.exit("usage: python tests/testTruthCorpus.py --update")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    _update()
