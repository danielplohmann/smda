"""The analysis takes over what the noreturn walk decoded; it must match a fresh decode."""

import os
import random
from types import SimpleNamespace

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from smda.common.RecursiveDisassembler import _replayDecoded
from smda.Disassembler import Disassembler
from smda.intel.NoreturnAnalyzer import NoreturnAnalyzer
from smda.intel.X86Backend import X86Backend
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000


def _analyzer(code, mode):
    def window(addr, size=None):
        start = addr - BASE
        return code[start : start + (size or 16)] if 0 <= start < len(code) else b""

    d = SimpleNamespace(_getDisasmWindowBuffer=window)
    return NoreturnAnalyzer(d, X86Backend), Cs(CS_ARCH_X86, mode)


def test_replay_matches_a_fresh_decode():
    rng = random.Random(7)
    for mode in (CS_MODE_32, CS_MODE_64):
        for _ in range(200):
            code = bytes(rng.choice((0x90, 0x55, 0x89, 0xE8, 0xC3, 0x0F, 0x48, 0x8B)) for _ in range(8)) + os.urandom(
                400
            )
            analyzer, capstone = _analyzer(code, mode)
            starts = [BASE + rng.randrange(len(code)) for _ in range(12)]
            for start in starts:
                analyzer._decodeRun(capstone, start)
            decoded = analyzer.decoded_instructions
            for start in starts:
                first = decoded.get(start)
                if first is None:
                    continue
                replayed = list(_replayDecoded(decoded, first))
                fresh = list(capstone.disasm_lite(code[start - BASE :], start))[: len(replayed)]
                assert replayed == fresh


def _report():
    # caller: call a local helper and return; the walk decodes the helper, which branches first
    caller = "5589e5e8" + (0x40 - 0x8).to_bytes(4, "little").hex() + "5dc3"
    helper = "85c974048b4104c3b801000000c3"
    data = bytearray(0x2000)
    data[:2] = b"MZ"
    data[0x1000 : 0x1000 + len(bytes.fromhex(caller))] = bytes.fromhex(caller)
    data[0x1040 : 0x1040 + len(bytes.fromhex(helper))] = bytes.fromhex(helper)
    report = Disassembler(SmdaConfig()).disassembleBuffer(
        bytes(data), BASE, bitness=32, code_areas=[(BASE + 0x1000, BASE + 0x1100)]
    )
    result = report.toDict()
    for volatile in ("execution_time", "timestamp"):
        result.pop(volatile, None)
    return result


def test_report_is_the_same_without_the_replay(monkeypatch):
    taken = []
    original = X86Backend.decodedInstructions

    def spy(backend, d):
        decoded = original(backend, d)
        if decoded:
            taken.append(len(decoded))
        return decoded

    monkeypatch.setattr(X86Backend, "decodedInstructions", spy)
    with_replay = _report()
    assert taken
    monkeypatch.setattr(X86Backend, "decodedInstructions", lambda backend, d: None)
    assert _report() == with_replay
