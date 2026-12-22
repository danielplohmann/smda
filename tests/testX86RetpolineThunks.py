"""Retpoline thunks do not make the functions that go through them look like they never return.

The `lea` and `mov` thunks are what `gcc -mindirect-branch=thunk -mfunction-return=thunk` and
`clang -mretpoline` emit: a call over a `pause; lfence; jmp` loop into code that drops its own return
address, or writes the branch target over it, and then returns. The `add` ones do the same by hand.
"""

import pytest

from smda.Disassembler import Disassembler
from smda.intel.NoreturnAnalyzer import NoreturnAnalyzer
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000
TEXT = 0x1000
CALLEE = 0x40
THUNK = 0x80
# call +7; pause; lfence; jmp back to the pause
SPECULATION_TRAP = bytes.fromhex("e807000000f3900faee8ebf9")
OPENINGS = {
    "return-64": (64, "488d642408"),
    "return-32": (32, "8d642404"),
    "add-64": (64, "4883c408"),
    "add-32": (32, "83c404"),
    "indirect-rax": (64, "48890424"),
    "indirect-r11": (64, "4c891c24"),
    "indirect-eax": (32, "890424"),
}


def _branch(opcode, source, target):
    return opcode + (target - source - 5).to_bytes(4, "little", signed=True)


def _image(callee, thunk):
    """A caller with a branch behind its call, the callee, and the thunk the callee uses."""
    data = bytearray(0x2000)
    parts = {0: b"\x55" + _branch(b"\xe8", 1, CALLEE) + bytes.fromhex("740231c95dc3"), CALLEE: callee, THUNK: thunk}
    for offset, code in parts.items():
        data[TEXT + offset : TEXT + offset + len(code)] = code
    return bytes(data)


def _caller(image, bitness):
    code_areas = [(BASE + TEXT, BASE + TEXT + 0x100)]
    report = Disassembler(SmdaConfig()).disassembleBuffer(image, BASE, bitness=bitness, code_areas=code_areas)
    return [ins.mnemonic for ins in report.getFunction(BASE + TEXT).getInstructions()]


WHOLE_CALLER = ["push", "call", "je", "xor", "pop", "ret"]


@pytest.mark.parametrize("bitness,opening", OPENINGS.values(), ids=OPENINGS)
def test_a_function_that_jumps_to_a_thunk_returns(bitness, opening):
    thunk = SPECULATION_TRAP + bytes.fromhex(opening) + b"\xc3"
    assert _caller(_image(_branch(b"\xe9", CALLEE, THUNK), thunk), bitness) == WHOLE_CALLER


@pytest.mark.parametrize("bitness,opening", OPENINGS.values(), ids=OPENINGS)
def test_a_call_to_a_thunk_returns(bitness, opening):
    thunk = SPECULATION_TRAP + bytes.fromhex(opening) + b"\xc3"
    callee = _branch(b"\xe8", CALLEE, THUNK) + bytes.fromhex("740231c9c3")
    assert _caller(_image(callee, thunk), bitness) == WHOLE_CALLER


def test_a_callee_that_traps_behind_a_thunk_call_still_never_returns():
    thunk = SPECULATION_TRAP + bytes.fromhex("48890424") + b"\xc3"
    callee = _branch(b"\xe8", CALLEE, THUNK) + b"\x0f\x0b"
    assert _caller(_image(callee, thunk), 64) == ["push", "call"]


@pytest.mark.parametrize("opening", ["4883c480", "b801000000", "48894c2408"], ids=["add", "mov", "mov-shadow"])
def test_an_opening_that_leaves_the_return_address_alone_is_no_thunk(opening):
    # `add rsp, -0x80`, `mov eax, 1` and `mov [rsp + 8], rcx`: the call comes back to the trap behind it
    callee = _branch(b"\xe8", CALLEE, THUNK) + b"\x0f\x0b"
    assert _caller(_image(callee, bytes.fromhex(opening) + b"\xc3"), 64) == ["push", "call"]


def test_a_call_target_is_decoded_once(monkeypatch):
    decoded = []
    original = NoreturnAnalyzer._decodeRun

    def spy(analyzer, capstone, addr):
        decoded.append(addr)
        return original(analyzer, capstone, addr)

    monkeypatch.setattr(NoreturnAnalyzer, "_decodeRun", spy)
    calls = b"".join(_branch(b"\xe8", 0x100 + 5 * i, THUNK) for i in range(300))
    data = bytearray(_image(_branch(b"\xe9", CALLEE, 0x100), bytes.fromhex("48890424c3")))
    data[TEXT + 0x100 : TEXT + 0x100 + len(calls)] = calls
    _caller(bytes(data), 64)
    assert decoded.count(BASE + TEXT + THUNK) == 1
