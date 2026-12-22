"""`call $+5; pop ebx` stays in a function that never returns.

clang's 32-bit PIC code reads the program counter that way. The call's target is the code behind it,
so a function that ends in `abort` reaches its own body through a "callee" that never returns.
"""

import pytest

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000
TEXT = 0x1000
FUNCTION = BASE + TEXT + 0x40


def _function(code, bitness):
    data = bytearray(0x2000)
    # a caller, so that the function is found: push ebp; call FUNCTION; pop ebp; ret
    data[TEXT : TEXT + 8] = bytes.fromhex("55e83a0000005dc3")
    data[TEXT + 0x40 : TEXT + 0x40 + len(code)] = code
    code_areas = [(BASE + TEXT, BASE + TEXT + 0x100)]
    report = Disassembler(SmdaConfig()).disassembleBuffer(bytes(data), BASE, bitness=bitness, code_areas=code_areas)
    return report, [ins.mnemonic for ins in report.getFunction(FUNCTION).getInstructions()]


@pytest.mark.parametrize("pop", ("58", "5b", "5f"), ids=("eax", "ebx", "edi"))
def test_the_code_behind_a_call_to_the_next_instruction_is_kept(pop):
    # push ebx; sub esp, 8; call $+5; pop reg; add ebx, 0x4c5b; test eax, eax; je +2; xor ecx, ecx; ud2
    code = bytes.fromhex("5383ec08e800000000" + pop + "81c35b4c000085c0740231c90f0b")
    report, mnemonics = _function(code, 32)
    assert mnemonics == ["push", "sub", "call", "pop", "add", "test", "je", "xor", "ud2"]
    assert report.getFunction(FUNCTION + 9) is None


def test_a_call_over_the_next_instruction_to_code_that_never_returns_still_ends_the_block():
    # push ebx; call over the branch; je +2; xor ecx, ecx; ret; ud2
    code = bytes.fromhex("53e805000000740231c9c30f0b")
    _, mnemonics = _function(code, 32)
    assert mnemonics == ["push", "call"]


@pytest.mark.parametrize("bitness", (32, 64))
def test_a_call_to_a_noreturn_function_right_behind_its_caller_is_a_call(bitness):
    # push ebx; call $+5 | xor ecx, ecx; je +2; xor edx, edx; ud2
    code = bytes.fromhex("53e80000000031c9740231d20f0b")
    report, mnemonics = _function(code, bitness)
    assert mnemonics == ["push", "call"]
    assert FUNCTION + 6 in report.getFunction(FUNCTION).outrefs.get(FUNCTION + 1, [])
    assert report.getFunction(FUNCTION + 6).num_instructions == 4


def test_a_distant_noreturn_function_that_opens_with_a_pop_still_ends_the_block():
    # push ebx; call over the branch; je +2; xor ecx, ecx; ret | pop ecx; ud2
    code = bytes.fromhex("53e805000000740231c9c3590f0b")
    _, mnemonics = _function(code, 32)
    assert mnemonics == ["push", "call"]


def test_64_bit_code_is_left_alone():
    # rip-relative addressing reads the program counter there: push rbx; call $+5 | pop rcx; je +2; xor edx, edx; ud2
    code = bytes.fromhex("53e80000000059740231d20f0b")
    _, mnemonics = _function(code, 64)
    assert mnemonics == ["push", "call"]
