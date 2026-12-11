"""Dead bytes behind a call that never returns, and data the gap scan must not take for code."""

from types import SimpleNamespace

from smda.common.FunctionAnalysisState import _popsOddByteCount
from smda.common.RecursiveDisassembler import RecursiveDisassembler
from smda.Disassembler import Disassembler
from smda.intel.X86Backend import X86Backend
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000


def rel32(at, target):
    return (target - (at + 5)).to_bytes(4, "little", signed=True).hex()


def analyze(chunks):
    data = bytearray(0x2000)
    data[:2] = b"MZ"
    for offset, code in chunks:
        raw = bytes.fromhex(code)
        data[offset : offset + len(raw)] = raw
    config = SmdaConfig()
    config.USE_ALIGNMENT = False
    report = Disassembler(config).disassembleBuffer(
        bytes(data), BASE, bitness=32, code_areas=[(BASE + 0x1000, BASE + 0x1200)]
    )
    return {function.offset for function in report.getFunctions()}


def test_argument_pop_and_trap_behind_a_panic_call_is_no_function():
    # push 8; call panic; pop eax; ud2 - LLVM keeps the argument cleanup ahead of its trap
    caller = "558bec6a08e8" + rel32(BASE + 0x1005, BASE + 0x1100) + "580f0b"
    other = "cccc5589e583ec08e8" + rel32(BASE + 0x1015, BASE + 0x1000) + "c9c3"
    starts = analyze([(0x1000, caller), (0x100D, other), (0x1100, "558bec0f0b")])
    assert BASE + 0x100A not in starts
    assert {BASE + 0x1000, BASE + 0x100F, BASE + 0x1100} <= starts


def test_a_return_popping_an_odd_byte_count_is_data():
    # VMT words behind a routine decode as `ret 0x4d`
    starts = analyze([(0x1000, "558bec5dc3"), (0x1005, "000000c24d00"), (0x1010, "558bec5dc3")])
    assert BASE + 0x1008 not in starts
    assert {BASE + 0x1000, BASE + 0x1010} <= starts


def test_odd_pop_counts():
    assert _popsOddByteCount((0, 3, "ret", "0x4d"))
    assert _popsOddByteCount((0, 3, "ret", "3"))
    assert not _popsOddByteCount((0, 3, "ret", "8"))
    assert not _popsOddByteCount((0, 3, "ret", "0x10"))
    assert not _popsOddByteCount((0, 1, "ret", ""))
    assert not _popsOddByteCount((0, 4, "ret", "x30"))
    assert not _popsOddByteCount((0, 3, "add", "3"))


def funclet_check(source, decoded=(), as_gap=False):
    candidate = SimpleNamespace(
        call_ref_sources=[source],
        is_symbol=False,
        is_exception_handler=False,
        lang_spec=None,
        is_stub=False,
        is_tailcall=False,
        is_loader_entry=False,
        found_by_prologue=False,
        isLandingPadEntry=lambda: False,
    )
    disassembler = SimpleNamespace(
        fc_manager=SimpleNamespace(candidates={0x1800: candidate}),
        disassembly=SimpleNamespace(instructions=set(decoded)),
    )
    state = SimpleNamespace(instruction_start_bytes=set(), start_addr=0x1100)
    return RecursiveDisassembler._isLocalCallFunclet(disassembler, 0x1800, state, as_gap)


def test_a_function_only_undecoded_e8_bytes_name_is_a_block_of_the_code_running_into_it():
    assert funclet_check(0x1234)


def test_a_gap_start_running_into_such_a_function_does_not_take_it():
    # the gap start is a guess (data in front of the function, say), the function is not
    assert not funclet_check(0x1900, as_gap=True)
    assert not funclet_check(0x1000, as_gap=True)


def test_a_gap_start_takes_it_when_the_bytes_sit_in_its_own_stretch():
    assert funclet_check(0x1234, as_gap=True)


def test_a_decoded_call_from_elsewhere_counts():
    assert not funclet_check(0x1234, decoded={0x1234})


def return_handled(following_bytes, bitness=32):
    disassembler = SimpleNamespace(
        disassembly=SimpleNamespace(
            getBytes=lambda addr, size: following_bytes[:size],
            binary_info=SimpleNamespace(bitness=bitness),
        ),
    )
    return X86Backend._returnHandledAfterCall(disassembler, 0x1000)


def test_code_using_the_result_behind_a_call_is_the_callers():
    assert return_handled(bytes.fromhex("85c074"))  # test eax, eax
    assert return_handled(bytes.fromhex("89c390"))  # mov ebx, eax
    assert return_handled(bytes.fromhex("83c410"))  # add esp, 0x10
    assert not return_handled(bytes.fromhex("89d990"))  # mov ecx, ebx
    assert not return_handled(bytes.fromhex("e80000"))


def test_a_rex_prefix_leaves_too_few_bytes_for_movzx():
    # `48 0f b6 c0` is movzx rax, al; the three bytes read hold only two behind the prefix
    assert not return_handled(bytes.fromhex("480fb6"), bitness=64)
