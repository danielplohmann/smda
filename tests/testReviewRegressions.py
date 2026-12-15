"""Hand-built repros of misfires found on malware in review: each one failed before its fix."""

import os
import struct
import time

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000


def _call(source, target):
    return bytes.fromhex("e8") + struct.pack("<i", target - (source + 5))


def _functions(pieces, bitness=32, size=0x2000):
    """{function offset: [instruction offsets]} for code pieces {offset: bytes} in one image."""
    data = bytearray(size)
    for offset, code in pieces.items():
        data[offset : offset + len(code)] = code
    report = Disassembler(SmdaConfig()).disassembleBuffer(
        bytes(data), BASE, bitness=bitness, code_areas=[(BASE + 0x1000, BASE + size)]
    )
    assert report.status == "ok"
    return {f.offset - BASE: [i.offset - BASE for i in f.getInstructions()] for f in report.getFunctions()}


def test_an_int3_trap_does_not_make_a_callee_noreturn():
    """Dridex calls its APIs through `push args; int3; ret`: a handler resumes after the int3,
    so the callee returns and the code after the call belongs to the caller."""
    caller = bytes.fromhex("558bec") + _call(0x1003, 0x1040) + bytes.fromhex("50") + _call(0x1009, 0x1060)
    caller += bytes.fromhex("5dc3")
    functions = _functions({0x1000: caller, 0x1040: bytes.fromhex("6a00cc c3".replace(" ", "")), 0x1060: b"\xc3"})

    assert 0x1008 in functions[0x1000]


def test_a_string_ending_in_jcc_bytes_does_not_hide_the_next_prologue():
    """Delphi keeps strings right in front of functions; "...Rect\\0" ends in `74 00`, which
    reads as `je $+2` only if nothing before it is looked at."""
    code = b"MonitorFromRect\x00" + bytes.fromhex("558bec33c05dc3")
    functions = _functions({0x1000: code})

    assert 0x1010 in functions


def _lea_rip(source, target):
    return bytes.fromhex("488d05") + struct.pack("<i", target - (source + 7))


def test_a_taken_utf16_string_is_not_seeded_as_code():
    """Delphi x64 string literals sit 16-aligned in the code section, and their address is
    taken with the same `lea` a continuation's is."""
    code = bytes.fromhex("554889e5") + _lea_rip(0x1004, 0x1100) + bytes.fromhex("5dc3")
    text = "unable to".encode("utf-16-le")
    functions = _functions({0x1000: code, 0x1100: text}, bitness=64)

    assert 0x1100 not in functions


def test_a_taken_continuation_is_still_seeded():
    """Positive control: taken code is still a candidate."""
    code = bytes.fromhex("554889e5") + _lea_rip(0x1004, 0x1100) + bytes.fromhex("5dc3")
    functions = _functions({0x1000: code, 0x1100: bytes.fromhex("554889e531c05dc3")}, bitness=64)

    assert 0x1100 in functions


def test_a_compare_on_the_case_number_sizes_the_jump_table():
    """gcc -m32 -O2 compiles `switch (cls[c])` as `cmp byte ptr [eax + cls], 7; ja; movzx eax,
    byte ptr [eax + cls]; jmp [eax*4 + T]`: the compare bounds the case number, so the byte
    table must not be read again to size the jump table."""
    head = bytes.fromhex("558bec8b4508")
    head += bytes.fromhex("80b8") + struct.pack("<I", BASE + 0x1800) + b"\x07"
    body_start = 0x1000 + len(head) + 2 + 7 + 7
    cases = [body_start + 7 * index for index in range(8)]
    head += bytes.fromhex("77") + bytes([7 + 7 + 8 * 7])
    head += bytes.fromhex("0fb680") + struct.pack("<I", BASE + 0x1800)
    head += bytes.fromhex("ff2485") + struct.pack("<I", BASE + 0x1900)
    bodies = b"".join(bytes.fromhex("b8") + struct.pack("<I", index) + bytes.fromhex("5dc3") for index in range(8))
    code = head + bodies + bytes.fromhex("31c05dc3")
    table = b"".join(struct.pack("<I", BASE + case) for case in cases)
    functions = _functions({0x1000: code, 0x1900: table})

    assert set(cases) <= set(functions[0x1000])


def _fixture(name):
    with open(os.path.join(os.path.dirname(__file__), name), "rb") as handle:
        data = handle.read()
    return bytes(byte ^ (index % 256) for index, byte in enumerate(data))


def test_a_bounded_relative_table_keeps_cases_past_a_cold_record():
    """x86_64-w64-mingw32-gcc 13 -O2 (stripped), source:

        volatile int sink;
        __attribute__((noinline)) int sw(int x) {
          switch (x) { case 0: sink = 10; return 3; ... case 4: abort(); ... case 7: ... }
          return 0;
        }

    gcc moves the cold path to `sw.cold` with an unchained `.pdata` record of its own. The table
    is bounded by `cmp ecx, 7`, so a case behind that record does not end the table."""
    report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(_fixture("mingw_switch_cold_x64_xored"))
    function = next(f for f in report.getFunctions() if f.offset == 0x140001480)

    assert function.num_instructions == 37


def test_a_pre_scaled_absolute_table_is_resolved():
    """`shl eax, 2; jmp dword ptr [eax + table]` reads an absolute table with the index scaled
    ahead of the dispatch; the operand alone looks like a struct slot."""
    head = bytes.fromhex("558bec8b450883f803")
    body_start = 0x1000 + len(head) + 2 + 3 + 6
    cases = [body_start + 7 * index for index in range(4)]
    head += bytes.fromhex("77") + bytes([3 + 6 + 4 * 7])
    head += bytes.fromhex("c1e002") + bytes.fromhex("ffa0") + struct.pack("<I", BASE + 0x1900)
    bodies = b"".join(bytes.fromhex("b8") + struct.pack("<I", index) + bytes.fromhex("5dc3") for index in range(4))
    code = head + bodies + bytes.fromhex("31c05dc3")
    table = b"".join(struct.pack("<I", BASE + case) for case in cases)
    functions = _functions({0x1000: code, 0x1900: table})

    assert set(cases) <= set(functions[0x1000])


def test_back_to_back_anchored_tables_keep_their_own_cases():
    """Two i386 switches whose offset tables (relative to a `call $+5; pop esi` anchor) sit back
    to back: the first table's bound ends it before the second one's entries."""
    anchor = 0x1009

    def dispatch(start, argument, table, cases_after):
        code = bytes.fromhex("8b45") + bytes([argument]) + bytes.fromhex("83f801")
        code += bytes.fromhex("77") + bytes([7 + 2 + cases_after])
        code += bytes.fromhex("033485") + struct.pack("<I", BASE + table) + bytes.fromhex("ffe6")
        return code

    def case(value):
        return bytes.fromhex("b8") + struct.pack("<I", value) + bytes.fromhex("5e5dc3")

    code = bytes.fromhex("558bec56") + bytes.fromhex("e800000000") + bytes.fromhex("5e")
    code += dispatch(0x100A, 0x08, 0x1100, 16)
    first = [0x1000 + len(code), 0x1000 + len(code) + 8]
    code += case(1) + case(2)
    code += dispatch(0x1000 + len(code), 0x0C, 0x1108, 16)
    second = [0x1000 + len(code), 0x1000 + len(code) + 8]
    code += case(3) + case(4) + bytes.fromhex("31c05e5dc3")
    tables = b"".join(struct.pack("<i", target - anchor) for target in first + second)
    data = bytearray(0x2000)
    data[0x1000 : 0x1000 + len(code)] = code
    data[0x1100 : 0x1100 + len(tables)] = tables
    report = Disassembler(SmdaConfig()).disassembleBuffer(
        bytes(data), BASE, bitness=32, code_areas=[(BASE + 0x1000, BASE + 0x1100)]
    )
    function = next(f for f in report.getFunctions() if f.offset == BASE + 0x1000)
    first_dispatch_block = next(
        block for block, successors in function.blockrefs.items() if BASE + first[0] in successors
    )

    assert {BASE + target for target in second}.isdisjoint(function.blockrefs[first_dispatch_block])
    assert BASE + second[0] in {block.offset for block in function.getBlocks()}


def test_a_go_zero_word_inside_a_body_is_not_padding():
    """Go 1.16 puts a zero word inside A32 bodies (ahead of an inlined `nanotime1` call); only
    zeros that run up to the next pclntab start are padding between functions."""
    from types import SimpleNamespace

    from smda.arm.FunctionCandidateManager import FunctionCandidateManager

    image = bytearray(0x100)
    image[0x40:0x44] = b"\x01\x02\x03\x04"
    manager = FunctionCandidateManager.__new__(FunctionCandidateManager)
    manager._go_starts = {0x0, 0x80}
    manager.disassembly = SimpleNamespace(getBytes=lambda addr, size: bytes(image[addr : addr + size]))

    assert not manager.isGoPaddingUntilNextStart(0x20)
    assert manager.isGoPaddingUntilNextStart(0x44)


def test_the_thumb_far_jump_question_has_one_step_budget():
    """A stripped Thumb image of nothing but `bl` chains: each question used to walk 512 steps,
    nesting a walk per `bl` two levels deep (cubic). One budget now covers a question."""
    import time
    from types import SimpleNamespace

    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

    from smda.arm.ArmBackend import ArmBackend

    base = 0x10000
    image = bytes.fromhex("00f002f8") * 0x4000
    disassembly = SimpleNamespace(
        isAddrWithinMemoryImage=lambda addr: base <= addr < base + len(image),
        binary_info=SimpleNamespace(base_addr=base, binary=image),
        functions={},
    )
    d = SimpleNamespace(
        disassembly=disassembly,
        capstone=SimpleNamespace(thumb=Cs(CS_ARCH_ARM, CS_MODE_THUMB)),
        fc_manager=SimpleNamespace(getDeclaredFunctionStarts=lambda: set()),
    )
    state = SimpleNamespace(start_addr=base, instruction_start_bytes=set())
    started = time.perf_counter()
    for target in range(base + 0x100, base + 0x180, 8):
        ArmBackend()._isFarJumpTarget(d, state, target)

    assert time.perf_counter() - started < 5


def _arm_functions(code):
    data = bytearray(0x2000)
    data[0x1000 : 0x1000 + len(code)] = code
    report = Disassembler(SmdaConfig(), backend="arm").disassembleBuffer(
        bytes(data), 0x10000, bitness=32, code_areas=[(0x11000, 0x12000)]
    )
    assert report.status == "ok"
    return {f.offset - 0x10000: f.num_instructions for f in report.getFunctions()}


def test_an_a32_padding_nop_is_not_hoisted_argument_setup():
    """`mov r0, r0` is A32 padding in front of an aligned push, not a value set up for it."""
    code = bytes.fromhex("04e02de50100a0e304f09de40000a0e110402de90200a0e31080bde8")

    assert sorted(_arm_functions(code)) == [0x1000, 0x1010]


def test_an_a32_movw_ahead_of_the_push_opens_the_function():
    """GCC hoists `movw r1, #imm` above `str lr, [sp, #-4]!`; the movw is the entry."""
    code = bytes.fromhex("04e02de50100a0e304f09de4891b0ae304e02de50200a0e304f09de4")

    assert _arm_functions(code) == {0x1000: 3, 0x100C: 4}


def test_vfp_heavy_thumb_off_the_word_grid_does_not_read_as_a32():
    """Every T32 VFP instruction opens with 0xEC to 0xEF; two bytes off the word grid those
    land where an A32 condition nibble sits and read as `al`."""
    from types import SimpleNamespace

    from smda.arm.FunctionCandidateManager import FunctionCandidateManager

    vfp = bytes.fromhex("90ed000b20ee010b30ee010b80ed000b")
    image = b"\x00\x00" + vfp * 64
    manager = FunctionCandidateManager.__new__(FunctionCandidateManager)
    manager.disassembly = SimpleNamespace(binary_info=SimpleNamespace(base_addr=0, binary=image))

    assert not manager._readsAsA32(0, None)


def _eh_fixture(section_headers=True):
    """g++ 13 -O2, stripped: two functions with cleanups and a catch, the cold paths in `.cold`
    parts (source in the test below)."""
    data = bytearray(_fixture("cxx_eh_elf_x64_O2_xored"))
    if not section_headers:
        # what sstrip, unpackers and dumps leave: e_shoff, e_shnum and e_shstrndx zeroed
        data[0x28:0x30] = bytes(8)
        data[0x3C:0x40] = bytes(4)
    disassembler = Disassembler(SmdaConfig())
    report = disassembler.disassembleUnmappedBuffer(bytes(data))
    return disassembler.disassembler.fc_manager, report


def test_landing_pads_stay_in_their_functions():
    """struct G { std::string s; ~G() { puts(s.c_str()); } };
    int guarded(int x) { G g("guard"); try { return risky(x) + 1; } catch (...) { ... } }
    int cleanup(int x) { G a("a"); G b("b"); return risky(x) + risky(x + 1); }

    Nothing branches to a landing pad, and the throw paths end in noreturn calls, so the pads
    are only kept in their function (or in the `.cold` part it takes in) when the LSDA says
    where they are."""
    for section_headers in (True, False):
        fc_manager, report = _eh_fixture(section_headers)
        pads = fc_manager.declaredLandingPads()
        covered = {i.offset for f in report.getFunctions() for i in f.getInstructions()}

        assert len(pads) == 5
        assert pads <= covered


def test_an_elf_without_section_headers_keeps_its_unwind_filters():
    """Without a section table, `.eh_frame` is found through `.eh_frame_hdr`, so `.cold` parts
    and landing pads are filtered there as they are with one."""
    with_headers = {f.offset for f in _eh_fixture(True)[1].getFunctions()}
    without_headers = {f.offset for f in _eh_fixture(False)[1].getFunctions()}

    # only the PLT stubs, which only the section table names, may differ
    assert without_headers <= with_headers


def test_a_jump_onto_the_next_instruction_is_no_tail_call():
    """MSVC's delay-load helpers end `add rsp, N; jmp $+2; jmp rax` with the unwind record
    ending right behind the `jmp $+2`: the `jmp rax` still belongs to the helper."""
    from tests.testPdataInteriorGaps import (
        ENTRY_SHAPED,
        INT3,
        TEXT_RVA,
        UNWIND_PRIMARY_RVA,
        _analyse,
        _build_pe,
        _record,
    )

    helper = bytes.fromhex("4883ec28") + _call(0x1004, 0x1100) + bytes.fromhex("4883c428eb00ffe0")
    text = bytearray(INT3 * 0x400)
    text[: len(helper)] = helper
    records = _record(TEXT_RVA, TEXT_RVA + len(helper) - 2, UNWIND_PRIMARY_RVA)
    for index in range(16):
        offset = 0x100 + 0x20 * index
        text[offset : offset + len(ENTRY_SHAPED)] = ENTRY_SHAPED
        records += _record(TEXT_RVA + offset, TEXT_RVA + offset + len(ENTRY_SHAPED), UNWIND_PRIMARY_RVA)
    report = _analyse(_build_pe(records, bytes(text)))
    functions = {
        f.offset - report.base_addr: [i.offset - report.base_addr for i in f.getInstructions()]
        for f in report.getFunctions()
    }

    assert TEXT_RVA + len(helper) - 2 in functions[TEXT_RVA]
    assert TEXT_RVA + len(helper) - 2 not in functions


def test_a_jump_onto_the_next_instruction_at_an_entry():
    """clang-cl -Od opens `for (;;)` with `jmp $+5` onto the loop, which stays in the function;
    a `jmp $+5` onto code that returns is a tail call to the function laid out behind."""
    loop = bytes.fromhex("e900000000") + bytes.fromhex("40ebfd")
    tail = bytes.fromhex("e900000000") + bytes.fromhex("31c0c3")
    caller = bytes.fromhex("55") + _call(0x1001, 0x1040) + _call(0x1006, 0x1060) + bytes.fromhex("5dc3")
    functions = _functions({0x1000: caller, 0x1040: loop, 0x1060: tail})

    assert 0x1045 in functions[0x1040] and 0x1045 not in functions
    assert 0x1065 in functions


def test_mutually_recursive_undecided_functions_are_walked_once_per_depth():
    """K functions that each call all the others and end in `jmp eax`: no walk settles them,
    and walking the group again along every path took 10 s at K=8 and grew 8x per K."""
    count = 10
    pieces = {}
    for index in range(count):
        offset = 0x1000 + index * 0x40
        code = b""
        for other in range(count):
            if other != index:
                code += _call(offset + len(code), 0x1000 + other * 0x40)
        pieces[offset] = code + bytes.fromhex("ffe0")
    start = time.time()
    functions = _functions(pieces)

    assert time.time() - start < 10
    assert set(functions) == set(pieces)


def test_a_long_spill_chain_ahead_of_an_anchored_dispatch_does_not_break_the_report():
    """Crafted: a thousand `mov [ebp-0x10], esi; mov esi, [ebp-0x10]` pairs between `call $+5;
    pop esi` and an anchored dispatch made the anchor lookup recurse once per pair."""
    code = bytes.fromhex("558bec") + bytes.fromhex("e800000000") + bytes.fromhex("5e")
    code += bytes.fromhex("8975f08b75f0") * 1000
    code += bytes.fromhex("83f803770b")
    code += bytes.fromhex("8b0c85") + struct.pack("<I", BASE + 0x2800) + bytes.fromhex("01f1ffe1")
    code += bytes.fromhex("5dc3")
    functions = _functions({0x1000: code, 0x2800: struct.pack("<4I", *([len(code) - 2 - 8] * 4))}, size=0x3000)

    assert 0x1000 in functions


def test_a_wide_call_graph_is_walked_once_per_depth():
    """Crafted: functions of `call; call; call; call; jmp eax`, each calling the next four.
    The noreturn walk re-walked every callee for each call site it was reached from."""
    count = 300
    pieces = {}
    for index in range(count):
        offset = 0x1000 + 0x20 * index
        code = b"".join(_call(offset + 5 * k, 0x1000 + 0x20 * min(index + 1 + k, count)) for k in range(4))
        pieces[offset] = code + bytes.fromhex("ffe0")
    pieces[0x1000 + 0x20 * count] = b"\xc3"
    started = time.time()
    functions = _functions(pieces, size=0x1000 + 0x20 * count + 0x100)

    assert time.time() - started < 10
    assert len(functions) == count + 1


def _pdata_functions(head, head_end):
    """Functions of a PE32+ whose first routine `head` at .text+0 has a record ending at
    `head_end`, followed by sixteen well-formed routines with records of their own."""
    from tests.testPdataInteriorGaps import (
        ENTRY_SHAPED,
        INT3,
        TEXT_RVA,
        UNWIND_PRIMARY_RVA,
        _analyse,
        _build_pe,
        _record,
    )

    text = bytearray(INT3 * 0x400)
    text[: len(head)] = head
    records = _record(TEXT_RVA, TEXT_RVA + head_end, UNWIND_PRIMARY_RVA)
    for index in range(16):
        offset = 0x100 + 0x20 * index
        text[offset : offset + len(ENTRY_SHAPED)] = ENTRY_SHAPED
        records += _record(TEXT_RVA + offset, TEXT_RVA + offset + len(ENTRY_SHAPED), UNWIND_PRIMARY_RVA)
    report = _analyse(_build_pe(records, bytes(text)))
    rva = report.base_addr + TEXT_RVA
    return {f.offset - rva: [i.offset - rva for i in f.getInstructions()] for f in report.getFunctions()}


def test_a_record_overlapping_the_next_does_not_hide_the_functions_inside_it():
    """Crafted: one EndAddress stretched into the next record. .pdata is sorted and its records
    do not overlap, so the stretched one is broken and must not swallow the leaf it covers."""
    head = bytes.fromhex("4883ec28") + _call(0x4, 0x40) + bytes.fromhex("4883c428c3")
    leaf = bytes.fromhex("31c0c3")
    functions = _pdata_functions(head + bytes(0x40 - len(head)) + leaf, 0x120)

    assert 0x40 in functions


def test_branches_past_a_too_short_record_stay_in_the_function():
    """Crafted: an EndAddress cut short. A branch that is already past the record's end says
    nothing about leaving the function, so its target is no tail call."""
    head = (
        bytes.fromhex("4883ec2885c9") + bytes.fromhex("7404") + bytes.fromhex("31c0eb05") + bytes.fromhex("b801000000")
    )
    head += bytes.fromhex("85d2") + bytes.fromhex("7402") + bytes.fromhex("ffc0") + bytes.fromhex("4883c428c3")
    functions = _pdata_functions(head, 6)

    assert set(functions) & set(range(1, len(head))) == set()
    assert len(head) - 1 in functions[0]


def test_a_register_push_prologue_is_no_string_literal():
    from types import SimpleNamespace

    from smda.intel.X86Backend import X86Backend

    def stub(payload):
        data = b"\x00" * 8 + payload
        return SimpleNamespace(
            disassembly=SimpleNamespace(getBytes=lambda addr, size: data[addr - 0x1000 + 8 :][:size])
        )

    assert not X86Backend._looksLikeStringLiteral(stub(b"AWAVAUAT"), 0x1000)
    assert X86Backend._looksLikeStringLiteral(stub(b"Invalid "), 0x1000)


def test_a_long_fde_covers_an_address_past_a_short_one_nested_in_it(monkeypatch):
    import smda.common.FunctionCandidateManager as fcm

    manager = fcm.FunctionCandidateManager(SmdaConfig())
    monkeypatch.setattr(fcm, "decodeEhFrameFdeRanges", lambda *args, **kwargs: [(0, 100), (10, 10), (30, 10)])
    monkeypatch.setattr(manager, "_ehFrameSection", lambda: (0x1000, 4))
    manager.disassembly = type(
        "D", (), {"binary_info": type("B", (), {"bitness": 64})(), "getBytes": lambda *a: b"x"}
    )()
    assert manager.declaredFdeRangeContaining(50) == (0, 100)
    assert manager.declaredFdeRangeContaining(100) is None


def test_only_a_restated_frame_marks_an_fde_as_a_fragment():
    from smda.common.EhFrameDecoder import decodeEhFrameFragmentStarts
    from tests.testEhFrameCandidates import _cie, _record

    first_rules = {
        0x1000: b"\x41",  # advance_loc: a whole function
        0x2000: b"\x07\x10",  # undefined rip: glibc's clone child path inside `__clone`
        0x3000: b"\x01" + struct.pack("<Q", 0x3004),  # set_loc
        0x4000: b"\x0e\x10",  # def_cfa_offset: a .cold part restating its parent's frame
        0x5000: b"\x86\x02",  # offset rbp
    }
    stream = _cie(augmentation=b"")
    for start, rules in first_rules.items():
        body = struct.pack("<QQ", start, 0x10) + rules
        stream += _record(len(stream) + 4, body)
    assert decodeEhFrameFragmentStarts(stream, 0) == {0x2000, 0x4000, 0x5000}


def _address(offset):
    return struct.pack("<I", BASE + offset)


def _jmp(source, target):
    return bytes.fromhex("e9") + struct.pack("<i", target - (source + 5))


def _cxx_eh_image(n_try=0, n_catches=0, pushes=1):
    """0x1000 pushes a handler stub `mov eax, FuncInfo; jmp`; the FuncInfo's unwind map names
    0x1100, a function 0x2000 calls."""
    unwind_map = struct.pack("<iI", -1, BASE + 0x1100)
    try_map = struct.pack("<5I", 0, 0, 0, n_catches, BASE + 0x10000) * n_try
    return {
        0x1000: bytes.fromhex("558bec") + (bytes.fromhex("68") + _address(0x1040)) * pushes + bytes.fromhex("33c05dc3"),
        0x1040: bytes.fromhex("b8") + _address(0x2400) + _jmp(0x1045, 0x1F00),
        0x1100: bytes.fromhex("558bec8b450883c0055dc3"),
        0x1F00: bytes.fromhex("c3"),
        0x2000: bytes.fromhex("558bec") + _call(0x2003, 0x1000) + _call(0x2008, 0x1100) + bytes.fromhex("5dc3"),
        0x2400: struct.pack("<5I", 0x19930522, 1, BASE + 0x2420, n_try, BASE + 0x8000),
        0x2420: unwind_map,
        0x8000: try_map,
        0x10000: struct.pack("<4I", 0, 0, 0, BASE + 0x1100) * n_catches,
    }


def test_a_cxx_unwind_action_another_function_calls_stays_a_function():
    functions = _functions(_cxx_eh_image(), size=0x14000)

    assert 0x1100 in functions
    assert 0x1100 not in functions[0x1000]


def test_a_cxx_eh_table_with_huge_counts_is_bounded():
    start = time.process_time()
    _functions(_cxx_eh_image(n_try=1024, n_catches=1024, pushes=32), size=0x14000)

    assert time.process_time() - start < 5


def test_a_last_case_that_opens_on_a_nop_is_a_case():
    """Only fill up to an aligned entry marks the unreachable default LLVM leaves; a case can
    open on a nop."""
    dispatch = bytes.fromhex("558bec8b450883f8027707ff2485") + _address(0x1800) + bytes.fromhex("33c05dc3")
    pieces = {
        0x1000: dispatch,
        0x1020: bytes.fromhex("b8010000005dc3"),
        0x1028: bytes.fromhex("b8020000005dc3"),
        0x1030: bytes.fromhex("90b8030000005dc3"),
        0x1800: _address(0x1020) + _address(0x1028) + _address(0x1030),
        0x2000: bytes.fromhex("558bec") + _call(0x2003, 0x1000) + bytes.fromhex("5dc3"),
    }
    functions = _functions(pieces)

    assert 0x1031 not in functions and 0x1030 not in functions
    assert 0x1031 in functions[0x1000]


def test_a_tail_jump_to_an_unaligned_entry_behind_ret_and_nop_is_a_call():
    """uClibc built with gcc -Os: `__uClibc_init` ends in `pop rcx; jmp _stdio_init`, and
    `_stdio_init` sits unaligned behind the previous routine's `ret; nop`, saving registers."""
    previous = bytes.fromhex("31c0c390")
    callee = bytes.fromhex("4156415553") + bytes.fromhex("5b415d415ec3")
    tail = bytes.fromhex("51b800000000") + bytes.fromhex("59e9") + struct.pack("<i", 0x1104 - (0x1207 + 5))
    caller = _call(0x1000, 0x1200) + b"\xc3"
    functions = _functions({0x1000: caller, 0x1100: previous + callee, 0x1200: tail}, bitness=64)

    assert 0x1104 in functions
    assert 0x1104 not in functions[0x1200]


def test_a_lone_ret_an_ops_table_points_to_is_a_function():
    """`clntudp_abort` is a bare `ret` right behind the previous routine's `jmp r11`; the
    clnt_ops table in .data stores its address, so it is no dead code."""
    code = bytes.fromhex("5589e55dffe1") + b"\xc3"
    table = struct.pack("<I", BASE + 0x1006)
    functions = _functions({0x800: table, 0x1000: code})

    assert 0x1006 in functions


def test_a_jump_to_a_label_behind_a_short_jump_over_a_nop_stays_in_the_function():
    """gcc -O0 emits `jmp $+3; nop` inside a function; the label behind it opening with
    `sub esp` is not an entry the function tail-calls."""
    code = bytes.fromhex("5589e5e9") + struct.pack("<i", 3) + bytes.fromhex("eb019083ec0c83c40c5dc3")
    functions = _functions({0x1000: code})

    assert 0x100B not in functions
    assert 0x100B in functions[0x1000]


def test_a_lone_ret_right_in_front_of_the_next_function_is_a_function():
    """musl's `dummy` is a bare `ret` behind the previous routine's tail jump with the next
    function's code straight behind it; Free Pascal's dead `ret` has fill behind it."""
    code = bytes.fromhex("5589e55dffe1") + b"\xc3" + bytes.fromhex("5331c05bc3")
    functions = _functions({0x1000: code})

    assert 0x1006 in functions


def test_callee_saved_pushes_behind_a_shrink_wrapped_frame_are_no_entry():
    """clang shrink-wraps `test rdi, rdi; je` in front of `push rbp; mov rbp, rsp; push r15`:
    the frame opener is the body, and so are the pushes behind it."""
    caller = bytes.fromhex("554889e5") + _call(0x1004, 0x1100) + bytes.fromhex("5dc3")
    callee = bytes.fromhex("4885ff0f84") + struct.pack("<i", 0x1120 - 0x1109)
    callee += bytes.fromhex("554889e54157415631c0415e415f5dc3")
    functions = _functions({0x1000: caller, 0x1100: callee, 0x1120: bytes.fromhex("31c0c3")}, bitness=64)

    assert 0x1100 in functions
    assert 0x110D not in functions
