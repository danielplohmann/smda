import struct
import unittest
from unittest.mock import patch

from smda.Disassembler import Disassembler
from smda.intel.JumpTableAnalyzer import JumpTableAnalyzer
from smda.SmdaConfig import SmdaConfig


class _SwitchImage:
    """A called 32-bit function at FUNCTION whose switch ends `add esi, [esi + edx*4]; jmp esi`;
    `_head` sets up esi and edx in front of the bound check."""

    FUNCTION = 0x100
    TABLE = 0x1000
    CASES = 4
    CASE_BODY = 7  # mov eax, <case>; pop ebp; ret

    def _head(self, **kwargs):
        raise NotImplementedError

    def _code(self, bounded=True, extended=True, **kwargs):
        code = self._head(**kwargs)
        code += bytes.fromhex("80fa03") if bounded else bytes.fromhex("909090")  # cmp dl, 3
        code += bytes.fromhex("77") + bytes([3 + 3 + 2 + self.CASES * self.CASE_BODY])  # ja default
        code += bytes.fromhex("0fb6d2") if extended else bytes.fromhex("909090")  # movzx edx, dl
        code += bytes.fromhex("033496")  # add esi, dword ptr [esi + edx*4]
        code += bytes.fromhex("ffe6")  # jmp esi
        return code

    def _cases(self, code):
        first = self.FUNCTION + len(code)
        return [first + index * self.CASE_BODY for index in range(self.CASES)]

    def _report(self, called_case=False, extra=None, **kwargs):
        code = self._code(**kwargs)
        bodies = b"".join(bytes.fromhex("b8") + struct.pack("<I", case) + bytes.fromhex("5dc3") for case in range(4))
        buffer = bytearray(0x2000)
        image = code + bodies + bytes.fromhex("31c05dc3")
        buffer[self.FUNCTION : self.FUNCTION + len(image)] = image
        for offset, data in (extra or {}).items():
            buffer[offset : offset + len(data)] = data
        # a caller, so the switch is a called function
        buffer[0x10:0x16] = bytes.fromhex("e8") + struct.pack("<i", self.FUNCTION - 0x15) + bytes.fromhex("c3")
        if called_case:
            first = self._cases(code)[0]
            buffer[0x20:0x26] = bytes.fromhex("e8") + struct.pack("<i", first - 0x25) + bytes.fromhex("c3")
        buffer[self.TABLE : self.TABLE + 4 * self.CASES] = b"".join(
            struct.pack("<I", (case - self.TABLE) & 0xFFFFFFFF) for case in self._cases(code)
        )
        config = SmdaConfig()
        config.TIMEOUT = 30
        config.WITH_STRINGS = False
        config.CALCULATE_HASHING = False
        report = Disassembler(config).disassembleBuffer(bytes(buffer), 0, bitness=32)
        self.assertEqual(report.status, "ok")
        return report, self._cases(code)

    def _blocks(self, report):
        function = next(f for f in report.getFunctions() if f.offset == self.FUNCTION)
        return {block.offset for block in function.getBlocks()}


class RelativeTableThroughARegisterTest(_SwitchImage, unittest.TestCase):
    """A 32-bit switch that adds a table entry to the register holding the table's own
    address (`add esi, [esi + edx*4]; jmp esi`), with the index narrowed to a byte. No
    text pattern names this shape; the cases are only reachable through the table."""

    def _head(self):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        code += bytes.fromhex("be") + struct.pack("<I", self.TABLE)  # mov esi, table
        return code + bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]

    def test_every_case_is_a_block_of_the_switch(self):
        report, cases = self._report()

        self.assertTrue(set(cases) <= self._blocks(report))

    def test_the_text_patterns_alone_reach_no_case(self):
        """Positive control: without the evaluator the same image leaves every case out, so
        the blocks above come from it."""
        with patch.object(JumpTableAnalyzer, "_sliceTargets", return_value=[]):
            report, cases = self._report()

        self.assertFalse(set(cases) & self._blocks(report))

    def test_an_unbounded_index_reads_no_table(self):
        report, cases = self._report(bounded=False)

        self.assertFalse(set(cases) & self._blocks(report))

    def test_a_byte_compare_bounds_no_wider_index(self):
        """`cmp dl, 3` says nothing about the upper bytes of edx; only the zero extension
        makes it the index's bound."""
        report, cases = self._report(extended=False)

        self.assertFalse(set(cases) & self._blocks(report))

    def test_a_table_into_called_functions_is_a_tail_call_table(self):
        """An entry something else calls is a function of its own: the table dispatches tail
        calls, and reading it as a switch would merge those functions into this one."""
        report, cases = self._report(called_case=True)

        self.assertIn(cases[0], [function.offset for function in report.getFunctions()])
        self.assertFalse(set(cases) & self._blocks(report))

    def test_a_register_added_to_itself_does_not_grow_the_expression_without_end(self):
        from smda.intel import SliceEvaluator as module

        sizes = []
        step = module.SliceEvaluator._step

        def recording(evaluator, insn, expr):
            sizes.append(module._size(expr))
            return step(evaluator, insn, expr)

        # cmp eax, 9; ja ret; add eax, eax (x16); jmp eax; ret
        code = bytes.fromhex("83f8097722") + bytes.fromhex("01c0") * 16 + bytes.fromhex("ffe0c3")
        buffer = bytearray(0x200)
        buffer[0x100 : 0x100 + len(code)] = code
        buffer[0x10:0x16] = bytes.fromhex("e8") + struct.pack("<i", 0x100 - 0x15) + bytes.fromhex("c3")
        with patch.object(module.SliceEvaluator, "_step", recording):
            report = Disassembler(SmdaConfig()).disassembleBuffer(bytes(buffer), 0, bitness=32)
        self.assertEqual(report.status, "ok")
        self.assertTrue(sizes)
        self.assertLessEqual(max(sizes), module._MAX_SIZE)


class TableBaseThroughAFrameSlotTest(_SwitchImage, unittest.TestCase):
    """The table address is spilled to `[ebp - 4]` and read back: the slot carries it."""

    def _head(self, moved=False, between=b""):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        code += bytes.fromhex("c745fc") + struct.pack("<I", self.TABLE)  # mov dword ptr [ebp - 4], table
        if moved:
            code += bytes.fromhex("8be9")  # mov ebp, ecx
        code += between
        code += bytes.fromhex("8b75fc")  # mov esi, dword ptr [ebp - 4]
        return code + bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]

    def test_the_slot_gives_the_table(self):
        report, cases = self._report()

        self.assertTrue(set(cases) <= self._blocks(report))

    def test_a_slot_read_after_ebp_moves_is_other_memory(self):
        """Without a frame pointer ebp is an ordinary register: `[ebp - 4]` after `mov ebp, ecx`
        is not the slot written before it."""
        report, cases = self._report(moved=True)

        self.assertFalse(set(cases) & self._blocks(report))

    def test_a_store_capstone_calls_a_read_overwrites_the_slot(self):
        for name, store in (
            ("movq [ebp - 8], xmm0", "660fd645f8"),
            ("fstp dword ptr [ebp - 4]", "d95dfc"),
            ("lea eax, [ebp - 4]; mov dword ptr [eax], 0", "8d45fcc70000000000"),
        ):
            with self.subTest(name):
                report, cases = self._report(between=bytes.fromhex(store))

                self.assertFalse(set(cases) & self._blocks(report))

    def test_a_slot_written_in_front_of_a_frame_setup_is_the_old_frames(self):
        for name, setup in (("sub esp, 0x40; mov ebp, esp", "83ec408bec"), ("enter 0x40, 0", "c8400000")):
            with self.subTest(name):
                report, cases = self._report(between=bytes.fromhex(setup))

                self.assertFalse(set(cases) & self._blocks(report))


class TailCallTableBehindAnEpilogueTest(_SwitchImage, unittest.TestCase):
    """`pop ebp` in front of the jump tears the frame down: the table dispatches tail calls."""

    def _head(self):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        code += bytes.fromhex("be") + struct.pack("<I", self.TABLE)  # mov esi, table
        return code + bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]

    def _code(self, **kwargs):
        code = super()._code(**kwargs)
        return code[:-2] + bytes.fromhex("5d") + code[-2:]  # pop ebp; jmp esi

    def test_no_entry_becomes_a_block(self):
        report, cases = self._report()

        self.assertFalse(set(cases) & self._blocks(report))


class TableBaseFromAPcThunkTest(_SwitchImage, unittest.TestCase):
    """i386 PIC: `call __x86.get_pc_thunk.bx` leaves the return address in ebx, and the table
    is addressed from there."""

    THUNK = 0x1800

    def _head(self, thunk=b"\x8b\x1c\x24\xc3"):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        after_call = self.FUNCTION + len(code) + 5
        code += bytes.fromhex("e8") + struct.pack("<i", self.THUNK - after_call)  # call thunk
        code += bytes.fromhex("8db3") + struct.pack("<i", self.TABLE - after_call)  # lea esi, [ebx + table - pc]
        return code + bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]

    def test_the_thunk_gives_the_pc(self):
        report, cases = self._report(extra={self.THUNK: b"\x8b\x1c\x24\xc3"})  # mov ebx, [esp]; ret

        self.assertTrue(set(cases) <= self._blocks(report))

    def test_a_call_to_anything_else_leaves_ebx_unknown(self):
        report, cases = self._report(extra={self.THUNK: b"\x8b\x1c\x25\xc3"})  # not a thunk

        self.assertFalse(set(cases) & self._blocks(report))


class TableBaseFromACallToTheNextInstructionTest(_SwitchImage, unittest.TestCase):
    """i386 PIC without a thunk: `call $+5; pop ebx` reads the pc."""

    def _head(self, call=b"\xe8\0\0\0\0"):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        code += bytes.fromhex("6800180000")  # push 0x1800
        code += call
        pop = self.FUNCTION + len(code)
        code += bytes.fromhex("5b")  # pop ebx
        code += bytes.fromhex("8db3") + struct.pack("<i", self.TABLE - pop)  # lea esi, [ebx + table - pc]
        return code + bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]

    def test_the_pop_gives_the_pc(self):
        report, cases = self._report()

        self.assertTrue(set(cases) <= self._blocks(report))

    def test_the_bytes_of_a_call_inside_another_instruction_give_nothing(self):
        # mov dword ptr [ebp - 0x18], 0 ends in e8 00 00 00 00; the pop takes the pushed value
        report, cases = self._report(call=bytes.fromhex("c745e800000000"))

        self.assertFalse(set(cases) & self._blocks(report))

    def test_a_call_from_elsewhere_to_the_pop_gives_nothing(self):
        """The function starts with the pop and calls itself further down: the pop takes that
        call's return address, not its own."""
        base = 0x800
        dispatch = (
            bytes.fromhex("8bb493") + struct.pack("<I", base) + bytes.fromhex("01deffe6")
        )  # mov esi, [ebx + edx*4 + base]; add esi, ebx; jmp esi
        bodies = b"".join(bytes.fromhex("b8") + struct.pack("<I", case) + b"\xc3" for case in range(4))
        bodies += bytes.fromhex("31c0c3")
        bounded = bytes.fromhex("83fa0377") + bytes([len(dispatch) + 24]) + dispatch  # cmp edx, 3; ja default
        code = (
            bytes.fromhex("5b85c074") + bytes([len(bounded) + len(bodies)]) + bounded
        )  # pop ebx; test eax, eax; je recurse
        cases = [0x100 + len(code) + 6 * case for case in range(4)]
        code += bodies
        code += bytes.fromhex("e8") + struct.pack("<i", -(len(code) + 5)) + b"\xc3"  # recurse: call function
        buffer = bytearray(0x2000)
        buffer[0x100 : 0x100 + len(code)] = code
        buffer[0x10:0x16] = bytes.fromhex("e8") + struct.pack("<i", 0x100 - 0x15) + bytes.fromhex("c3")
        buffer[0x100 + base : 0x110 + base] = b"".join(struct.pack("<I", case - 0x100) for case in cases)
        report = Disassembler(SmdaConfig()).disassembleBuffer(bytes(buffer), 0, bitness=32)

        self.assertFalse(set(cases) & self._blocks(report))


class BoundCheckInALoopTest(unittest.TestCase):
    """The bound's branch jumps back over the compare, so the way into the dispatch holds it
    twice: once falling through, once taken."""

    TABLE = 0x1000

    def _blocks(self, exit_jump):
        # sub edx, 6; entry: cmp edx, 5; <exit_jump> back to the sub
        code = bytes.fromhex("83ea0683fa05") + exit_jump + bytes.fromhex("f8")
        code += bytes.fromhex("be") + struct.pack("<I", self.TABLE)  # mov esi, table
        code += bytes.fromhex("033496ffe6")  # add esi, dword ptr [esi + edx*4]; jmp esi
        cases = [0x100 + len(code) + 6 * case for case in range(6)]
        code += b"".join(bytes.fromhex("b8") + struct.pack("<I", case) + b"\xc3" for case in range(6))
        buffer = bytearray(0x2000)
        buffer[0x100 : 0x100 + len(code)] = code
        buffer[0x10:0x16] = bytes.fromhex("e8") + struct.pack("<i", 0x103 - 0x15) + bytes.fromhex("c3")
        buffer[self.TABLE : self.TABLE + 24] = b"".join(
            struct.pack("<I", case - self.TABLE & 0xFFFFFFFF) for case in cases
        )
        report = Disassembler(SmdaConfig()).disassembleBuffer(bytes(buffer), 0, bitness=32)
        blocks = {block.offset for block in report.getFunction(0x103).getBlocks()}
        return set(cases), blocks

    def test_falling_out_of_a_loop_on_above_bounds_the_index(self):
        cases, blocks = self._blocks(bytes.fromhex("77"))  # ja

        self.assertTrue(cases <= blocks)

    def test_falling_out_of_a_loop_on_below_or_equal_does_not(self):
        cases, blocks = self._blocks(bytes.fromhex("76"))  # jbe: past it the index is above 5

        self.assertFalse(cases & blocks)


if __name__ == "__main__":
    unittest.main()
