import struct
import unittest
from unittest.mock import patch

from smda.Disassembler import Disassembler
from smda.intel.JumpTableAnalyzer import JumpTableAnalyzer
from smda.SmdaConfig import SmdaConfig


class RelativeTableThroughARegisterTest(unittest.TestCase):
    """A 32-bit switch that adds a table entry to the register holding the table's own
    address (`add esi, [esi + edx*4]; jmp esi`), with the index narrowed to a byte. No
    text pattern names this shape; the cases are only reachable through the table."""

    FUNCTION = 0x100
    TABLE = 0x1000
    CASES = 4
    CASE_BODY = 7  # mov eax, <case>; pop ebp; ret

    def _code(self, bounded, extended=True):
        code = bytes.fromhex("558bec")  # push ebp; mov ebp, esp
        code += bytes.fromhex("be") + struct.pack("<I", self.TABLE)  # mov esi, table
        code += bytes.fromhex("8b5508")  # mov edx, dword ptr [ebp + 8]
        code += bytes.fromhex("80fa03") if bounded else bytes.fromhex("909090")  # cmp dl, 3
        code += bytes.fromhex("77") + bytes([3 + 3 + 2 + self.CASES * self.CASE_BODY])  # ja default
        code += bytes.fromhex("0fb6d2") if extended else bytes.fromhex("909090")  # movzx edx, dl
        code += bytes.fromhex("033496")  # add esi, dword ptr [esi + edx*4]
        code += bytes.fromhex("ffe6")  # jmp esi
        return code

    def _cases(self, code):
        first = self.FUNCTION + len(code)
        return [first + index * self.CASE_BODY for index in range(self.CASES)]

    def _report(self, bounded=True, called_case=False, extended=True):
        code = self._code(bounded, extended)
        bodies = b"".join(bytes.fromhex("b8") + struct.pack("<I", case) + bytes.fromhex("5dc3") for case in range(4))
        buffer = bytearray(0x2000)
        image = code + bodies + bytes.fromhex("31c05dc3")
        buffer[self.FUNCTION : self.FUNCTION + len(image)] = image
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


if __name__ == "__main__":
    unittest.main()
