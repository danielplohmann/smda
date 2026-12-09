#!/usr/bin/python

import logging
import unittest

from smda.cil.CilInstructionEscaper import CilInstructionEscaper
from smda.common.SmdaFunction import SmdaFunction
from smda.common.SmdaInstruction import SmdaInstruction
from smda.common.SmdaReport import SmdaReport
from smda.intel.IntelInstructionEscaper import IntelInstructionEscaper

LOG = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)-15s %(message)s")
logging.disable(logging.CRITICAL)


class DisassemblyTestSuite(unittest.TestCase):
    """Run a full example on a memory dump"""

    def testInstructionEscaping(self):
        test_data = [
            {
                "ins": (0, "55", "push", "ebp"),
                "mnemonic_group": "S",
                "escaped_operands": "REG",
            },
            {
                "ins": (1, "8365fc00", "and", "dword ptr [ebp - 4], 0"),
                "mnemonic_group": "A",
                "escaped_operands": "PTR, CONST",
            },
            {
                "ins": (2, "f30f1efa", "endbr64", ""),
                "mnemonic_group": "C",
                "escaped_operands": "",
            },
            {
                "ins": (3, "c58e5ad3", "vcvtss2sd", "xmm2, xmm14, xmm3"),
                "mnemonic_group": "X",
                "escaped_operands": "XREG, XREG, XREG",
            },
        ]
        for data in test_data:
            smda_ins = SmdaInstruction(data["ins"])
            self.assertEqual(
                smda_ins.getMnemonicGroup(IntelInstructionEscaper),
                data["mnemonic_group"],
            )
            self.assertEqual(
                smda_ins.getEscapedOperands(IntelInstructionEscaper),
                data["escaped_operands"],
            )

    def testIntelInstructionWildcarding(self):
        test_data = [
            # simple mov with IMM outside of address space
            {
                "ins": (0, "b803400080", "mov", "eax, 0x80004003"),
                "lower": 0x63300000,
                "upper": 0x63400000,
                "expected_bin": "b803400080",
                "bitness": 32,
                "expected_opc": "b8????????",
            },
            # simple mov with IMM within address space
            {
                "ins": (0, "ba2c893863", "mov", "edx, 0x6338892c"),
                "lower": 0x63300000,
                "upper": 0x63400000,
                "expected_bin": "ba????????",
                "bitness": 32,
                "expected_opc": "ba????????",
            },
            # mov with with address calc within address space
            {
                "ins": (0, "0fb681808f3b63", "mov", "eax, byte ptr [ecx + 0x633b8f80]"),
                "lower": 0x63300000,
                "upper": 0x63400000,
                "expected_bin": "0fb681????????",
                "bitness": 32,
                "expected_opc": "0fb6??????????",
            },
            # jump table calculation
            {
                "ins": (0, "ff2485788f3b63", "jmp", "dword ptr [eax*4 + 0x633b8f78]"),
                "lower": 0x63300000,
                "upper": 0x63400000,
                "expected_bin": "ff2485????????",
                "bitness": 32,
                "expected_opc": "ff????????????",
            },
            # should only wildcard last part as escaper doesn't know address space
            {
                "ins": (
                    0,
                    "c705ac974a00ac974a00",
                    "mov",
                    "dword ptr [0x4a97ac], 0x4a97ac",
                ),
                "lower": None,
                "upper": None,
                "expected_bin": "c705ac974a00????????",
                "bitness": 32,
                "expected_opc": "c7??????????????????",
            },
            # should escape both operands
            {
                "ins": (
                    0,
                    "c705ac974a00ac974a00",
                    "mov",
                    "dword ptr [0x4a97ac], 0x4a97ac",
                ),
                "lower": 0x400000,
                "upper": 0x4F0000,
                "expected_bin": "c705????????????????",
                "bitness": 32,
                "expected_opc": "c7??????????????????",
            },
            # should escape from the right side and only blank out one, despite finding two matches for the pattern
            {
                "ins": (0, "010505050505", "add", "dword ptr [0x5050505], eax"),
                "lower": 0x400000,
                "upper": 0x4F0000,
                "expected_bin": "0105????????",
                "bitness": 32,
                "expected_opc": "01??????????",
            },
            # should escape from the right side and only blank out one, despite finding two matches for the pattern
            {
                "ins": (
                    0,
                    "0f101515151515",
                    "movups",
                    "xmm2, xmmword ptr [0x15151515]",
                ),
                "lower": 0x400000,
                "upper": 0x4F0000,
                "expected_bin": "0f1015????????",
                "bitness": 32,
                "expected_opc": "0f10??????????",
            },
            # should ignore prefixes while wildcarding
            {
                "ins": (
                    0,
                    "666666660f008000224000",
                    "sldt",
                    "word ptr [rax + 0x402200]",
                ),
                "lower": 0x400000,
                "upper": 0x4F0000,
                "expected_bin": "666666660f0080????????",
                "bitness": 32,
                "expected_opc": "666666660f00??????????",
            },
            # should ignore prefixes and REX while wildcarding
            {
                "ins": (
                    0,
                    "66666666480f008000224000",
                    "sldt",
                    "word ptr [rax + 0x402200]",
                ),
                "lower": 0x400000,
                "upper": 0x4F0000,
                "expected_bin": "66666666480f0080????????",
                "bitness": 64,
                "expected_opc": "66666666480f00??????????",
            },
            # movabs with a 64-bit absolute memory offset should wildcard all 8 offset bytes
            {
                "ins": (
                    0,
                    "48a10000000000004000",
                    "movabs",
                    "rax, qword ptr [0x40000000000000]",
                ),
                "lower": None,
                "upper": None,
                "expected_bin": "48a1????????????????",
                "bitness": 64,
                "expected_opc": "48a1????????????????",
            },
            # same 64-bit absolute memory offset behavior for the store form
            {
                "ins": (
                    0,
                    "48a30000000000004000",
                    "movabs",
                    "qword ptr [0x40000000000000], rax",
                ),
                "lower": None,
                "upper": None,
                "expected_bin": "48a3????????????????",
                "bitness": 64,
                "expected_opc": "48a3????????????????",
            },
            # LOCK (0xf0) is a prefix: opcode-only escaping must keep the prefix AND the
            # real opcode byte, wildcarding only the operand bytes (previously 0xf0 was
            # treated as the opcode itself, wildcarding the real opcode)
            {
                "ins": (
                    0,
                    "f0010578563412",
                    "lock add",
                    "dword ptr [0x12345678], eax",
                ),
                "lower": 0x12000000,
                "upper": 0x13000000,
                "expected_bin": "f00105????????",
                "bitness": 32,
                "expected_opc": "f001??????????",
            },
            # a full 64-bit immediate ("movabs reg, imm64") landing inside the mapped image's
            # address range must be fully escaped, not truncated to its first 8 hex digits and
            # left un-escaped (the previous regex/struct.pack("I", ...) could not match or pack
            # anything wider than 32 bits)
            {
                "ins": (0, "48b83412004001000000", "movabs", "rax, 0x140001234"),
                "lower": 0x140001000,
                "upper": 0x140002000,
                "expected_bin": "48b8????????????????",
                "bitness": 64,
                "expected_opc": "48b8????????????????",
            },
        ]
        for data in test_data:
            smda_report = SmdaReport()
            smda_report.bitness = data["bitness"]
            smda_function = SmdaFunction(smda_report=smda_report)
            smda_ins = SmdaInstruction(data["ins"], smda_function=smda_function)
            self.assertEqual(
                smda_ins.getEscapedBinary(
                    IntelInstructionEscaper,
                    lower_addr=data["lower"],
                    upper_addr=data["upper"],
                ),
                data["expected_bin"],
            )
            self.assertEqual(
                smda_ins.getEscapedToOpcodeOnly(IntelInstructionEscaper),
                data["expected_opc"],
            )

    def testIntelEscapeOperandsHandlesPrefixedMnemonic(self):
        # capstone reports a bnd-prefixed call as mnemonic "bnd call"; offsets_only mode must
        # still recognize it as a call and collapse the operand to OFFSET, not escape "0x1010"
        # as a bare constant.
        smda_ins = SmdaInstruction((0, "f2e80b100000", "bnd call", "0x1010"))
        self.assertEqual(IntelInstructionEscaper.escapeOperands(smda_ins, offsets_only=True), "OFFSET")

    def testIntelEscapeBinaryHandlesPrefixedMnemonic(self):
        # the relative displacement of a bnd-prefixed call must still be wildcarded like a
        # plain call, not left as raw, un-escaped bytes.
        smda_ins = SmdaInstruction((0, "f2e80b100000", "bnd call", "0x1010"))
        self.assertEqual(IntelInstructionEscaper.escapeBinary(smda_ins), "f2e8????????")

    def testIntelEscapeBinaryValuePreservesTwoOccurrenceBehavior(self):
        value = 0x01010101
        self.assertEqual(
            IntelInstructionEscaper.escapeBinaryValue(None, "aa01010101bb01010101cc", value),
            "aa????????bb????????cc",
        )
        self.assertEqual(
            IntelInstructionEscaper.escapeBinaryValue(None, "0101010101", value),
            "01????????",
        )

    def testCilInstructionWildcarding(self):
        test_data = [
            # call MemberRef
            {
                "ins": (0, "280a000006", "call", "SomeFunc"),
                "expected_bin": "28??????06",
                "expected_bin_intraprocedural": "28??????06",
                "expected_opc": "28????????",
                "bitness": 32,
            },
            {
                "ins": (0, "6fbb00000a", "callvirt", "SomeFunc"),
                "expected_bin": "6f??????0a",
                "expected_bin_intraprocedural": "6f??????0a",
                "expected_opc": "6f????????",
                "bitness": 32,
            },
            {
                "ins": (0, "2d3a", "brtrue.s", "0x5994"),
                "expected_bin": "2d3a",
                "expected_bin_intraprocedural": "2d??",
                "expected_opc": "2d??",
                "bitness": 32,
            },
            {
                "ins": (
                    0,
                    "450300000002000000060000000a000000",
                    "switch",
                    "[(0D50), (0D54), (0D58)]",
                ),
                "expected_bin": "450300000002000000060000000a000000",
                "expected_bin_intraprocedural": "45????????????????????????????????",
                "expected_opc": "45????????????????????????????????",
                "bitness": 32,
            },
            {
                "ins": (0, "20c48efb0e", "ldc.i4", "0xefb8ec4"),
                "expected_bin": "20c48efb0e",
                "expected_bin_intraprocedural": "20c48efb0e",
                "expected_opc": "20????????",
                "bitness": 32,
            },
        ]
        for data in test_data:
            smda_report = SmdaReport()
            smda_report.bitness = data["bitness"]
            smda_function = SmdaFunction(smda_report=smda_report)
            smda_ins = SmdaInstruction(data["ins"], smda_function=smda_function)
            self.assertEqual(CilInstructionEscaper.escapeToOpcodeOnly(smda_ins), data["expected_opc"])
            self.assertEqual(CilInstructionEscaper.escapeBinary(smda_ins), data["expected_bin"])
            self.assertEqual(
                CilInstructionEscaper.escapeBinary(smda_ins, escape_intraprocedural_jumps=True),
                data["expected_bin_intraprocedural"],
            )


class SmdaEscaperRangeTestSuite(unittest.TestCase):
    """Escaping must survive operand values no real instruction can encode.

    Both escape helpers pack the parsed value as "<I" and fall back to "<Q"; the
    operand regexes accept a hex literal of any length, so a crafted report can carry
    one that fits neither. These reach getPicHash from SmdaReport.fromDict.
    """

    def test_escape_binary_value_tolerates_a_value_wider_than_64_bits(self):
        smda_ins = SmdaInstruction([0x1000, "b800000000", "mov", "eax, 0x0"])
        sequence = smda_ins.bytes
        self.assertEqual(sequence, IntelInstructionEscaper.escapeBinaryValue(smda_ins, sequence, 2**64))
        self.assertEqual(sequence, IntelInstructionEscaper.escapeBinaryValue(smda_ins, sequence, 2**96))

    def test_escape_binary_value_still_wildcards_values_that_fit(self):
        smda_ins = SmdaInstruction([0x1000, "b8efbeadde", "mov", "eax, 0xdeadbeef"])
        escaped = IntelInstructionEscaper.escapeBinaryValue(smda_ins, smda_ins.bytes, 0xDEADBEEF)
        self.assertEqual("b8????????", escaped)

    def test_escape_binary_ptr_ref_tolerates_a_displacement_wider_than_64_bits(self):
        smda_ins = SmdaInstruction([0x1000, "8b0500104000", "mov", "eax, dword ptr [0xffffffffffffffffff]"])
        self.assertEqual(smda_ins.bytes, IntelInstructionEscaper.escapeBinaryPtrRef(smda_ins))


if __name__ == "__main__":
    unittest.main()


class Moffs64TestSuite(unittest.TestCase):
    """The byte-level moffs64 test must agree with capstone's disp_size."""

    def test_matches_capstone_disp_size(self):
        import itertools

        from capstone import CS_ARCH_X86, CS_MODE_64, Cs

        from smda.intel.IntelInstructionEscaper import _hasMoffs64

        capstone = Cs(CS_ARCH_X86, CS_MODE_64)
        capstone.detail = True
        prefixes = [b"", b"\x48", b"\x67", b"\x66", b"\x64", b"\x2e\x48", b"\x48\x2e", b"\x67\x48", b"\xf3\x41"]
        opcodes = [b"\xa0", b"\xa1", b"\xa2", b"\xa3", b"\x8b\x04\x25", b"\x89\x04\x25", b"\xa4"]
        checked = 0
        for prefix, opcode in itertools.product(prefixes, opcodes):
            decoded = next(capstone.disasm(prefix + opcode + bytes(range(1, 9)) + b"\x90" * 4, 0x1000), None)
            if decoded is None:
                continue
            stored = bytes(decoded.bytes)
            self.assertEqual(decoded.disp_size == 8, _hasMoffs64(stored.hex()), stored.hex())
            checked += 1
        self.assertGreater(checked, 40)

    def test_leaves_wait_prefixed_bytes_to_capstone(self):
        from smda.intel.IntelInstructionEscaper import _hasMoffs64

        self.assertIsNone(_hasMoffs64("9b48a10807060504030201"))
        self.assertFalse(_hasMoffs64("48a1080706"))
