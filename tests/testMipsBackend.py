import json
import logging
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import lief
from capstone import CS_ARCH_MIPS, CS_MODE_BIG_ENDIAN, CS_MODE_MIPS64, Cs

from smda.Disassembler import Disassembler
from smda.mips.dataflow import SliceEvaluator
from smda.mips.definitions import (
    CALL_MNEMONICS,
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_END,
    FLOW_JUMP,
    FLOW_JUMP_REG,
    FLOW_RETURN,
    branchTarget,
    flowOf,
    jumpTarget,
    looksLikeMips,
    movesStackForCall,
)
from smda.mips.FunctionCandidateManager import FunctionCandidateManager
from smda.mips.MipsBackend import MipsBackend
from smda.mips.MipsInstructionEscaper import MipselInstructionEscaper, MipsInstructionEscaper
from smda.SmdaConfig import SmdaConfig
from smda.utility.ElfFileLoader import _resolve_elf_machine

LOG = logging.getLogger(__name__)
logging.disable(logging.CRITICAL)

FIXTURE_DIR = Path(__file__).resolve().parent
GROUND_TRUTH = json.loads((FIXTURE_DIR / "mips_ground_truth.json").read_text())
FIXTURES = {name: entry for name, entry in GROUND_TRUTH.items() if name != "source"}


def _decode(name):
    return bytes(byte ^ (index % 256) for index, byte in enumerate((FIXTURE_DIR / name).read_bytes()))


def _disassemble(name):
    config = SmdaConfig()
    config.TIMEOUT = 120
    return Disassembler(config).disassembleUnmappedBuffer(_decode(name))


def _ins(word, byteorder="big"):
    """A report instruction stand-in for `word`, with capstone's own mnemonic and operands."""
    decoded = next(Cs(CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN).disasm(word.to_bytes(4, "big"), 0x400000))
    return SimpleNamespace(bytes=word.to_bytes(4, byteorder).hex(), mnemonic=decoded.mnemonic, operands=decoded.op_str)


class MipsGroundTruthTest(unittest.TestCase):
    """Stripped builds against the function starts of their unstripped twins' symbol tables."""

    @classmethod
    def setUpClass(cls):
        cls.reports = {name: _disassemble(name) for name in FIXTURES}

    def testFunctionStartsMatchTheSymbolTable(self):
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                report = self.reports[name]
                self.assertEqual(report.status, "ok")
                self.assertEqual((report.architecture, report.bitness), tuple(truth["architecture"]))
                found = {function.offset for function in report.getFunctions()}
                expected = set(truth["functions"])
                self.assertEqual(sorted(expected - found), [])
                # what is reported beyond the symbols are the lazy-binding stubs
                beyond = sorted(found - expected)
                self.assertTrue(
                    all(any(low <= start < high for low, high in truth["stubs"]) for start in beyond), beyond
                )

    def testEveryInstructionIsFourBytesAndBelongsToOneFunction(self):
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                seen = set()
                for function in report.getFunctions():
                    for instruction in function.getInstructions():
                        self.assertEqual(len(instruction.bytes), 8)
                        self.assertEqual(instruction.offset % 4, 0)
                        self.assertNotIn(instruction.offset, seen)
                        seen.add(instruction.offset)

    def testABranchKeepsItsDelaySlotInItsBlock(self):
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                escaper = report.getInstructionEscaper()
                for function in report.getFunctions():
                    for block in function.getBlocks():
                        instructions = list(block.getInstructions())
                        for position, instruction in enumerate(instructions):
                            is_call = instruction.mnemonic in CALL_MNEMONICS
                            if instruction.getMnemonicGroup(escaper) == "C" and not is_call:
                                # the transfer is the last but one: its delay slot runs first
                                self.assertEqual(position, len(instructions) - 2, hex(instruction.offset))

    def testSwitchTablesAreFollowed(self):
        for name, truth in FIXTURES.items():
            for function_start, blocks in truth.get("switch_functions", {}).items():
                with self.subTest(fixture=name, function=function_start):
                    function = self.reports[name].getFunction(int(function_start, 16))
                    self.assertGreaterEqual(function.num_blocks, blocks)

    def testFunctionsAreCoveredWhole(self):
        # computed goto labels, the code behind an alloca and the cases of an unbounded switch
        for name, truth in FIXTURES.items():
            for function_start, size in truth.get("whole_functions", {}).items():
                with self.subTest(fixture=name, function=function_start):
                    start = int(function_start, 16)
                    function = self.reports[name].getFunction(start)
                    offsets = sorted(instruction.offset for instruction in function.getInstructions())
                    self.assertEqual(offsets, list(range(start, start + size, 4)))

    def testACallbackFromTheCallersFrameIsNotResolved(self):
        # the slot it is loaded from has the number of one the function writes a constant to
        for name, truth in FIXTURES.items():
            for function_start, targets in truth.get("call_targets", {}).items():
                with self.subTest(fixture=name, function=function_start):
                    function = self.reports[name].getFunction(int(function_start, 16))
                    found = {target for targets_of in function.outrefs.values() for target in targets_of}
                    self.assertEqual(sorted(found), targets)

    def testReportInstructionsDecodeAgain(self):
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                function = max(report.getFunctions(), key=lambda function: function.num_instructions)
                for instruction in function.getInstructions():
                    if instruction.mnemonic.startswith("c."):
                        # capstone 5 does not decode a compare into $fcc1..7; the backend names it
                        continue
                    detailed = instruction.getDetailed()
                    self.assertEqual(detailed.address, instruction.offset)
                    self.assertEqual(detailed.mnemonic, instruction.mnemonic)

    def testCallsAndReturnsAreCounted(self):
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                self.assertGreater(sum(function.num_calls for function in report.getFunctions()), 0)
                self.assertGreater(sum(function.num_returns for function in report.getFunctions()), 0)

    def testImportStubsAreApiThunks(self):
        for name, truth in FIXTURES.items():
            if not truth["stubs"]:
                continue
            with self.subTest(fixture=name):
                thunks = [function for function in self.reports[name].getFunctions() if function.isApiThunk()]
                self.assertTrue(thunks)
                for function in thunks:
                    self.assertTrue(any(low <= function.offset < high for low, high in truth["stubs"]))


class MipsMiraiTest(unittest.TestCase):
    """The two bundled stripped Mirai builds, one per byte order."""

    def testBothByteOrdersAreDisassembled(self):
        # two builds of their own, not one source in two byte orders: the counts differ
        for name, architecture, functions in (("mirai_mips_xored", "mips", 142), ("mirai_mipsel_xored", "mipsel", 146)):
            report = _disassemble(name)
            self.assertEqual(report.status, "ok")
            self.assertEqual((report.architecture, report.bitness), (architecture, 32))
            self.assertEqual(report.num_functions, functions)

    def testAHeaderlessBufferIsRoutedByItsReturns(self):
        for name, architecture in (("mirai_mips_xored", "mips"), ("mirai_mipsel_xored", "mipsel")):
            binary = lief.parse(_decode(name))
            text = bytes(binary.get_section(".text").content)
            self.assertEqual(looksLikeMips(text), architecture)
            report = Disassembler(SmdaConfig()).disassembleBuffer(text, 0x400000)
            self.assertEqual(report.status, "ok")
            self.assertEqual(report.architecture, architecture)
            self.assertGreater(report.num_functions, 100)

    def testOtherCodeIsNotTakenForMips(self):
        for name in ("mirai_x64_xored", "mirai_arm_xored"):
            text = bytes(lief.parse(_decode(name)).get_section(".text").content)
            self.assertIsNone(looksLikeMips(text))


class MipsBufferTest(unittest.TestCase):
    @staticmethod
    def _report(words, bitness=32):
        code = b"".join(word.to_bytes(4, "big") for word in words)
        return Disassembler(SmdaConfig()).disassembleBuffer(code, 0x400000, bitness=bitness, architecture="mips")

    def testAnExpressionThatDoublesIsGivenUp(self):
        # sll $v0, $a0, 2; addu $v0, $v0, $v1; 14 times addu $v0, $v0, $v0; lw $v0, 0($v0); jr $v0
        doubling = [0x27BDFFE0, 0x3C030040, 0x00041080, 0x00431021, *[0x00421021] * 14]
        started = time.monotonic()
        report = self._report([*doubling, 0x8C420000, 0x00400008, 0x00000000, 0x03E00008, 0x27BD0020])
        self.assertEqual(report.status, "ok")
        self.assertLess(time.monotonic() - started, 5)

    def testAnExpressionThatDoublesOnTheWayToASharedJumpIsGivenUp(self):
        # two table bases meet; 25 times addu $s1, $s1, $s1; sltiu $v1, $s1, 4; beqz $v1, out;
        # sll $v0, $s1, 2; addu $v0, $v0, $a3; lw $v0, 0($v0); jr $v0
        bases = [0x14C00004, 0, 0x3C070040, 0x10000003, 0x24E700EC, 0x3C070040, 0x24E700FC]
        jump = [0x2E230004, 0x10600016, 0, 0x00111080, 0x00471021, 0x8C420000, 0x00400008, 0]
        cases = [word for value in range(8) for word in (0x1000000F - 2 * value, 0x24020000 | value)]
        table = [0x4000A4 + 8 * index for index in range(8)]
        words = [0x27BDFFE0, *bases, *[0x02318821] * 25, *jump, *cases, 0x03E00008, 0x27BD0020, *table, 0, 0]
        started = time.monotonic()
        report = self._report(words)
        self.assertEqual(report.status, "ok")
        self.assertLess(time.monotonic() - started, 5)

    def testABoundCheckOnWhatDoublesIsGivenUp(self):
        # 40 times addu $v0, $v0, $v0; sltiu $v1, $v0, 5; beqz $v1, out; a table jump on $a0
        table_jump = [0x00044080, 0x3C010040, 0x24210100, 0x01014021, 0x8D080000, 0x01000008, 0x00000000]
        words = [0x27BDFFE0, *[0x00421021] * 40, 0x2C430005, 0x10600008, 0x00000000, *table_jump]
        started = time.monotonic()
        report = self._report([*words, 0x03E00008, 0x27BD0020])
        self.assertEqual(report.status, "ok")
        self.assertLess(time.monotonic() - started, 5)

    def testAWalkFromAWriterGivesUpOnWhatIsNoConstant(self):
        # two ways meet in front of a dispatch off $v1, each behind 60 times addu $v1, $v1, $a1
        chain = [0x00651821] * 60
        jump = [0x2C810004, 0x10200006, 0, 0x00041080, 0x00431021, 0x8C420000, 0x00400008, 0]
        words = [0x27BDFFE0, *chain, 0x14C0003D, 0, *chain, *jump, 0x03E00008, 0x27BD0020]
        nested = []
        step = SliceEvaluator._step

        def counted(evaluator, *args):
            if evaluator._outer is not None:
                nested.append(args[0])
            return step(evaluator, *args)

        with patch.object(SliceEvaluator, "_step", counted):
            self._report(words)
        # a constant takes a handful of instructions: neither walk goes up its whole chain
        self.assertLessEqual(len(nested), 32)

    def testAWriterInTheDelaySlotOfALikelyBranchIsNoConstantWhereWaysMeet(self):
        # lui/addiu $v1, T; beql $a1, $zero, M; addiu $v1, 16; beql $a2, $zero, M; addiu $v1, 16; b out
        # M: the table read is T + 16 whichever branch was taken, and never T + 32
        head = [0x27BDFFE0, 0x2C810004, 0x1020002D, 0x00042080, 0x14E0000D, 0]
        ways = [0x3C030040, 0x246300C8, 0x50A00005, 0x24630010, 0x50C00003, 0x24630010, 0x10000023, 0]
        reads = [0x00641821, 0x8C620000, 0x10000005, 0, 0x3C030040, 0x246300E8, 0x00641821, 0x8C620000]
        cases = [word for value in range(12) for word in (0x10000017 - 2 * value, 0x24020000 | value)]
        table = [0x400060 + 8 * index for index in range(12)]
        function = self._report(
            [*head, *ways, *reads, 0x00400008, 0, *cases, 0x03E00008, 0x27BD0020, *table, 0, 0]
        ).getFunction(0x400000)
        self.assertEqual(function.blockrefs[0x400058], table[4:])

    def testACaseBetweenWhereWaysMeetAndTheirJumpEndsTheAskingPerWayIn(self):
        # three table reads run into `M: nop; X: nop; jr $v0`, and the first table decoded has X as a case
        head = [0x27BDFFE0, 0x2C810004, 0x10200031, 0x00042080, 0x14E0000F, 0, 0x14C00007, 0]
        reads = [
            word
            for low, leave in ((0xF8, 0x1000000B), (0xD8, 0x10000005), (0xE8, 0))
            for word in (0x3C030040, 0x24630000 | low, 0x00641821, 0x8C620000, leave, 0)
        ]
        cases = [word for value in range(12) for word in (0x10000017 - 2 * value, 0x24020000 | value)]
        tables = [0x4000B0, 0x4000B8, 0x4000C0, 0x4000C8, 0x400090, 0x400098, 0x4000A0, 0x4000A8]
        report = self._report(
            [*head, *reads[:-2], 0, 0, 0x00400008, 0, *cases, 0x03E00008, 0x27BD0020]
            + [*tables, 0x400064, 0x400078, 0x400080, 0x400088, 0, 0]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.getFunction(0x400000).num_instructions, 44)

    def testEntriesForAnUnreachableDefaultAreNotEachLookedPastAgain(self):
        # a table without bound of 4096 entries: every 64th a case, the others the next function
        jump = [0x00041080, 0x3C010040, 0x24210054, 0x00220821, 0x8C210000, 0x00200008, 0]
        cases = [0x10000003, 0x24020000, 0x10000001, 0x24020001, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        table = [0x400048 if index % 64 else 0x40002C + 8 * (index // 64 % 2) for index in range(4096)]
        words = [0x27BDFFE0, 0xAFBF001C, 0x0C100012, 0, *jump, *cases, 0x27BDFFE0, 0x03E00008, 0x27BD0020, *table]
        read = []
        evaluate = SliceEvaluator._evaluate

        def counted(evaluator, *args):
            read.append(args[1])
            return evaluate(evaluator, *args)

        with patch.object(SliceEvaluator, "_evaluate", counted):
            report = self._report(words)
        self.assertEqual(self._sizes(report), [(0x400000, 18), (0x400048, 3)])
        self.assertLess(len(read), 32 * len(table))

    def testACallOfTheNextFunctionNamesIt(self):
        # addiu $sp, -32; sw $ra; jal next; nop; next: addiu $sp, -32; jr $ra; addiu $sp, 32
        report = self._report([0x27BDFFE0, 0xAFBF001C, 0x0C100004, 0x00000000, 0x27BDFFE0, 0x03E00008, 0x27BD0020])
        self.assertEqual(sorted(function.offset for function in report.getFunctions()), [0x400000, 0x400010])

    def testIndexedLoadsOffT0AreNotBranches(self):
        # capstone 5 reads `lwxc1 $f2, $t1($t0)` and `swxc1` as bc3t; then `jr.hb $ra`
        function = self._report([0x27BDFFE0, 0x4D090080, 0x4D091008, 0x03E00408, 0x27BD0020]).getFunction(0x400000)
        instructions = [(instruction.mnemonic, instruction.operands) for instruction in function.getInstructions()]
        self.assertEqual(instructions[1:3], [("lwxc1", "$f2, $t1($t0)"), ("swxc1", "$f2, $t1($t0)")])
        self.assertEqual(function.num_blocks, 1)
        self.assertEqual(function.num_returns, 1)

    def testABranchIntoADelaySlotStartsABlockThere(self):
        # addiu $sp, -32; beqz $a0, L; nop; beqz $a1, M; L: li $v0, 7; addiu $v0, 1; M: jr $ra; addiu $sp, 32
        report = self._report(
            [0x27BDFFE0, 0x10800002, 0x00000000, 0x10A00002, 0x24020007, 0x24420001, 0x03E00008, 0x27BD0020]
        )
        function = report.getFunction(0x400000)
        self.assertEqual(function.num_instructions, 8)
        self.assertIn(0x400010, function.blocks)

    def testALeafBehindACallThatNeverReturnsIsItsOwnFunction(self):
        # die: b die; f keeps a frame pointer and ends in `jal die`; a leaf that saves nothing follows
        die = [0x1000FFFF, 0x00000000]
        caller = [0x27BDFFE0, 0xAFBF001C, 0xAFBE0018, 0x03A0F025, 0x0C100000, 0x00000000]
        leaf = [0x27BDFFD0, 0x24820001, 0xAFA40000, 0xAFA20004, 0x8FA30000, 0x00031040, 0x00431021, 0xAFA20008]
        report = self._report([*die, *caller, *leaf, 0x8FA20008, 0x27BD0030, 0x03E00008, 0x00621021])
        self.assertEqual(report.getFunction(0x400008).num_instructions, 6)
        self.assertEqual(report.getFunction(0x400020).num_instructions, 12)

    def testACaseThatOpensItsOwnFrameStaysInTheSwitch(self):
        # f jumps through a table nothing bounds; its second case opens a frame and calls ext
        dispatch = [0x00040880, 0x3C020040, 0x00220821, 0x8C210100, 0x00200008, 0x00000000]
        framed = [0x27BDFFE0, 0xAFBF001C, 0xAFB00018, 0x0C100014, 0x00A08025, 0x8FBF001C, 0x8FB00018]
        cases = [0x03E00008, 0x24A20001, *framed, 0x03E00008, 0x27BD0020, 0, 0x03E00008, 0x38A2000F]
        ext = [0x03E00008, 0x00000000]
        caller = [0x27BDFFE0, 0xAFBF001C, 0x0C100000, 0x00000000, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        code = [*dispatch, *cases, *ext, *caller]
        table = [0x400018, 0x400020, 0x400048, 0x400018, 0x400048, 0x400020]
        report = self._report([*code, *[0] * (64 - len(code)), *table])
        self.assertEqual(sorted(function.offset for function in report.getFunctions()), [0x400000, 0x400050, 0x400058])
        self.assertEqual(sorted(report.getFunction(0x400000).blocks), [0x400000, 0x400018, 0x400020, 0x400048])

    # a bound check, a table jump over three cases, the return; the table of the cases behind it
    _CASES = [0x10000004, 0x24020001, 0x10000002, 0x24020002, 0x24020003]

    def testFpIsAPlainRegisterWithoutAFramePointer(self):
        # lui $fp, tab; addiu $fp; addu $fp, $fp, $a0; lw $v0, 0($fp); jr $v0 in a function that never sets $fp to $sp
        head = [0x27BDFFE0, 0xAFBE001C, 0x2C820003, 0x1040000C, 0x00042080]
        jump = [0x3C1E0040, 0x27DE004C, 0x03C4F021, 0x8FC20000, 0x00400008, 0x00000000]
        tail = [0x8FBE001C, 0x03E00008, 0x27BD0020, 0x0040002C, 0x00400034, 0x0040003C]
        function = self._report([*head, *jump, *self._CASES, *tail]).getFunction(0x400000)
        self.assertEqual(sorted(function.blocks), [0x400000, 0x400014, 0x40002C, 0x400034, 0x40003C, 0x400040])

    def testARegisterWrittenAgainLaterKeepsItsValueUntilThen(self):
        # lui $s0, tab; addiu $v0, $s0, lo; lui $s0, 0x50: the table address is the first $s0
        head = [0x27BDFFE0, 0xAFB0001C, 0x2C820003, 0x1040000D, 0x00042080]
        jump = [0x3C100040, 0x26020050, 0x3C100050, 0x00441021, 0x8C420000, 0x00400008, 0x00000000]
        tail = [0x8FB0001C, 0x03E00008, 0x27BD0020, 0x00400030, 0x00400038, 0x00400040]
        function = self._report([*head, *jump, *self._CASES, *tail]).getFunction(0x400000)
        self.assertEqual(sorted(function.blocks), [0x400000, 0x400014, 0x400030, 0x400038, 0x400040, 0x400044])

    def testAnIndexZeroExtendedOnMips64IsFollowed(self):
        # sltiu; beqz; dsll32 $a1, $a1, 0; dsrl32 $a1, $a1, 0; dsll $a1, $a1, 3; a table of 64-bit entries
        head = [0x67BDFFE0, 0x2CA20003, 0x1040000E, 0x0005283C, 0x0005283E, 0x000528F8]
        jump = [0x3C020040, 0x64420050, 0x0045102D, 0xDC420000, 0x00400008, 0x00000000]
        tail = [0x03E00008, 0x67BD0020, 0, 0, 0x00400030, 0, 0x00400038, 0, 0x00400040]
        function = self._report([*head, *jump, *self._CASES, *tail], bitness=64).getFunction(0x400000)
        self.assertEqual(sorted(function.blocks), [0x400000, 0x400010, 0x400030, 0x400038, 0x400040, 0x400044])

    def testAnIndexZeroExtendedUnderA32BitAddressMaskIsFollowed(self):
        # the same shifts in n32 code: registers are 64 bits wide where addresses are 32
        head = [0x27BDFFE0, 0x2CA20003, 0x1040000E, 0x0005283C, 0x0005283E, 0x00052880]
        jump = [0x3C020040, 0x2442004C, 0x00451021, 0x8C420000, 0x00400008, 0x00000000]
        tail = [0x03E00008, 0x27BD0020, 0x00400030, 0x00400038, 0x00400040]
        function = self._report([*head, *jump, *self._CASES, *tail]).getFunction(0x400000)
        self.assertEqual(sorted(function.blocks), [0x400000, 0x400010, 0x400030, 0x400038, 0x400040, 0x400044])

    def testAKeptRegisterSetBehindItsUseIsStillFollowed(self):
        # b init; 110 times addiu; body: move $t9, $s0; jalr $t9; ...; init: lui $s0; addiu $s0, target; b body
        head = [0x27BDFFE0, 0xAFBF001C, 0xAFB00018, 0x10000077, 0, *[0x24840001] * 110]
        body = [0x0200C825, 0x0320F809, 0, 0x8FBF001C, 0x8FB00018, 0x03E00008, 0x27BD0020, 0]
        init = [0x3C100040, 0x261001FC, 0x1000FF87, 0, 0x03E00008, 0x24020007]
        function = self._report([*head, *body, *init]).getFunction(0x400000)
        self.assertEqual(function.outrefs.get(0x4001D0), [0x4001FC])

    def testAConstantCaseBehindAHoleInTheTableIsKept(self):
        # li $v1, 5; sll; lui/addiu $v0, table; addu; lw; jr $v0 over {4 cases, 0, the case taken}
        jump = [0x24030005, 0x00031880, 0x3C020040, 0x24420050, 0x00621021, 0x8C420000, 0x00400008, 0]
        cases = [0x10000008, 0x24020001, 0x10000006, 0x24020002, 0x10000004, 0x24020003, 0x10000002, 0x24020004]
        tail = [0x24020005, 0x03E00008, 0x27BD0020]
        table = [0x00400024, 0x0040002C, 0x00400034, 0x0040003C, 0, 0x00400044]
        # a raw buffer has no read-only data to tell from variables
        with patch.object(FunctionCandidateManager, "isLoadTimeConstant", return_value=True):
            function = self._report([0x27BDFFE0, *jump, *cases, *tail, *table]).getFunction(0x400000)
        self.assertEqual(
            sorted(function.blocks), [0x400000, 0x400024, 0x40002C, 0x400034, 0x40003C, 0x400044, 0x400048]
        )

    def testAFunctionThatCallsItselfIsStillEnteredWithItsAddressInT9(self):
        # lui/addiu $v0, table - f; addu $s1, $v0, $t9; a switch on a table at $s1; elsewhere `bal f`
        head = [0x3C020000, 0x24420070, 0x27BDFFE0, 0xAFBF001C, 0xAFB10018, 0x10A00009, 0x00598821]
        jump = [0x2C810003, 0x1020000F, 0, 0x00040880, 0x00310821, 0x8C210000, 0x00200008, 0]
        again = [0x0411FFF0, 0x24050001, 0x10000006, 0]
        tail = [0x8FBF001C, 0x8FB10018, 0x03E00008, 0x27BD0020, 0x0040004C, 0x00400054, 0x0040005C]
        cases = [0x10000004, 0x24020000, 0x10000002, 0x24020001, 0x24020002]
        function = self._report([*head, *jump, *again, *cases, *tail]).getFunction(0x400000)
        self.assertEqual(
            sorted(function.blocks),
            [0x400000, 0x40001C, 0x400028, 0x40003C, 0x40004C, 0x400054, 0x40005C, 0x400060],
        )

    def testGivingBackACallsArgumentAreaIsNotAnEpilogue(self):
        # clang moves sp around a call in a function with a variable-size frame:
        # addiu $sp, $sp, -16; jal g; nop; addiu $sp, $sp, 16; b on
        head = [0x27BDFFE0, 0xAFBF001C, 0x10800007, 0]
        call = [0x27BDFFF0, 0x0C100010, 0, 0x27BD0010, 0x10000003, 0, 0x03E00008, 0x27BD0020]
        leave = [0x8FBF001C, 0x03E00008, 0x27BD0020, 0, 0x03E00008, 0]
        report = self._report([*head, *call, *leave])
        self.assertEqual(sorted(function.offset for function in report.getFunctions()), [0x400000, 0x400040])
        self.assertIn(0x400030, report.getFunction(0x400000).blocks)

    @staticmethod
    def _sizes(report):
        return [(function.offset, function.num_instructions) for function in report.getFunctions()]

    def testAFunctionStartsAtWhatIsScheduledInFrontOfItsFrame(self):
        # jr $ra; nop; then lui $v0; lw $v1, 0x100($v0); addiu $sp, $sp, -32; sw $ra; ...
        words = [0x03E00008, 0, 0x3C020040, 0x8C430100, 0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(self._sizes(self._report(words)), [(0x400000, 2), (0x400008, 7)])

    def testAConstantOneWayToASharedJumpBringsIsALabelOnlyInsideTheFunction(self):
        # f: `jr $v0` reached with lui/addiu of g on one way and of h on the other; g is a leaf
        # right behind f that nothing calls, h is called elsewhere
        words = """03E00008 24020001 27BDFFE0 AFBF001C 0C10001B 00000000 8FBF001C 03E00008 27BD0020 27BDFFE0
            AFBF001C 0C100000 00000000 8FBF001C 10400004 00000000 3C020040 10000003 2442005C 3C020040 2442006C
            00400008 27BD0020 3C030041 8C620000 03E00008 24420001 3C030041 8C620004 03E00008 24420002 00000000"""
        report = self._report([int(word, 16) for word in words.split()])
        self.assertEqual(self._sizes(report)[2:], [(0x400024, 14), (0x40005C, 4), (0x40006C, 4)])

    def testAJumpThroughT9ResolvedLateIsNotAskedPerWayIn(self):
        # f: one `jr $t9` reached with `move $t9, $a1`, a table load and lui/addiu of g, which
        # follows f's cases: the tail call to g does not make g a label of f
        words = """03E00008 24020001 27BDFFE0 AFBF001C 14E0000E 00000000 14C00009 00000000 2C810004 10200014
            3C010040 0004C880 242100A0 0039C821 10000005 8F390000 3C190040 10000002 27390084 00A0C825 8FBF001C
            03200008 27BD0020 10000006 24050001 10000004 24050002 10000002 24050003 24050004 00A01025 03E00008
            27BD0020 3C030041 8C620000 03E00008 24420001 00000000 00000000 00000000 0040005C 00400064 0040006C
            00400074 00000000 00000000 00000000 00000000"""
        report = self._report([int(word, 16) for word in words.split()])
        self.assertIn((0x400084, 4), self._sizes(report))

    def testACalleeReachedThroughLuiAddiuT9CanBeTheOneThatNeverReturns(self):
        # die: b die. mid calls it with `lui $t9; addiu $t9; jalr $t9` and has a return behind
        # that; f ends in `jal mid`; g follows with two instructions in front of its frame
        die = [0x1000FFFF, 0]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x3C190040, 0x27390000, 0x0320F809, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        f = [0x27BDFFE0, 0xAFBF001C, 0x0C100002, 0]
        g = [0x3C020040, 0x3C030040, 0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(
            self._sizes(self._report([*die, *mid, *f, *g])),
            [(0x400000, 2), (0x400008, 9), (0x40002C, 4), (0x40003C, 7)],
        )

    def testTheLuiAddiuThatSetT9CanStandApartFromTheCall(self):
        # as above, but gcc scheduled the arguments between `lui $t9`, `addiu $t9` and `jalr $t9`
        die = [0x1000FFFF, 0]
        args = [0x8C420000, 0x38430002, 0x2402007E]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x3C190040, 0x2405007F, 0x3C040051, 0x27390000, *args, 0x0320F809, 0]
        mid += [0x8FBF001C, 0x03E00008, 0x27BD0020]
        f = [0x27BDFFE0, 0xAFBF001C, 0x0C100002, 0]
        g = [0x3C020040, 0x3C030040, 0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(
            self._sizes(self._report([*die, *mid, *f, *g])),
            [(0x400000, 2), (0x400008, 14), (0x400040, 4), (0x400050, 7)],
        )
        # t9 set by something else in between is not that address
        mid[6] = 0x8C590000
        self.assertEqual(self._sizes(self._report([*die, *mid, *f, *g]))[-1], (0x400040, 11))

    def testABranchIntoTheCodeThatSetsT9BringsACalleeOfItsOwn(self):
        # mid: `lui $t9; addiu $t9` to die, five instructions, `jalr $t9`; the other way sets t9
        # to a function that returns and branches in behind the pair. f calls mid and goes on.
        words = """1000FFFF 00000000 03E00008 00000000 27BDFFE0 AFBF001C 1080000E AFB00018 3C190040
            27390000 3C100042 8E060060 00051080 24A50001 0320F809 00C23021 8FBF001C 8E020060 8FB00018
            03E00008 27BD0020 3C190040 1000FFF3 27390008 27BDFFE0 AFBF001C 14800005 00002025 0C100004
            00002825 10000002 24020005 24020006 8FBF001C 03E00008 27BD0020 27BDFFE0 AFBF001C 0C100018
            00000000 8FBF001C 03E00008 27BD0020 00000000"""
        report = self._report([int(word, 16) for word in words.split()])
        self.assertIn((0x400060, 12), self._sizes(report))

    def testALoadOfT9InTheDelaySlotOfALikelyBranchIsNotTheCalleeBehindIt(self):
        # mid: lw $t9, ret; beqzl $a0, loop; lw $t9, die; three li; jalr $t9: the load of die runs
        # only where the branch is taken, and the call gets the function that returns
        die, ret = [0x1000FFFF, 0], [0x03E00008, 0]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C10001C, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x8F99FFC4, 0x50800009, 0x8F99FFC0, 0x24040001, 0x24050002, 0x24060003]
        mid += [0x0320F809, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020, 0x1000FFFF, 0]
        f = [0x27BDFFE0, 0xAFBF001C, 0x0C10000D, 0, 0x00801025, 0x03E00008, 0]
        words = [*die, *ret, *main, *mid, *f, *[0] * 13, 0x00400000, 0x00400008, 0, 0]
        disassembler = Disassembler(SmdaConfig())
        code = b"".join(word.to_bytes(4, "big") for word in words)
        disassembler.disassembleBuffer(code, 0x400000, bitness=32, architecture="mips")
        self.assertFalse(disassembler.disassembler.fc_manager.neverReturns(0x400034))

    def _neverReturns(self, words, addr):
        disassembler = Disassembler(SmdaConfig())
        code = b"".join(word.to_bytes(4, "big") for word in words)
        disassembler.disassembleBuffer(code, 0x400000, bitness=32, architecture="mips")
        return disassembler.disassembler.fc_manager.neverReturns(addr)

    def testTwoCalleesThatNeverReturnCanShareOneCall(self):
        # gcc -Os `if (x) exit(y); _exit(y);`: beqz $a0, call; lw $t9, die2; lw $t9, die; call: jalr $t9
        die = [0x1000FFFF, 0]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C10000D, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x10800002, 0x8F99FFC4, 0x8F99FFC0, 0x0320F809, 0]
        words = [*die, *die, *main, *mid, *[0] * 28, 0x00400000, 0x00400008, 0, 0]
        self.assertTrue(self._neverReturns(words, 0x400034))

    def testALoadOfT9InTheDelaySlotOfACallIsGoneBehindThatCall(self):
        # mid: jal ret; lw $t9, die; four li; jalr $t9: ret leaves its own t9 behind
        die, ret = [0x1000FFFF, 0], [0x03E00008, 0x8F99FFC4]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C10000D, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x0C100002, 0x8F99FFC0, 0x24040001, 0x24050002, 0x24060003, 0x24070004]
        mid += [0x0320F809, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        words = [*die, *ret, *main, *mid, *[0] * 22, 0x00400000, 0x00400008, 0, 0]
        self.assertFalse(self._neverReturns(words, 0x400034))

    def testAWayInFurtherUpBringsItsT9ThroughEveryJoin(self):
        # beqz $a1, X; nop; beqz $a0, M; lw $t9, ret; lw $t9, die; M: b L; li; X: lw $t9, die; three li;
        # L: jalr $t9: with a1 != 0 and a0 == 0 the call gets ret
        die, ret = [0x1000FFFF, 0], [0x03E00008, 0]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C10000D, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        mid = [0x27BDFFE0, 0xAFBF001C, 0x10A00006, 0, 0x10800002, 0x8F99FFC4, 0x8F99FFC0, 0x10000005, 0x24040001]
        mid += [0x8F99FFC0, 0x24040002, 0x24050003, 0x24060004, 0x0320F809, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        words = [*die, *ret, *main, *mid, *[0] * 17, 0x00400000, 0x00400008, 0, 0]
        self.assertFalse(self._neverReturns(words, 0x400034))
        # and with die loaded there too, every way brings die
        words[13 + 5] = 0x8F99FFC0
        self.assertTrue(self._neverReturns(words, 0x400034))

    def testManyCalleesThatNeverReturnWalkTheCodeBehindTheirJoinAsOne(self):
        # 64 arms `beqz; lw $t9, die_k` meet in front of 400 plain instructions and one `jalr $t9`;
        # s0 is written while t9 holds half an address
        dies = [0x1000FFFF, 0] * 64
        main = [
            0x27BDFFE0,
            0x3C1C0041,
            0x279C8000,
            0xAFBF001C,
            0x0C100000 + 128 + 9,
            0,
            0x8FBF001C,
            0x03E00008,
            0x27BD0020,
        ]
        arms = []
        for k in range(64):
            arms += [0x10800000 + 3 * (64 - k) - 1, 0x8F990000 + 4 * k, 0x24840001]
        mid = [0x3C190040, 0x24100000, 0x27BDFFE0, *arms, *[0x24A50001] * 400, 0x0320F809, 0, 0x03E00008, 0x27BD0020]
        code = [*dies, *main, *mid]
        got = [0x400000 + 8 * k for k in range(64)]
        words = [*code, *[0] * (0x2000 - len(code)), *got]
        self.assertTrue(self._neverReturns(words, 0x400000 + 4 * (128 + 9)))

    def testASecondT9OverALongFunctionCostsNoMoreOfTheBudget(self):
        # two arms with a callee each meet in front of 5000 plain instructions and one `jalr $t9`
        dies = [0x1000FFFF, 0] * 2
        main = [
            0x27BDFFE0,
            0x3C1C0041,
            0x279C8000,
            0xAFBF001C,
            0x0C100000 + 4 + 9,
            0,
            0x8FBF001C,
            0x03E00008,
            0x27BD0020,
        ]
        mid = [
            0x27BDFFE0,
            0x10800002,
            0x8F990000,
            0x8F990004,
            *[0x24A50001] * 5000,
            0x0320F809,
            0,
            0x03E00008,
            0x27BD0020,
        ]
        code = [*dies, *main, *mid]
        words = [*code, *[0] * (0x2000 - len(code)), 0x400000, 0x400008]
        self.assertTrue(self._neverReturns(words, 0x400000 + 4 * (4 + 9)))

    def testARunOfDeadBranchesBackIntoAFunctionIsNoRunOfFunctions(self):
        # behind f's return: three times `b <f's epilogue>; li $v0, n` that nothing reaches
        f = [0x27BDFFE0, 0xAFBF001C, 0x24020000, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        dead = [0x1000FFFC, 0x24020001, 0x1000FFFA, 0x24020003, 0x1000FFF8, 0x24020005]
        g = [0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(self._sizes(self._report([*f, *dead, *g])), [(0x400000, 6), (0x400030, 5)])

    def testDeadCodeOfOneImageSaysNothingAboutTheNext(self):
        # the run of dead branches above, then on the same disassembler an image with a thunk
        # (`j <f2>; li $a0, 1`) at the address behind where that run began
        f = [0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        dead = [0x1000FFFC, 0x24020001, 0x1000FFFA, 0x24020003, 0x1000FFF8, 0x24020005]
        first = [*f[:2], 0x24020000, *f[2:], *dead, *f]
        second = [*f, *f, 0, 0, 0x08100005, 0x24040001, *f]
        disassembler = Disassembler(SmdaConfig())
        for words in (first, second):
            code = b"".join(word.to_bytes(4, "big") for word in words)
            report = disassembler.disassembleBuffer(code, 0x400000, bitness=32, architecture="mips")
        self.assertIn((0x400030, 2), self._sizes(report))

    def testATrapBehindDeadCodeIsNotLeftToTheFunctionInFrontOfThat(self):
        # f; break; jr $ra; nop; break; a leaf; g: the second trap and the leaf keep their starts
        f = [0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        report = self._report([*f, 0x0000000D, 0x03E00008, 0, 0x0000000D, 0x00851021, 0x03E00008, 0x00451023, *f])
        self.assertEqual(self._sizes(report), [(0x400000, 5), (0x400020, 1), (0x400024, 3), (0x400030, 5)])

    def testACalleeReachedThroughTheGotOffS0CanBeTheOneThatNeverReturns(self):
        # clang keeps gp in s0: mid ends in `lw $t9, got($s0); jalr $t9; move $gp, $s0` to die;
        # f ends in `jal mid` and a leaf with no early return follows
        die = [0x1000FFFF, 0]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C100014, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        mid = [0x27BDFFE0, 0xAFBF001C, 0xAFB00018, 0x03808025, 0x8E19FFC4, 0x0320F809, 0x0200E025, 0x03E00008, 0]
        f = [0x27BDFFE0, 0xAFBF001C, 0x0C10000B, 0]
        leaf = [0x24A30001, *[0x24630001] * 18, 0x10800002, 0, 0x8C820000, 0x03E00008, 0]
        report = self._report([*die, *main, *mid, *f, *leaf, 0, 0x00400000, 0, 0])
        self.assertEqual(self._sizes(report)[-2:], [(0x400050, 4), (0x400060, 24)])
        # without `move $gp, $s0` in the delay slot s0 is any register
        mid[6] = 0
        report = self._report([*die, *main, *mid, *f, *leaf, 0, 0x00400000, 0, 0])
        self.assertEqual(self._sizes(report)[-1], (0x400050, 28))

    def testTheNextFunctionStartsBehindTheArgumentAreaGivenBack(self):
        # f: ...; addiu $sp, $sp, -16; jal die; nop; addiu $sp, $sp, 16; then g opens its frame
        die = [0x1000FFFF, 0]
        f = [0x27BDFFE0, 0xAFBF001C, 0x27BDFFF0, 0x0C100000, 0, 0x27BD0010]
        g = [0x27BDFFE0, 0xAFBF001C, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(self._sizes(self._report([*die, *f, *g])), [(0x400000, 2), (0x400008, 6), (0x400020, 5)])

    def testLoadsBetweenACallAndItsArgumentAreaGivenBackAreNoTailCall(self):
        # addiu $sp, $sp, -16; jal h; nop; lw; lw; addiu $sp, $sp, 16; b on: the jump stays inside
        h = [0x03E00008, 0]
        head = [0x27BDFFE0, 0xAFBF001C, 0xAFBE0018, 0x03A0F025]
        call = [0x27BDFFF0, 0x0C100000, 0, 0x8FC20010, 0x8FC30014, 0x27BD0010, 0x10000003, 0, 0, 0]
        leave = [0x03C0E825, 0x8FBE0018, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(self._sizes(self._report([*h, *head, *call, *leave])), [(0x400000, 2), (0x400008, 17)])
        # with ra reloaded in between it is the frame that goes: a tail call
        call[3] = 0x8FBF001C
        self.assertEqual(self._sizes(self._report([*h, *head, *call, *leave]))[1], (0x400008, 12))

    def testAnArgumentAreaOpenedInADelaySlotOrFarFromItsEndSplitsNothing(self):
        # jal h; addiu $sp, $sp, -16 (delay slot); addiu $sp, $sp, 16; sw; addiu $sp, $sp, -16;
        # jal h; nop; five loads; addiu $sp, $sp, 16
        h = [0x03E00008, 0]
        head = [0x27BDFFE0, 0xAFBF001C, 0xAFBE0018, 0x03A0F025]
        calls = [0x0C100000, 0x27BDFFF0, 0x27BD0010, 0xAFC20010, 0x27BDFFF0, 0x0C100000, 0]
        loads = [0x8FC20010, 0x8FC30010, 0x8FC40010, 0x8FC50010, 0x8FC60010, 0x27BD0010]
        leave = [0x03C0E825, 0x8FBE0018, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        report = self._report([*h, *head, *calls, *loads, *leave])
        self.assertEqual(self._sizes(report), [(0x400000, 2), (0x400008, 22)])

    def testASmallFunctionBehindACallThatNeverReturnsOpensAFrame(self):
        # f ends in `jal die`; g: addiu $sp, $sp, -32; sw $ra; jalr $t9; nop; lw $ra; jr $ra; addiu $sp
        die = [0x1000FFFF, 0]
        f = [0x27BDFFE0, 0xAFBF001C, 0x0C100000, 0]
        g = [0x27BDFFE0, 0xAFBF001C, 0x0320F809, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        self.assertEqual(self._sizes(self._report([*die, *f, *g])), [(0x400000, 2), (0x400008, 4), (0x400018, 7)])

    def testWhatMakesRoomForACallSavesNoRa(self):
        def at(words):
            return lambda address: words[address // 4] if address // 4 < len(words) else None

        # addiu $sp, $sp, -16; sw $a1, 16($sp); jal; nop
        self.assertTrue(movesStackForCall(at([0x27BDFFF0, 0xAFA50010, 0x0C100000, 0]), 0))
        # a frame: ra saved in front of the call, or in its delay slot
        self.assertFalse(movesStackForCall(at([0x27BDFFE0, 0xAFBF001C, 0x0C100000, 0]), 0))
        self.assertFalse(movesStackForCall(at([0x27BDFFE0, 0x0C100000, 0xAFBF001C]), 0))
        # a leaf's frame: it returns before it calls
        self.assertFalse(movesStackForCall(at([0x27BDFFE0, 0xAFA40000, 0x03E00008, 0x27BD0020]), 0))

    def testTheLowHalfOfGpInABlockOfItsOwnIsAddedOnce(self):
        # main sets gp whole. f: beqz $a0, cold; lui $gp (delay slot); jr $ra. cold: addiu $sp;
        # addiu $gp, $gp, lo; sw $ra; lw $t9, got($gp); jalr $t9 to die; g follows
        die = [0x1000FFFF, 0]
        main = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x0C10000B, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        f = [0x10800003, 0x3C1C0040, 0x03E00008, 0, 0x27BDFFE0, 0x279C0100, 0xAFBF001C, 0x8F99FF80, 0x0320F809, 0]
        g = [0x2484FFFF, 0x1480FFFE, 0, 0x08100000, 0]
        report = self._report([*die, *main, *f, *g, *[0] * 6, 0x00400000, 0, 0, 0])
        self.assertEqual(self._sizes(report), [(0x400000, 2), (0x400008, 9), (0x40002C, 10), (0x400054, 5)])

    def testTheArgumentAreaGivenBackBehindAnImportThatNeverReturnsStaysInTheFunction(self):
        # bnez $a0, call; b out. call: addiu $sp, $sp, -16; lw $t9, got($gp); jalr $t9 (exit);
        # nop; addiu $sp, $sp, 16. out: the epilogue, which the jump still reaches
        head = [0x27BDFFE0, 0x3C1C0040, 0x279C0100, 0xAFBF001C, 0x14800003, 0, 0x10000006, 0]
        call = [0x27BDFFF0, 0x8F99FF50, 0x0320F809, 0, 0x27BD0010]
        words = [0x03E00008, 0, *head, *call, 0x8FBF001C, 0x03E00008, 0x27BD0020, 0, 0, 0x00400000, 0]

        def exits(_backend, _disassembler, slot):
            return ("libc.so.6", "exit") if slot == 0x400050 else None

        with patch.object(MipsBackend, "_importAt", exits):
            self.assertEqual(self._sizes(self._report(words)), [(0x400000, 2), (0x400008, 16)])

    def testTheCodeBehindACallThatNeverReturnsIsNoWayToACall(self):
        # beqz $a0, cold; lui $s1 (delay slot); addiu $s1, $s1, lo; b call. cold: jal die; nop.
        # call: move $t9, $s1; jalr $t9: s1 is whole on the one way that gets there
        die, h = [0x1000FFFF, 0], [0x03E00008, 0]
        head = [0x27BDFFE0, 0xAFBF001C, 0xAFB10018, 0x10800004, 0x3C110040, 0x26310008, 0x10000003, 0]
        call = [0x0C100000, 0, 0x0220C825, 0x0320F809, 0, 0x8FB10018, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        report = self._report([*die, *h, *head, *call])
        self.assertEqual(report.getFunction(0x400010).outrefs[0x40003C], [0x400008])

    def testAMaskLoadedIntoARegisterBoundsTheTable(self):
        # clang -O0: srl $v0, $a0, 0; li $v1, 3; and $v0, $v0, $v1; the word behind the table points into a case
        jump = [0x00041002, 0x24030003, 0x00431024, 0x00021080, 0x3C010040, 0x24210050, 0x00220821, 0x8C210000]
        cases = [0x10000006, 0x24020001, 0x10000004, 0x24020002, 0x10000002, 0x24020003, 0x24020004]
        table = [0x0040002C, 0x00400034, 0x0040003C, 0x00400044, 0x00400030]
        words = [0x27BDFFE0, *jump, 0x00200008, 0, *cases, 0x03E00008, 0x27BD0020, *table]
        function = self._report(words).getFunction(0x400000)
        self.assertEqual(sorted(function.blocks), [0x400000, 0x40002C, 0x400034, 0x40003C, 0x400044, 0x400048])

    def testAnUnreachableDefaultAtTheEndOfTheFunctionIsNotTheEndOfTheTable(self):
        # clang's table for a switch whose default cannot happen: {4 cases, the next function, a 5th case}
        caller = [0x27BDFFE0, 0xAFBF001C, 0x0C10001A, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        jump = [0x27BDFFE0, 0x00041080, 0x3C010040, 0x24210074, 0x00220821, 0x8C210000, 0x00200008, 0]
        cases = [0x10000008, 0x24020001, 0x10000006, 0x24020002, 0x10000004, 0x24020003, 0x10000002, 0x24020004]
        tail = [0x24020005, 0x03E00008, 0x27BD0020, 0x27BDFFE0, 0x03E00008, 0x27BD0020]
        table = [0x0040003C, 0x00400044, 0x0040004C, 0x00400054, 0x00400068, 0x0040005C]
        function = self._report([*caller, *jump, *cases, *tail, *table]).getFunction(0x40001C)
        self.assertEqual(
            sorted(function.blocks), [0x40001C, 0x40003C, 0x400044, 0x40004C, 0x400054, 0x40005C, 0x400060]
        )

    def testATableWithoutBoundEndsAtAPointerToTheNextFunction(self):
        # {4 cases}, then pointers that are not the table's: the next function, this function's entry
        caller = [0x27BDFFE0, 0xAFBF001C, 0x0C10001A, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        jump = [0x27BDFFE0, 0x00041080, 0x3C010040, 0x24210074, 0x00220821, 0x8C210000, 0x00200008, 0]
        cases = [0x10000008, 0x24020001, 0x10000006, 0x24020002, 0x10000004, 0x24020003, 0x10000002, 0x24020004]
        tail = [0x24020005, 0x03E00008, 0x27BD0020, 0x27BDFFE0, 0x03E00008, 0x27BD0020]
        table = [0x0040003C, 0x00400044, 0x0040004C, 0x00400054, 0x00400068, 0x0040001C]
        function = self._report([*caller, *jump, *cases, *tail, *table]).getFunction(0x40001C)
        self.assertEqual(function.blockrefs[0x40001C], [0x40003C, 0x400044, 0x40004C, 0x400054])

    def testAMaskSetInADelaySlotIsNotTheMaskOfTheNextInstruction(self):
        # li $v1, 7; beql $a1, $zero, out; li $v1, 3; and $v0, $a0, $v1: the table has 8 entries
        head = [0x27BDFFE0, 0x24030007, 0x50A00018, 0x24030003, 0x00831024, 0x00021080]
        jump = [0x3C010040, 0x24210074, 0x00220821, 0x8C210000, 0x00200008, 0]
        cases = [word for value in range(7) for word in (0x1000000E - 2 * value, 0x24020000 | value)]
        table = [0x400030 + 8 * index for index in range(8)]
        function = self._report(
            [*head, *jump, *cases, 0x24020007, 0x03E00008, 0x27BD0020, *table, 0, 0, 0]
        ).getFunction(0x400000)
        self.assertEqual(function.blockrefs[0x400010], table)

    def testACalleeThatRunsOnIntoTheNextFunctionIsNotTrustedToKeepARegister(self):
        # lui/addiu $t6, A; jal leaf; jr $t6, and `leaf` falls through into a function that sets $t6
        caller = [0x27BDFFE0, 0xAFBF001C, 0x3C0E0040, 0x25CE0020, 0x0C10000E, 0, 0x01C00008, 0]
        rest = [0x10000002, 0x24020001, 0x24020002, 0x8FBF001C, 0x03E00008, 0x27BD0020]
        leaves = [0x24840001, 0x3C0E0040, 0x25CE0028, 0x03E00008, 0]
        other = [0x27BDFFE0, 0xAFBF001C, 0x0C10000F, 0, 0x8FBF001C, 0x03E00008, 0x27BD0020, 0, 0]
        function = self._report([*caller, *rest, *leaves, *other]).getFunction(0x400000)
        self.assertEqual(function.blockrefs[0x400000], [])

    def testALikelyBranchThatFallsThroughHasNotRunItsDelaySlot(self):
        # lui $v0; addiu $v0, L; beql $a0, $zero, out; li $v0, 0; jr $v0
        words = [0x27BDFFE0, 0x3C020040, 0x24420024, 0x50800003, 0x24020000, 0x00400008, 0x00000000]
        report = self._report([*words, 0x03E00008, 0x27BD0020, 0x24020007, 0x03E00008, 0x27BD0020])
        self.assertEqual(sorted(report.getFunction(0x400000).blocks), [0x400000, 0x400014, 0x40001C, 0x400024])

    def testAnExitSyscallEndsTheFunction(self):
        # addiu $sp; li $v0, 4001; syscall; nop; nop; then the next function opens its frame
        report = self._report([0x27BDFFE0, 0x24020FA1, 0x0000000C, 0, 0, 0x27BDFFE0, 0x03E00008, 0x27BD0020])
        self.assertEqual(
            [(function.offset, function.num_instructions) for function in report.getFunctions()],
            [(0x400000, 3), (0x400014, 3)],
        )


class MipsElfMachineTest(unittest.TestCase):
    @staticmethod
    def _elf(flags, data=lief.ELF.Header.ELF_DATA.MSB):
        header = SimpleNamespace(
            machine_type=lief.ELF.ARCH.MIPS,
            identity_class=lief.ELF.Header.CLASS.ELF32,
            identity_data=data,
            processor_flag=flags,
        )
        return SimpleNamespace(header=header)

    def testByteOrderNamesTheArchitecture(self):
        self.assertEqual(_resolve_elf_machine(self._elf(0x70001007)), ("mips", 32, True))
        self.assertEqual(
            _resolve_elf_machine(self._elf(0x70001007, lief.ELF.Header.ELF_DATA.LSB)), ("mipsel", 32, True)
        )

    def testRelease6AndMicroMipsHaveNoBackend(self):
        # EF_MIPS_ARCH_32R6, EF_MIPS_ARCH_64R6, EF_MIPS_MICROMIPS
        self.assertEqual(_resolve_elf_machine(self._elf(0x90000000)), ("mipsr6", 32, False))
        self.assertEqual(_resolve_elf_machine(self._elf(0xA0000000)), ("mipsr6", 32, False))
        self.assertEqual(_resolve_elf_machine(self._elf(0x72000000)), ("micromips", 32, False))
        self.assertEqual(_resolve_elf_machine(self._elf(0x74000000)), ("mips16", 32, False))


class MipsFlowTest(unittest.TestCase):
    """flowOf() reads the kind of transfer off the word; capstone names the same instruction."""

    CASES = (
        (0x03E00008, FLOW_RETURN, "jr"),
        (0x03200008, FLOW_JUMP_REG, "jr"),
        (0x0320F809, FLOW_CALL_REG, "jalr"),
        (0x08100010, FLOW_JUMP, "j"),
        (0x0C100010, FLOW_CALL, "jal"),
        (0x10000005, FLOW_JUMP, "b"),
        (0x1000FFFF, FLOW_JUMP, "b"),
        (0x04110005, FLOW_CALL, "bal"),
        (0x10850005, FLOW_COND, "beq"),
        (0x14A00005, FLOW_COND, "bnez"),
        (0x50850005, FLOW_COND, "beql"),
        (0x04810005, FLOW_COND, "bgez"),
        (0x1CA00005, FLOW_COND, "bgtz"),
        (0x45010005, FLOW_COND, "bc1t"),
        (0x041C0005, FLOW_COND, "bposge32"),
        (0xC8850005, FLOW_COND, "bbit0"),
        (0x47850005, FLOW_COND, "bnz.b"),
        (0x45600005, FLOW_COND, "bz.v"),
        (0x45E00005, FLOW_COND, "bnz.v"),
        (0x41000005, FLOW_COND, "bc0f"),
        (0x41010005, FLOW_COND, "bc0t"),
        (0xD8850005, FLOW_COND, "bbit032"),
        (0xE8850005, FLOW_COND, "bbit1"),
        (0xF8850005, FLOW_COND, "bbit132"),
        (0x0000000D, FLOW_END, "break"),
        (0x00A50034, FLOW_END, "teq"),
        (0x00A60034, 0, "teq"),
        (0x00000000, 0, "nop"),
        (0x27BDFFE0, 0, "addiu"),
        (0x0000000C, 0, "syscall"),
    )

    def testKindsAgreeWithCapstone(self):
        for word, kind, mnemonic in self.CASES:
            with self.subTest(word=hex(word)):
                self.assertEqual(_ins(word).mnemonic, mnemonic)
                self.assertEqual(flowOf(word), kind)

    def testTargets(self):
        capstone = Cs(CS_ARCH_MIPS, CS_MODE_MIPS64 | CS_MODE_BIG_ENDIAN)
        for word, compute in ((0x1000FFFF, branchTarget), (0x14A00005, branchTarget), (0x0C100010, jumpTarget)):
            decoded = next(capstone.disasm(word.to_bytes(4, "big"), 0x400100))
            self.assertEqual(compute(word, 0x400100), int(decoded.op_str.split(",")[-1], 0))


class MipsEscaperTest(unittest.TestCase):
    def testMnemonicGroups(self):
        for word, group in (
            (0x0C100010, "C"),
            (0x03E00008, "C"),
            (0x14A00005, "C"),
            (0x45010005, "C"),
            (0x47850005, "C"),
            (0x7885001E, "F"),
            (0x8FBF001C, "M"),
            (0xAFBF001C, "M"),
            (0xD7A00010, "M"),
            (0x27BDFFE0, "A"),
            (0x00851021, "A"),
            (0x46201006, "F"),
            (0x44820000, "F"),
            (0x00000000, "N"),
            (0x0000000C, "P"),
            (0x0000000D, "P"),
        ):
            instruction = _ins(word)
            with self.subTest(mnemonic=instruction.mnemonic):
                self.assertEqual(MipsInstructionEscaper.escapeMnemonic(instruction.mnemonic), group)

    def testOperandClasses(self):
        self.assertEqual(MipsInstructionEscaper.escapeOperands(_ins(0x8FBF001C)), "REG, PTR")
        self.assertEqual(MipsInstructionEscaper.escapeOperands(_ins(0x27BDFFE0)), "REG, REG, CONST")
        self.assertEqual(MipsInstructionEscaper.escapeOperands(_ins(0x0C100010), offsets_only=True), "OFFSET")
        self.assertEqual(MipsInstructionEscaper.escapeOperands(_ins(0x27BDFFE0), offsets_only=True), "$sp, $sp, -0x20")

    def testWhatMovesWithTheLinkOrderIsWildcarded(self):
        for word, escaped in (
            (0x0C100010, "0c??????"),  # jal
            (0x08100010, "08??????"),  # j
            (0x14A00005, "14a0????"),  # bnez $a1
            (0x04110005, "0411????"),  # bal
            (0x45010005, "4501????"),  # bc1t
            (0x3C1C0043, "3c1c????"),  # lui $gp
            (0x8F998010, "8f99????"),  # lw $t9, -0x7ff0($gp)
            (0x279C8010, "279c????"),  # addiu $gp, $gp, -0x7ff0
            (0x24420020, "2442????"),  # addiu $v0, $v0, 0x20: the lower half of an address
            (0x8C4200B0, "8c42????"),  # lw $v0, 0xb0($v0)
            (0x24020007, "24020007"),  # li $v0, 7
            (0x8FC20010, "8fc20010"),  # lw $v0, 0x10($fp)
            (0xDF998010, "df99????"),  # ld $t9, -0x7ff0($gp)
            (0x8FBF001C, "8fbf001c"),  # lw $ra, 0x1c($sp)
            (0x27BDFFE0, "27bdffe0"),  # addiu $sp, $sp, -0x20
            (0x03E00008, "03e00008"),  # jr $ra
            (0x0320F809, "0320f809"),  # jalr $t9
            (0x00851021, "00851021"),  # addu
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(MipsInstructionEscaper.escapeBinary(_ins(word)), escaped)

    def testAnUpperHalfIsWildcardedWhereItReachesTheImage(self):
        bounds = {"lower_addr": 0x400000, "upper_addr": 0x430000}
        for word, escaped in (
            (0x3C020042, "3c02????"),  # lui $v0, 0x42
            (0x3C020043, "3c02????"),  # the address under it is 0x43xxxx - 0x8000 at the least
            (0x3C021234, "3c021234"),  # a constant
            (0x3C1C0005, "3c1c????"),  # lui $gp: an offset to the entry address
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(MipsInstructionEscaper.escapeBinary(_ins(word), **bounds), escaped)
        self.assertEqual(MipsInstructionEscaper.escapeBinary(_ins(0x3C021234)), "3c02????")
        # an n64 address: the `lui` holds bits 16 to 31 of it
        wide = {"lower_addr": 0x120000000, "upper_addr": 0x120100000}
        self.assertEqual(MipsInstructionEscaper.escapeBinary(_ins(0x3C052002), **wide), "3c05????")
        self.assertEqual(MipsInstructionEscaper.escapeBinary(_ins(0x3C051234), **wide), "3c051234")

    def testOpcodeOnly(self):
        for word, escaped in (
            (0x0C100010, "0c??????"),
            (0x27BDFFE0, "24??????"),
            (0x00851021, "00????21"),
            (0x04110005, "0411????"),
            (0x46201006, "462???06"),
            (0x44820000, "448?????"),
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(MipsInstructionEscaper.escapeToOpcodeOnly(_ins(word)), escaped)

    def testBothByteOrdersEscapeAlike(self):
        for word in (0x0C100010, 0x8F998010, 0x27BDFFE0, 0x00851021):
            big, little = _ins(word), _ins(word, "little")
            self.assertNotEqual(big.bytes, little.bytes)
            self.assertEqual(MipsInstructionEscaper.escapeBinary(big), MipselInstructionEscaper.escapeBinary(little))
            self.assertEqual(
                MipsInstructionEscaper.escapeToOpcodeOnly(big), MipselInstructionEscaper.escapeToOpcodeOnly(little)
            )


if __name__ == "__main__":
    unittest.main()
