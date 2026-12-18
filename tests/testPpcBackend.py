import json
import logging
import struct
import unittest
from bisect import insort
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import lief
import pytest
from capstone import CS_ARCH_PPC, CS_MODE_64, CS_MODE_BIG_ENDIAN, Cs

from smda.common import slicing
from smda.Disassembler import Disassembler
from smda.ppc import PpcBackend, SliceEvaluator
from smda.ppc.definitions import (
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_COND_RETURN,
    FLOW_END,
    FLOW_JUMP,
    FLOW_JUMP_REG,
    FLOW_RETURN,
    directTarget,
    flowOf,
    getPcSkip,
    isExitSyscall,
    isGlobalEntry,
    isRestoreRoutine,
    isSaveRoutine,
    looksLikePpc,
    opensStackFrame,
    tracebackTableEnd,
    writtenRegisters,
)
from smda.ppc.FunctionAnalysisState import FunctionAnalysisState
from smda.ppc.PpcInstructionEscaper import PpcInstructionEscaper, PpcleInstructionEscaper
from smda.SmdaConfig import SmdaConfig
from smda.utility.ElfFileLoader import _resolve_elf_machine

logging.disable(logging.CRITICAL)

FIXTURE_DIR = Path(__file__).resolve().parent
GROUND_TRUTH = json.loads((FIXTURE_DIR / "ppc_ground_truth.json").read_text())
FIXTURES = {name: entry for name, entry in GROUND_TRUTH.items() if name != "source"}

MFLR_R0 = 0x7C0802A6
MFLR_R30 = 0x7FC802A6
BLR = 0x4E800020
NOP = 0x60000000


def _decode(name):
    return bytes(byte ^ (index % 256) for index, byte in enumerate((FIXTURE_DIR / name).read_bytes()))


def _disassemble(name):
    config = SmdaConfig()
    config.TIMEOUT = 120
    return Disassembler(config).disassembleUnmappedBuffer(_decode(name))


def _words(*words):
    """word_at over words laid out from address 0x1000 on."""
    return lambda address: dict(zip(range(0x1000, 0x1000 + 4 * len(words), 4), words, strict=True)).get(address)


def _ins(word, byteorder="big"):
    """A report instruction stand-in for `word`, with capstone's own mnemonic and operands."""
    decoded = next(Cs(CS_ARCH_PPC, CS_MODE_64 | CS_MODE_BIG_ENDIAN).disasm(word.to_bytes(4, "big"), 0x10000000))
    return SimpleNamespace(bytes=word.to_bytes(4, byteorder).hex(), mnemonic=decoded.mnemonic, operands=decoded.op_str)


@pytest.mark.slow
class PpcGroundTruthTest(unittest.TestCase):
    """Stripped builds against the function starts of their unstripped twins' symbols."""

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
                # what is reported beyond the symbols are the linker's call stubs
                beyond = sorted(found - expected)
                self.assertTrue(
                    all(any(low <= start < high for low, high in truth["stubs"]) for start in beyond),
                    [hex(start) for start in beyond],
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

    def testNoFunctionRunsIntoTheNext(self):
        # none holds an instruction another function's symbol starts at, or one of a call stub
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                starts = set(truth["functions"])
                for function in self.reports[name].getFunctions():
                    if function.offset not in starts:
                        continue
                    own = {instruction.offset for instruction in function.getInstructions()}
                    self.assertEqual(sorted(own & starts), [function.offset])
                    if not any(low <= function.offset < high for low, high in truth["stubs"]):
                        self.assertFalse([hex(o) for o in own if any(low <= o < high for low, high in truth["stubs"])])

    def testNoFunctionReachesBeyondTheEndOfItsSymbol(self):
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                ends = dict(zip(truth["functions"], truth["ends"], strict=True))
                beyond = [
                    (hex(function.offset), hex(instruction.offset))
                    for function in self.reports[name].getFunctions()
                    if ends.get(function.offset)  # 0: a symbol without a size
                    for instruction in function.getInstructions()
                    if not function.offset <= instruction.offset < ends[function.offset]
                ]
                self.assertEqual(beyond, [])

    def testCallStubsAreFunctionsOfTheirOwn(self):
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                stubs = [
                    function.offset
                    for function in self.reports[name].getFunctions()
                    if any(low <= function.offset < high for low, high in truth["stubs"])
                ]
                self.assertEqual(len(stubs), truth["stub_functions"])

    def testBranchesCallsAndImportsAreReferenced(self):
        # as many as in the run the truth file was written from
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                functions = list(self.reports[name].getFunctions())
                references = sum(len(targets) for function in functions for targets in function.outrefs.values())
                api_references = sum(len(function.apirefs) for function in functions)
                self.assertEqual((references, api_references), (truth["references"], truth["api_references"]))

    def testTheCodeOfTheFunctionsIsReached(self):
        # what the run the truth file was written from reached, whose gaps were looked at: no
        # less, and no more either (what it left out is dead code behind calls that do not return)
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                starts = set(truth["functions"])
                reached = sum(f.num_instructions for f in self.reports[name].getFunctions() if f.offset in starts)
                self.assertEqual(reached, truth["reached"])

    def testFunctionsAreWhole(self):
        # every case of a switch, the labels of a computed goto, nothing of the function behind
        for name, truth in FIXTURES.items():
            for function_start, size in truth.get("whole_functions", {}).items():
                with self.subTest(fixture=name, function=function_start):
                    start = int(function_start, 16)
                    function = self.reports[name].getFunction(start)
                    offsets = sorted(instruction.offset for instruction in function.getInstructions())
                    self.assertEqual(offsets, list(range(start, start + size, 4)))

    def testSwitchTablesAreFollowed(self):
        for name, truth in FIXTURES.items():
            for function_start, blocks in truth.get("switch_functions", {}).items():
                with self.subTest(fixture=name, function=function_start):
                    function = self.reports[name].getFunction(int(function_start, 16))
                    self.assertGreaterEqual(function.num_blocks, blocks)

    def testAVariableIsReferencedFromTheCodeThatBuildsItsAddress(self):
        for name, truth in FIXTURES.items():
            for function_start, variable in truth.get("data_refs", {}).items():
                with self.subTest(fixture=name):
                    report = self.reports[name]
                    own = {i.offset for i in report.getFunction(int(function_start, 16)).getInstructions()}
                    self.assertTrue(own & set(report.data_refs_to.get(variable, ())))

    def testACallThroughAPointerStoredInTheFunctionIsFollowed(self):
        # zlib: `strm->zalloc = zcalloc` and the call through it, with a branch in between
        for name, truth in FIXTURES.items():
            for call, target in truth.get("register_calls", {}).items():
                with self.subTest(fixture=name):
                    outrefs = {}
                    for function in self.reports[name].getFunctions():
                        outrefs.update(function.outrefs)
                    self.assertIn(target, outrefs.get(int(call, 16), ()))

    def testDescriptorsAndLocalEntriesAreNotFunctions(self):
        # ELFv1: a function is where its .opd descriptor points, never the descriptor;
        # ELFv2: the local entry eight bytes into a function is not one of its own
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                parsed = lief.parse(_decode(name))
                opd = next((s for s in parsed.sections if s.name == ".opd"), None)
                starts = {function.offset for function in report.getFunctions()}
                if opd is not None:
                    low = opd.virtual_address
                    self.assertFalse([hex(s) for s in starts if low <= s < low + opd.size])
                if report.architecture == "ppcle":
                    self.assertFalse(
                        [hex(s) for s in starts if s - 8 in starts and s - 8 in FIXTURES[name]["functions"]]
                    )

    def testImportsAreNamedAtTheirStubs(self):
        for name, report in self.reports.items():
            with self.subTest(fixture=name):
                if "switches" in name:
                    # freestanding
                    continue
                apis = {api for function in report.getFunctions() for api in function.apirefs.values()}
                wanted = "free" if "zlib" in name else "__cxa_throw"
                self.assertTrue(any(api.endswith("!" + wanted) for api in apis), sorted(apis)[:5])

    def testReportInstructionsDecodeAgain(self):
        report = self.reports["ppc64le_cxx_clang_O2_xored"]
        function = next(iter(report.getFunctions()))
        instruction = next(iter(function.getInstructions()))
        self.assertEqual(instruction.getDetailed().mnemonic, instruction.mnemonic)

    def testHashesAreSetAndTellFunctionsApart(self):
        functions = list(self.reports["ppc_cxx_gcc_Os_xored"].getFunctions())
        self.assertTrue(all(function.pic_hash for function in functions))
        # the linker's stubs and the save and restore routines hash alike, real code does not
        self.assertGreater(len({function.pic_hash for function in functions}), len(functions) // 2)

    def testWithoutSectionHeadersTheTocComesFromTheCode(self):
        # no .got to read it from: ELFv1 has it in the entry's descriptor, ELFv2 in what the
        # global entries add to r12, and the tables of the switches are found off it
        for name, order in (("ppc64_switches_gcc_O2_xored", ">"), ("ppc64le_switches_gcc_O0_pie_xored", "<")):
            with self.subTest(fixture=name):
                raw = bytearray(_decode(name))
                struct.pack_into(order + "Q", raw, 0x28, 0)
                struct.pack_into(order + "HHH", raw, 0x3A, 0, 0, 0)
                tocs = []
                for image in (_decode(name), bytes(raw)):
                    disassembler = Disassembler(SmdaConfig())
                    report = disassembler.disassembleUnmappedBuffer(image)
                    tocs.append(disassembler.disassembler.fc_manager.module_toc)
                    for function_start, blocks in FIXTURES[name]["switch_functions"].items():
                        self.assertGreaterEqual(report.getFunction(int(function_start, 16)).num_blocks, blocks)
                self.assertIsNotNone(tocs[0])
                self.assertEqual(tocs[0], tocs[1])


@pytest.mark.slow
class PpcStrippedMalwareTest(unittest.TestCase):
    """A statically linked, stripped 32-bit sample: nothing but the code to go by."""

    @classmethod
    def setUpClass(cls):
        cls.report = _disassemble("mirai_ppc_xored")

    def testItIsAnalyzedAsPowerPc(self):
        self.assertEqual((self.report.status, self.report.architecture, self.report.bitness), ("ok", "ppc", 32))

    def testMostOfTheCodeIsInFunctions(self):
        parsed = lief.parse(_decode("mirai_ppc_xored"))
        text = next(section for section in parsed.sections if section.name == ".text")
        covered = sum(4 for function in self.report.getFunctions() for _ in function.getInstructions())
        self.assertGreater(covered / text.size, 0.95)

    def testABufferOfTheSameCodeIsRecognized(self):
        self.assertEqual(looksLikePpc(_decode("mirai_ppc_xored")), "ppc")
        self.assertIsNone(looksLikePpc(_decode("mirai_mips_xored")))
        self.assertIsNone(looksLikePpc(_decode("mirai_x64_xored")))


class PpcFlowTest(unittest.TestCase):
    def testBranchFormsAreClassified(self):
        for word, expected in (
            (BLR, FLOW_RETURN),
            (0x4D820020, FLOW_COND_RETURN),  # beqlr
            (0x48000010, FLOW_JUMP),  # b .+16
            (0x41820010, FLOW_COND),  # beq .+16
            (0x48000011, FLOW_CALL),  # bl .+16
            (0x4E800420, FLOW_JUMP_REG),  # bctr
            (0x4E800421, FLOW_CALL_REG),  # bctrl
            (0x4E800021, FLOW_CALL_REG),  # blrl
            (0x7FE00008, FLOW_END),  # trap
            (0x38210010, 0),  # addi r1, r1, 16
        ):
            with self.subTest(word=hex(word)):
                self.assertEqual(flowOf(word), expected)

    def testBranchTargets(self):
        self.assertEqual(directTarget(0x48000010, 0x1000), 0x1010)
        self.assertEqual(directTarget(0x4BFFFFF0, 0x1000), 0xFF0)
        self.assertEqual(directTarget(0x4182FFF8, 0x1000), 0xFF8)
        self.assertEqual(directTarget(0x48001002, 0x8000), 0x1000)  # ba
        self.assertEqual(directTarget(0x4BFFFFF0, 0x8, 0xFFFFFFFF), 0xFFFFFFF8)

    def testReadingTheProgramCounterIsNotACall(self):
        # bcl 20,31,.+4; mflr r30
        self.assertEqual(getPcSkip(0x429F0005, _words(0x429F0005, MFLR_R30), 0x1000), 4)
        # bcl 20,31,.+8 over a word of data
        self.assertEqual(getPcSkip(0x429F0009, _words(0x429F0009, 0x0001A2B4, MFLR_R30), 0x1000), 8)
        # bl .+4; mflr r30
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, MFLR_R30), 0x1000), 4)
        # bl .+8; .long; mflr r30
        self.assertEqual(getPcSkip(0x48000009, _words(0x48000009, 0x0001A2B4, MFLR_R30), 0x1000), 8)

    def testACallInFrontOfTheNextFunctionIsACall(self):
        # bl .+4 that happens to be followed by the next function's mflr r0 or frame
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, MFLR_R0), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x9421FFF0), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000009, _words(0x48000009, NOP, MFLR_R0), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000011, _words(0x48000011, MFLR_R30), 0x1000), 0)
        # the callee does not return and is a leaf: b . / li r3, 0; blr / mtlr r0
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x48000000), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x38600000, BLR), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x7C0803A6, MFLR_R30), 0x1000), 0)
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005), 0x1000), 0)

    def testTheLinkRegisterMayBeTakenAFewInstructionsOn(self):
        # clang: bl .+4; addi r3, r3, -1; mflr r30
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x3863FFFF, MFLR_R30), 0x1000), 4)
        # clang -O2 with a large frame: fourteen stores of arguments in between
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, *(0x90610010,) * 14, MFLR_R30), 0x1000), 4)
        # clang's select: bl .+4; beq .+12; ori r4, r7, 0; b .+4; mflr r30
        select = (0x48000005, 0x4182000C, 0x60E40000, 0x48000004, MFLR_R30)
        self.assertEqual(getPcSkip(0x48000005, _words(*select), 0x1000), 4)
        # a branch that leaves the stretch: bl .+4; beq .+0x100; mflr r30
        self.assertEqual(getPcSkip(0x48000005, _words(0x48000005, 0x41820100, MFLR_R30), 0x1000), 0)

    def testExitSyscall(self):
        # li r0, 1; sc  and  li r0, 234; sc
        self.assertTrue(isExitSyscall(_words(0x38000001, 0x44000002), 0x1004))
        self.assertTrue(isExitSyscall(_words(0x380000EA, 0x44000002), 0x1004))
        self.assertFalse(isExitSyscall(_words(0x38000004, 0x44000002), 0x1004))

    def testFrames(self):
        self.assertTrue(opensStackFrame(0x9421FFE0))  # stwu r1, -32(r1)
        self.assertTrue(opensStackFrame(0xF821FF91))  # stdu r1, -112(r1)
        self.assertFalse(opensStackFrame(0x94210020))  # stwu r1, 32(r1)
        self.assertFalse(opensStackFrame(0x9461FFE0))  # stwu r3, -32(r1)

    def testOutOfLineProloguesAndEpilogues(self):
        self.assertTrue(isSaveRoutine(0xF9C1FF70))  # std r14, -144(r1): _savegpr0_14
        self.assertTrue(isSaveRoutine(0x91CBFFB8))  # stw r14, -72(r11): _savegpr_14
        self.assertFalse(isSaveRoutine(0xF9C10070))  # std r14, 112(r1)
        self.assertTrue(isRestoreRoutine(0x81CBFFB8))  # lwz r14, -72(r11): _restgpr_14_x
        self.assertFalse(isRestoreRoutine(0x81CB0048))

    def testGlobalEntry(self):
        self.assertTrue(isGlobalEntry(0x3C4C0002, 0x38427F00))  # addis r2, r12, 2; addi r2, r2, 32512
        self.assertTrue(isGlobalEntry(0x3C401002, 0x38427F00))  # lis r2, 0x1002
        self.assertFalse(isGlobalEntry(0x3C4C0002, 0x38637F00))

    def testWrittenRegisters(self):
        self.assertEqual(set(writtenRegisters(0x38610010)), {3})  # addi r3, r1, 16
        self.assertEqual(set(writtenRegisters(0x7C691B78)), {9})  # mr r9, r3
        self.assertEqual(set(writtenRegisters(0x90610008)), set())  # stw r3, 8(r1)
        self.assertEqual(set(writtenRegisters(0x7C0803A6)), {"lr"})  # mtlr r0
        self.assertEqual(set(writtenRegisters(0x7D2903A6)), {"ctr"})  # mtctr r9
        self.assertEqual(set(writtenRegisters(0x9421FFE0)), {1})  # stwu r1, -32(r1)


class PpcTracebackTableTest(unittest.TestCase):
    @staticmethod
    def _read(data):
        return lambda address, size: data[address : address + size] if address + size <= len(data) else None

    def testCompilerTable(self):
        # .long 0; .byte 0,9,0,1,128,1,0,1  (gcc, C++)
        data = bytes(4) + bytes((0, 9, 0, 1, 0x80, 1, 0, 1)) + bytes(8)
        self.assertEqual(tracebackTableEnd(self._read(data), 0, "big"), 12)
        self.assertEqual(tracebackTableEnd(self._read(data), 0, "little"), 12)
        # two fixed parameters: a word of their types follows
        data = bytes(4) + bytes((0, 0, 0, 1, 0x80, 1, 2, 1)) + bytes(8)
        self.assertEqual(tracebackTableEnd(self._read(data), 0, "big"), 16)

    def testTableWithAName(self):
        data = bytes(4) + bytes((0, 0, 0x20, 0x40, 0, 0, 0, 0)) + (40).to_bytes(4, "big") + b"\x00\x05hello" + bytes(8)
        self.assertEqual(tracebackTableEnd(self._read(data), 0, "big"), 24)

    def testHandWrittenTableOnLittleEndian(self):
        # glibc's assembly states the eight bytes as one quad: reversed in a little-endian file
        data = bytes(4) + bytes((0, 0x20, 0x40, 0, 0, 0, 0x0C, 0)[::-1]) + bytes(12)
        self.assertIsNotNone(tracebackTableEnd(self._read(data), 0, "little"))

    def testCodeIsNotATable(self):
        data = MFLR_R0.to_bytes(4, "big") + bytes(12)
        self.assertIsNone(tracebackTableEnd(self._read(data), 0, "big"))
        # a zero word in front of something that is no table
        data = bytes(4) + bytes((1, 0x7F, 0, 0, 0, 0, 0, 0)) + bytes(8)
        self.assertIsNone(tracebackTableEnd(self._read(data), 0, "big"))

    def testPaddingBehindATableIsNotAFunction(self):
        # glibc's strrchr: blr, the table with the function's name, nops, the next function
        table = (0, 0x000C2040, 0, 8, 0x0004666F, 0x6F5F0000)  # 8 bytes of code, name "foo_"
        # mflr r0; std r0, 16(r1); stdu r1, -112(r1); bl (the first); addi r1, r1, 112; ld r0, 16(r1); mtlr r0; blr
        caller = (MFLR_R0, 0xF8010010, 0xF821FF91, 0x4BFFFFCD, 0x38210070, 0xE8010010, 0x7C0803A6, BLR)
        words = (0x38600000, BLR, *table, NOP, NOP, *caller)
        code = b"".join(word.to_bytes(4, "big") for word in words)
        report = Disassembler(SmdaConfig()).disassembleBuffer(code, 0x10000000, 64, architecture="ppc")
        self.assertEqual(
            [(f.offset - 0x10000000, f.num_instructions) for f in report.getFunctions()], [(0, 2), (0x28, 8)]
        )


class PpcEscaperTest(unittest.TestCase):
    def testBothByteOrdersHashAlike(self):
        for word in (MFLR_R0, 0x9421FFE0, 0x48000011, 0x3D201002, 0x81290010, 0x4E800020):
            with self.subTest(word=hex(word)):
                big, little = _ins(word, "big"), _ins(word, "little")
                self.assertEqual(
                    PpcInstructionEscaper.escapeBinary(big, lower_addr=0x10000000, upper_addr=0x10100000),
                    PpcleInstructionEscaper.escapeBinary(little, lower_addr=0x10000000, upper_addr=0x10100000),
                )
                self.assertEqual(
                    PpcInstructionEscaper.escapeToOpcodeOnly(big), PpcleInstructionEscaper.escapeToOpcodeOnly(little)
                )

    def testBranchDisplacementsAreWildcarded(self):
        near = PpcInstructionEscaper.escapeBinary(_ins(0x48000011), lower_addr=0x10000000, upper_addr=0x10100000)
        far = PpcInstructionEscaper.escapeBinary(_ins(0x48001235), lower_addr=0x10000000, upper_addr=0x10100000)
        self.assertEqual(near, far)
        self.assertIn("?", near)

    def testAFrameOffsetIsKept(self):
        # stw r0, 20(r1): an offset off the stack pointer says something about the function
        escaped = PpcInstructionEscaper.escapeBinary(_ins(0x90010014), lower_addr=0x10000000, upper_addr=0x10100000)
        self.assertNotIn("?", escaped)


class PpcLoaderTest(unittest.TestCase):
    def testElfMachineAndByteOrder(self):
        for name, truth in FIXTURES.items():
            with self.subTest(fixture=name):
                architecture, bitness, has_backend = _resolve_elf_machine(lief.parse(_decode(name)))
                self.assertEqual([architecture, bitness], truth["architecture"])
                self.assertTrue(has_backend)

    def testABufferNamedPowerPcIsAnalyzed(self):
        # mflr r0; stwu r1, -16(r1); stw r0, 20(r1); bl .+20; lwz r0, 20(r1); addi r1, r1, 16; mtlr r0; blr; blr
        words = (MFLR_R0, 0x9421FFF0, 0x90010014, 0x48000015, 0x80010014, 0x38210010, 0x7C0803A6, BLR, BLR)
        for architecture, byteorder in (("ppc", "big"), ("ppcle", "little")):
            with self.subTest(architecture=architecture):
                code = b"".join(word.to_bytes(4, byteorder) for word in words)
                report = Disassembler(SmdaConfig()).disassembleBuffer(code, 0x10000000, 32, architecture=architecture)
                self.assertEqual((report.status, report.architecture), ("ok", architecture))
                self.assertEqual(sorted(f.offset for f in report.getFunctions()), [0x10000000, 0x10000020])

    @pytest.mark.slow
    def testABufferOf64BitCodeIsToldFromItsFrames(self):
        for name, architecture in (("ppc64_cxx_gcc_Os_xored", "ppc"), ("ppc64le_zlib_gcc_O2_xored", "ppcle")):
            with self.subTest(fixture=name):
                parsed = lief.parse(_decode(name))
                text = next(section for section in parsed.sections if section.name == ".text")
                report = Disassembler(SmdaConfig()).disassembleBuffer(bytes(text.content), text.virtual_address)
                self.assertEqual((report.status, report.architecture, report.bitness), ("ok", architecture, 64))


class PpcCallTest(unittest.TestCase):
    BASE = 0x10000000
    # mflr r0; stwu r1, -16(r1); stw r0, 20(r1)
    OPENING = (MFLR_R0, 0x9421FFF0, 0x90010014)
    # lwz r0, 20(r1); addi r1, r1, 16; mtlr r0; blr
    CLOSING = (0x80010014, 0x38210010, 0x7C0803A6, BLR)

    def _analyze(self, words):
        disassembler = Disassembler(SmdaConfig())
        code = b"".join(word.to_bytes(4, "big") for word in words)
        return disassembler, disassembler.disassembleBuffer(code, self.BASE, 32, architecture="ppc")

    def testACalleeThatDoesNotReturnEndsItsCaller(self):
        words = (
            *self.OPENING,
            0x4800001D,  # bl .+0x1c: the exit below
            *self.CLOSING,  # what the compiler put behind the call belongs to nothing
            NOP,
            NOP,
            0x38000001,  # +0x28: li r0, 1; sc: nothing runs on behind the exit
            0x44000002,
            *self.OPENING,  # +0x30: a function that returns
            *self.CLOSING,
            *self.OPENING,  # +0x4c: a function whose last instruction calls the exit
            0x4BFFFFD1,
            0x48000000,  # +0x5c: b .
        )
        disassembler, report = self._analyze(words)
        never_returns = disassembler.disassembler.fc_manager.neverReturns
        self.assertEqual(
            [never_returns(self.BASE + offset) for offset in (0x28, 0x30, 0x4C, 0x5C)], [True, False, True, True]
        )
        self.assertEqual(report.getFunction(self.BASE + 0x28).num_instructions, 2)
        self.assertEqual(report.getFunction(self.BASE).num_instructions, 4)
        self.assertEqual(report.getFunction(self.BASE).outrefs, {self.BASE + 0xC: [self.BASE + 0x28]})

    def testACallThroughARegisterSetInThePrologueIsFollowed(self):
        # stw r31, 12(r1); lis r31, 0x1000; ori r31, r31, 0x120; sixty instructions; mtctr r31; bctrl
        setup = (0x93E1000C, 0x3FE01000, 0x63FF0120)
        words = (*self.OPENING, *setup, *(0x38630001,) * 60, 0x7FE903A6, 0x4E800421, *self.CLOSING, 0x38600000, BLR)
        _disassembler, report = self._analyze(words)
        self.assertEqual(report.getFunction(self.BASE).outrefs, {self.BASE + 0x10C: [self.BASE + 0x120]})

    def testACallThroughTheCountRegisterWithAConstantIsFollowed(self):
        # lis r9, 0x1000; ori r9, r9, 0x30; mtctr r9; bctrl
        words = (*self.OPENING, 0x3D201000, 0x61290030, 0x7D2903A6, 0x4E800421, *self.CLOSING, NOP, 0x38600000, BLR)
        _disassembler, report = self._analyze(words)
        self.assertEqual(sorted(f.offset for f in report.getFunctions()), [self.BASE, self.BASE + 0x30])
        self.assertEqual(report.getFunction(self.BASE).outrefs, {self.BASE + 0x18: [self.BASE + 0x30]})

    def testAJumpToAFrameOpeningBehindTheFunctionEndLeavesTheFunction(self):
        # glibc's __sigsetjmp: code with no frame jumps over padding to __sigjmp_save, which opens one
        words = (
            *self.OPENING,
            0x48000015,  # bl .+0x14
            *self.CLOSING,
            0x38A50020,  # +0x20: addi r5, r5, 32; stvx v31, 0, r6; b .+12
            0x7FE031CE,
            0x4800000C,
            NOP,
            NOP,
            0x9421FFE0,  # +0x34: stwu r1, -32(r1); cmpwi r4, 0; mflr r0; ...
            0x2C040000,
            MFLR_R0,
            0x90010024,
            0x80010024,
            0x38210020,
            0x7C0803A6,
            BLR,
        )
        _disassembler, report = self._analyze(words)
        self.assertEqual(
            [(f.offset - self.BASE, f.num_instructions) for f in report.getFunctions()], [(0, 8), (0x20, 3), (0x34, 8)]
        )

    def testAJumpBehindTakingTheFrameDownLeavesTheFunction(self):
        # busybox seek_by_jump, gcc -O2: the sibling call of the function behind, which nothing
        # else leads to and which stands behind a call that does not return
        target = (0x9421FFF0, 0x38600001, 0x38210010, BLR)  # stwu r1, -16(r1); li r3, 1; addi r1, r1, 16; blr
        with_lr = (
            *self.OPENING,
            0x2C030000,  # cmpwi r3, 0; beq .+0x14
            0x41820014,
            0x80010014,  # lwz r0, 20(r1); addi r1, r1, 16; mtlr r0; b .+0xc
            0x38210010,
            0x7C0803A6,
            0x4800000C,
            0x38600001,  # +0x24: li r3, 1; bl .+0x14
            0x48000015,
            *target,  # +0x2c
            0x48000000,  # +0x3c: b .
        )
        # the same in a function that kept the return address where it was
        without_lr = (
            0x9421FFF0,  # stwu r1, -16(r1); cmpwi r3, 0; beq .+0xc
            0x2C030000,
            0x4182000C,
            0x38210010,  # addi r1, r1, 16; b .+0xc
            0x4800000C,
            0x38600001,  # +0x14: li r3, 1; bl .+0x14
            0x48000015,
            *target,  # +0x1c
            0x48000000,  # +0x2c: b .
        )
        for words, starts in ((with_lr, [(0, 11), (0x2C, 4), (0x3C, 1)]), (without_lr, [(0, 7), (0x1C, 4), (0x2C, 1)])):
            with self.subTest(words=len(words)):
                _disassembler, report = self._analyze(words)
                self.assertEqual([(f.offset - self.BASE, f.num_instructions) for f in report.getFunctions()], starts)

    def testAFrameOpenedBehindAnEarlyTailCallBelongsToTheFunction(self):
        # busybox builtin_local, clang -Os for ELFv2: nothing calls it directly, and its frame
        # opens behind `beq`, a tail call and a zero word, where a function could start as well
        caller = (MFLR_R0, 0xF821FFE1, 0xF8010030, 0x48000091, NOP, 0x38210020, 0xE8010010, 0x7C0803A6, BLR, NOP)
        function = (
            0x3C4C0004,  # +0x28: addis r2, r12, 4; addi r2, r2, 8440
            0x384220F8,
            0x3C820001,  # addis r4, r2, 1; ld r4, -27608(r4); lwz r5, 196(r4); cmplwi r5, 0
            0xE8849428,
            0x80A400C4,
            0x28050000,
            0x41820020,  # beq .+0x20
            0x808400C0,
            0x38630008,
            0x54841838,
            0x3884FFF8,
            0x78840020,
            0x4800003C,  # b .+0x3c
            0x00000000,
            MFLR_R0,  # +0x60: mflr r0; stdu r1, -96(r1); std r0, 112(r1)
            0xF821FFA1,
            0xF8010070,
            0xE8830000,
            0x3C62FFE9,
            0x3863A42A,
            0x4800001D,  # bl .+0x1c
            NOP,
            0x38600001,
            0x38210060,
            0xE8010010,
            0x7C0803A6,
            BLR,
        )
        code = b"".join(word.to_bytes(4, "little") for word in (*caller, *function, 0x38600000, BLR))
        report = Disassembler(SmdaConfig()).disassembleBuffer(code, self.BASE, 64, architecture="ppcle")
        self.assertEqual(
            [(f.offset - self.BASE, f.num_instructions) for f in report.getFunctions()], [(0, 9), (0x28, 26), (0x94, 2)]
        )

    def testABranchOnAnotherCompareDoesNotHideTheBoundOfASwitch(self):
        # busybox xz_dec_lzma2_run, gcc -Os: the bound is checked in cr7, and the way from the
        # check to the dispatch passes a branch on cr0, set by a compare of two other registers
        dispatch = (
            0x3F201000,  # +0x28: lis r25, 0x1000; addi r25, r25, 0xb8: the table
            0x3B3900B8,
            0x813E0004,  # lwz r9, 4(r30); lwz r8, 8(r30); lwz r10, 64(r31)
            0x811E0008,
            0x815F0040,
            0x7C094040,  # cmplw r9, r8
            0x2B8A0008,  # cmplwi cr7, r10, 8
            0x41800010,  # blt .+0x10
            0x280A0007,  # cmplwi r10, 7; beq (case 7); b (exit)
            0x41820058,
            0x48000064,
            0x419DFFF0,  # bgt cr7, .-0x10
            0x554A103A,  # slwi r10, r10, 2; lwzx r10, r25, r10; add r10, r10, r25; mtctr r10; bctr
            0x7D59502E,
            0x7D4ACA14,
            0x7D4903A6,
            0x4E800420,
        )
        cases = tuple(word for case in range(9) for word in (0x38600000 | case, BLR))  # li r3, case; blr
        table = tuple((4 * (27 + 2 * case - 46)) & 0xFFFFFFFF for case in range(9))
        words = (*self.OPENING, 0x4800001D, *self.CLOSING, NOP, NOP, *dispatch, *cases, BLR, *table)
        _disassembler, report = self._analyze(words)
        self.assertEqual(report.getFunction(self.BASE + 0x28).num_instructions, len(dispatch) + len(cases) + 1)
        self.assertEqual(len(list(report.getFunctions())), 2)

    # gcc -O0, ppc64le: index and table entry go through f0 on their way from one register to the next
    FLOAT_MOVE_DISPATCH = (
        MFLR_R0,
        0xF8010010,
        0xF821FF91,
        0x48000015,  # bl .+0x14
        0x38210070,
        0xE8010010,
        0x7C0803A6,
        BLR,
        0xF821FF01,  # +0x20: stdu r1, -0x100(r1); stw r3, 0xc0(r1); lwz r9, 0xc0(r1)
        0x906100C0,
        0x812100C0,
        0x2B890008,  # cmplwi cr7, r9, 8; bgt cr7, (exit)
        0x419D009C,
        0x79290020,  # clrldi r9, r9, 32; std r9, 0xc8(r1); lfd f0, 0xc8(r1); stfd f0, 0xc8(r1)
        0xF92100C8,
        0xC80100C8,
        0xD80100C8,
        0xE8E100C8,  # ld r7, 0xc8(r1); sldi r10, r7, 2
        0x78EA1764,
        0x3D001000,  # lis r8, 0x1000; addi r9, r8, 0xd4: the table
        0x392800D4,
        0x7D2A4A14,  # add r9, r10, r9; lwz r10, 0(r9)
        0x81490000,
        0x3CE01000,
        0x392700D4,
        0x7D4A07B4,  # extsw r10, r10; std r10, 0xc8(r1); lfd f0, 0xc8(r1); stfd f0, 0xc8(r1)
        0xF94100C8,
        0xC80100C8,
        0xD80100C8,  # +0x70
        0xE90100C8,  # ld r8, 0xc8(r1); add r9, r8, r9; mtctr r9; bctr
        0x7D284A14,
        0x7D2903A6,
        0x4E800420,
        *(word for case in range(9) for word in (0x38600000 | case, 0x48000044 - 8 * case)),  # li r3, case; b (exit)
        0x38210100,  # addi r1, r1, 0x100; blr
        BLR,
        *(0xFFFFFFB0 + 8 * case for case in range(9)),
    )

    def _dispatchLength(self, words):
        report = Disassembler(SmdaConfig()).disassembleBuffer(
            b"".join(word.to_bytes(4, "big") for word in words), self.BASE, 64, architecture="ppc"
        )
        return report.getFunction(self.BASE + 0x20).num_instructions

    def testAValueStoredBackByTheFloatRegisterThatLoadedItIsFollowed(self):
        self.assertEqual(self._dispatchLength(self.FLOAT_MOVE_DISPATCH), 45)

    def testAFloatRegisterStoringSomethingElseEndsTheWalk(self):
        words = list(self.FLOAT_MOVE_DISPATCH)
        words[28] = 0xD82100C8  # stfd f1, 0xc8(r1)
        self.assertEqual(self._dispatchLength(words), 27)
        # the entry kept at 0xd0(r1), where f0 stores what it loaded from 0xc8(r1)
        words[26], words[28], words[29] = 0xF94100D0, 0xD80100D0, 0xE90100D0
        self.assertEqual(self._dispatchLength(words), 27)
        # lfs f0, 0xc8(r1); stfs f0, 0xc8(r1): a single, rounded on its way
        words = list(self.FLOAT_MOVE_DISPATCH)
        words[27], words[28] = 0xC00100C8, 0xD00100C8
        self.assertEqual(self._dispatchLength(words), 27)

    def testABranchBehindTheBoundThatGoesByNoCompareHidesIt(self):
        # between the check and the dispatch a branch on what `andi.` left in cr0: whether that
        # says something about the index is not known, the table is left alone
        dispatch = (
            0x3F201000,  # +0x28: lis r25, 0x1000; addi r25, r25, 0xa4: the table
            0x3B3900A4,
            0x815F0040,  # lwz r10, 64(r31)
            0x2B8A0008,  # cmplwi cr7, r10, 8; bgt cr7, (exit)
            0x419D0068,
            0x71090001,  # andi. r9, r8, 1; beq (exit)
            0x41820060,
            0x554A103A,  # slwi r10, r10, 2; lwzx r10, r25, r10; add r10, r10, r25; mtctr r10; bctr
            0x7D59502E,
            0x7D4ACA14,
            0x7D4903A6,
            0x4E800420,
        )
        cases = tuple(word for case in range(9) for word in (0x38600000 | case, BLR))  # li r3, case; blr
        table = tuple((4 * (22 + 2 * case - 41)) & 0xFFFFFFFF for case in range(9))
        words = (*self.OPENING, 0x4800001D, *self.CLOSING, NOP, NOP, *dispatch, *cases, BLR, *table)
        _disassembler, report = self._analyze(words)
        self.assertEqual(report.getFunction(self.BASE + 0x28).num_instructions, len(dispatch) + 1)
        # with a compare of another register in its place the cases are reached
        words = (*words[:15], 0x2C080003, *words[16:])
        _disassembler, report = self._analyze(words)
        self.assertEqual(report.getFunction(self.BASE + 0x28).num_instructions, len(dispatch) + len(cases) + 1)

    def testCodeThatRunsThroughPaddingIntoACalledFunctionEndsThere(self):
        # gcc: `bgt` to the unreachable default, which is the nops in front of the next function
        words = (
            *self.OPENING,
            0x48000019,  # bl .+0x18; bl .+0x2c
            0x4800002D,
            *self.CLOSING,
            0x28040008,  # +0x24: cmplwi r4, 8; bgt .+12; li r3, 0; blr; nop; nop
            0x4181000C,
            0x38600000,
            BLR,
            NOP,
            NOP,
            0x38600001,  # +0x3c: li r3, 1; blr
            BLR,
        )
        _disassembler, report = self._analyze(words)
        self.assertEqual(
            [(f.offset - self.BASE, f.num_instructions) for f in report.getFunctions()], [(0, 9), (0x24, 6), (0x3C, 2)]
        )

    def testACallToTheNextWordIsACallWhereNothingTakesTheLinkRegister(self):
        # the callee does not return and was placed right behind its caller: bl .+4; b .
        words = (*self.OPENING, 0x48000015, *self.CLOSING, *self.OPENING, 0x48000005, 0x48000000)
        _disassembler, report = self._analyze(words)
        self.assertEqual(
            [(f.offset - self.BASE, f.num_instructions) for f in report.getFunctions()], [(0, 4), (0x20, 4), (0x30, 1)]
        )
        self.assertEqual(report.getFunction(self.BASE + 0x20).outrefs, {self.BASE + 0x2C: [self.BASE + 0x30]})


class PpcDecoderSpellingTest(unittest.TestCase):
    def testBranchesWithAPredictionHint(self):
        # mflr r0; stwu; cmpwi r3, 0; beqlr-; li r3, 1; beql- .+16; addi r1, r1, 16; mtlr r0; blr; blr
        words = (MFLR_R0, 0x9421FFF0, 0x2C030000, 0x4DC20020, 0x38600001, 0x41C20011, 0x38210010, 0x7C0803A6, BLR, BLR)
        code = b"".join(word.to_bytes(4, "big") for word in words)
        report = Disassembler(SmdaConfig()).disassembleBuffer(code, 0x1000, 32, architecture="ppc")
        function = report.getFunction(0x1000)
        self.assertEqual([i.mnemonic for i in function.getInstructions()][3:6:2], ["beqlr-", "beql-"])
        # the conditional return ends its block, the conditional call does not
        self.assertEqual(sorted(function.blocks), [0x1000, 0x1010])
        self.assertEqual((function.num_calls, function.num_returns), (1, 2))
        self.assertEqual(function.outrefs, {0x1014: [0x1024]})

    def testTheStubOfASharedObjectThatTestsTheTocOfItsCallee(self):
        # lighttpd mod_cgi.so, gcc 13 -O2 ELFv1: std r2, 40(r1); ld r12, -32008(r2); mtctr r12;
        # ld r2, -32000(r2); cmpldi r2, 0; bnectr+; b <resolver>
        stub = (0xF8410028, 0xE98282F8, 0x7D8903A6, 0xE8428300, 0x28220000, 0x4CE20420, 0x4800347C)
        backend = PpcBackend.PpcBackend()
        disassembler = SimpleNamespace(
            active_api_providers=[object()],
            wordAt=lambda address: stub[(address - 0x1AC0) // 4] if 0x1AC0 <= address < 0x1ADC else None,
            fc_manager=SimpleNamespace(module_toc=0x28000, module_got=None),
            getBitMask=lambda: 0xFFFFFFFFFFFFFFFF,
        )
        with mock.patch.object(backend, "importAt", side_effect=lambda d, slot: ("libc.so.6", "stat64")) as slot:
            self.assertEqual(
                backend._stubImport(disassembler, None, 0x1000, 0x1AC0), (0x28000 - 32008, ("libc.so.6", "stat64"))
            )
        slot.assert_called_once_with(disassembler, 0x28000 - 32008)
        # on its own the stub is the thunk of that import
        # mflr r0; stdu r1, -32(r1); bl <stub>; nop; blr
        caller = (MFLR_R0, 0xF821FFE1, 0x4BFFFFDD, NOP, BLR)
        code = b"".join(word.to_bytes(4, "big") for word in stub + caller)
        resolved = ("api", 0x28000 - 32008, ("libc.so.6", "stat64"))
        with mock.patch.object(PpcBackend.PpcBackend, "_registerTarget", return_value=resolved) as asked:
            report = Disassembler(SmdaConfig()).disassembleBuffer(code, 0x1AC0, 64, architecture="ppc")
        asked.assert_called_once()
        function = report.getFunction(0x1AC0)
        self.assertEqual(function.apirefs, {0x1AD4: "libc.so.6!stat64"})
        self.assertTrue(function.isApiThunk())


class PpcHostileInputTest(unittest.TestCase):
    """Code built to make every register branch look through its whole function."""

    PROLOGUE = (MFLR_R0, 0x9421FFF0)
    # mtctr r31; bctrl
    REGISTER_CALL = (0x7FE903A6, 0x4E800421)

    def _analyze(self, words):
        code = b"".join(word.to_bytes(4, "big") for word in words)
        report = Disassembler(SmdaConfig()).disassembleBuffer(code, 0x10000000, 32, architecture="ppc")
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.getFunction(0x10000000).num_instructions, len(words))

    def testWalksOfOneFunctionHaveABudget(self):
        calls = 600
        with (
            mock.patch.object(SliceEvaluator, "_BUDGET", 1 << 12),
            mock.patch.object(slicing, "path", wraps=slicing.path) as walked,
        ):
            self._analyze(self.PROLOGUE + self.REGISTER_CALL * calls + (BLR,))
        self.assertLess(walked.call_count, calls // 2)

    def testManyWritersOfAKeptRegisterAreNotAllFollowed(self):
        # mr r31, r30 two thousand times, then one call through r31: which of them reach it
        writers = 2000
        with (
            mock.patch.object(SliceEvaluator, "_BUDGET", 1 << 16),
            mock.patch.object(SliceEvaluator, "reaches", wraps=slicing.reaches) as followed,
        ):
            self._analyze(self.PROLOGUE + (0x7FDFF378,) * writers + (0x38630001,) * 48 + self.REGISTER_CALL + (BLR,))
        self.assertLess(followed.call_count, writers // 4)

    @staticmethod
    def _callsInto(first, targets):
        """`first`, then a function with a call to each of its words in `targets`."""
        calls = (0x48000001 | ((to - (len(first) + 2 + k)) * 4 & 0x03FFFFFC) for k, to in enumerate(targets))
        return b"".join(word.to_bytes(4, "big") for word in (*first, MFLR_R0, 0x9421FFF0, *calls, BLR))

    def _spent(self, first, targets):
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleBuffer(self._callsInto(first, targets), 0x10000000, 32, architecture="ppc")
        self.assertEqual(report.status, "ok")
        return disassembler.disassembler.fc_manager

    def testAPaddingRunIsWalkedOnce(self):
        # a run of nops inside one function, a call to every one of them from the next
        nops = 400
        first = (*self.PROLOGUE, 0x38630001, *(NOP,) * nops, 0x38630001, BLR)
        disassembler = Disassembler(SmdaConfig())
        disassembler.disassembleBuffer(self._callsInto(first, range(3, 3 + nops)), 0x10000000, 32, architecture="ppc")
        manager = disassembler.disassembler.fc_manager
        manager._padding_run_starts.clear()
        with mock.patch.object(manager, "_wordAt", wraps=manager._wordAt) as read:
            for index in range(3, 4 + nops):
                self.assertIsNone(manager.paddingStart(0x10000000 + 4 * index))
        self.assertLess(read.call_count, 4 * nops)

    def testWalksForCalleesThatDoNotReturnHaveAnAllowanceForTheModule(self):
        # the same with a run of code: every call asks whether its callee returns
        run = 2000
        manager = self._spent((*self.PROLOGUE, *(0x38630001,) * run, 0x7FE00008), range(2, 2 + run))
        self.assertLess(manager._noreturn_allowance, run * 64)
        # past the allowance sixteen words per call
        self.assertLessEqual(manager._noreturn_spent, manager._noreturn_allowance + 8192 + run * 16)

    def testWordsThatLeadToAReturnAreWalkedOnce(self):
        run = 2000
        manager = self._spent((*self.PROLOGUE, *(0x38630001,) * run, BLR), range(2, 2 + run))
        self.assertLess(manager._noreturn_spent, 3 * run)

    def testASpentAllowanceDoesNotChangeASmallFunction(self):
        # behind twelve calls into a long run: bl T; addi; addi r1, r1, 16; blr; T: fourteen addi, b .
        run = 8300
        first = (*self.PROLOGUE, *(0x38630001,) * run, BLR)
        code = self._callsInto(first, range(2, 14))
        victim = 0x10000000 + len(code)
        code += b"".join(
            word.to_bytes(4, "big")
            for word in (*self.PROLOGUE, 0x48000011, 0x38630001, 0x38210010, BLR, *(0x38630001,) * 14, 0x48000000)
        )
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleBuffer(code, 0x10000000, 32, architecture="ppc")
        manager = disassembler.disassembler.fc_manager
        self.assertGreater(manager._noreturn_spent, manager._noreturn_allowance)
        # the callee has no way back, so the three words behind the call are not reached
        self.assertEqual(report.getFunction(victim).num_instructions, 3)

    def testInstructionsAreInOrderForEveryWalk(self):
        state = FunctionAnalysisState(0x1000, None)
        nop = (4, "nop", "", b"\x60\x00\x00\x00")
        for address in range(0x2000, 0x2100, 4):
            state.addInstruction(address, *nop)
        # decoded upwards: nothing to sort
        self.assertTrue(state._instructions_sorted)
        # a few in front are put in place, many are left to one sort
        for late in (3, 200):
            with mock.patch("smda.ppc.FunctionAnalysisState.insort", wraps=insort) as placed:
                for address in range(0x2000 - 4 * late * 2, 0x2000 - 4 * late, 4):
                    state.addInstruction(address, *nop)
                self.assertFalse(state._instructions_sorted)
                state.backtrackInstructions(0x2000, 0)
            self.assertEqual(placed.call_count, late if late < 64 else 0)
            self.assertTrue(state._instructions_sorted)
            self.assertEqual(state.instructions, sorted(state.instructions))
            self.assertEqual(state._ordered, len(state.instructions))

    def testWhatIsRememberedOfAWalkHoldsForEveryWalk(self):
        trap, addi, base = 0x7FE00008, 0x38630001, 0x10000000
        # eight functions that call the next one and return, the last one calls a trap
        chain = (0x48000009, BLR) * 8 + (trap,)
        # a run into a trap; beq .+12, addi, trap, blr
        words = (*chain, addi, addi, trap, 0x4182000C, addi, trap, BLR)
        code = b"".join(word.to_bytes(4, "big") for word in words)
        disassembler = Disassembler(SmdaConfig())
        disassembler.disassembleBuffer(code, base, 32, architecture="ppc")
        manager = disassembler.disassembler.fc_manager
        manager._never_returns.clear()
        manager._returning.clear()
        at = lambda index: base + 4 * index  # noqa: E731
        # the look from the first function is cut at the eighth call and takes it to return
        self.assertFalse(manager.neverReturns(at(0)))
        self.assertTrue(manager.neverReturns(at(14)))
        self.assertTrue(manager.neverReturns(at(17)))
        self.assertTrue(manager.neverReturns(at(18)))
        # the branch's arm returns, the words behind the branch do not
        self.assertFalse(manager.neverReturns(at(20)))
        self.assertTrue(manager.neverReturns(at(21)))
        self.assertFalse(manager.neverReturns(at(23)))
        self.assertNotIn(at(21), manager._returning)

    def testAConditionalJumpThroughCtrIsOnlyLookedUpInAStub(self):
        # mtctr r31, then bnectr+ six hundred times
        jumps = 600
        with mock.patch.object(slicing, "path", wraps=slicing.path) as walked:
            self._analyze(self.PROLOGUE + (0x7FE903A6,) + (0x4CE20420,) * jumps + (BLR,))
        self.assertLess(walked.call_count, 8)

    def testTheGotPointerIsLookedUpOncePerWriter(self):
        backend = PpcBackend.PpcBackend()
        constant = mock.Mock(return_value=None)
        disassembler = SimpleNamespace(
            wordAt=lambda address: 0x7C7E1B78,
            jumptable_analyzer=SimpleNamespace(evaluator=SimpleNamespace(constant=constant)),
        )
        state = SimpleNamespace(got_pointer=None, got_writers_seen=-1, register_writers={30: [(0x1000, 4)]})
        for _ in range(3):
            self.assertIsNone(backend._gotPointer(disassembler, state))
        self.assertEqual(constant.call_count, 1)
        state.register_writers[30].append((0x1004, 4))
        backend._gotPointer(disassembler, state)
        self.assertEqual(constant.call_args_list[-1].args[1], 0x1008)
        # lmw r30, -8(r1) in the epilogue is not one of them
        words = {0x1004: 0xBBC1FFF8}
        disassembler.wordAt = lambda address: words.get(address, 0x7C7E1B78)
        state.register_writers[30].append((0x1008, 4))
        backend._gotPointer(disassembler, state)
        self.assertEqual(constant.call_args_list[-1].args[1], 0x1004)
        # more writers than a setup has: no lookup at all
        state.register_writers[30] = [(0x1000 + 4 * k, 4) for k in range(PpcBackend._GOT_WRITERS + 1)]
        backend._gotPointer(disassembler, state)
        self.assertEqual(constant.call_count, 3)


if __name__ == "__main__":
    unittest.main()
