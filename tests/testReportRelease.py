import copy
import gc
import os
import pickle
import tempfile
import unittest
import weakref

from smda.common.SmdaFunction import SmdaFunction
from smda.common.SmdaReport import SmdaReport, SmdaReportReleasedError
from smda.Disassembler import Disassembler

# call second; ret | second: push rbp; mov rbp, rsp; pop rbp; ret
TWO_FUNCTIONS = bytes([0xE8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3])
BASE = 0x400000


def _report():
    report = Disassembler().disassembleBuffer(TWO_FUNCTIONS, BASE, bitness=64, architecture="intel")
    assert report.status == "ok" and sorted(report.xcfg) == [BASE, BASE + 6]
    return report


def _useEverything(report):
    # fills the lookups that hold functions, blocks and instructions a second time
    for function in report.getFunctions():
        list(function.getCodeInrefs())
        list(function.getCodeOutrefs())
        list(function.getBlocks())
        function.getInstructionAt(function.offset)
    list(report.getExportedFunctions())
    assert report.findBlockByContainedAddress(BASE + 7) is not None


class ReleasedReportIsFreedTest(unittest.TestCase):
    """A report is full of back references, so dropping one leaves the freeing to the
    collector. release() has to get the memory back with the collector off."""

    def setUp(self):
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)
        gc.disable()

    def test_a_dropped_report_waits_for_the_collector(self):
        report = _report()
        gone = weakref.ref(report)
        del report
        self.assertIsNotNone(gone())

    def test_a_released_report_goes_without_the_collector(self):
        for source in ("analysis", "fromDict"):
            with self.subTest(source=source):
                report = _report()
                if source == "fromDict":
                    report = SmdaReport.fromDict(report.toDict())
                _useEverything(report)
                functions = [weakref.ref(function) for function in report.getFunctions()]
                gone = weakref.ref(report)

                report.release()
                self.assertEqual([function() for function in functions], [None, None])
                del report
                self.assertIsNone(gone())


class ReleasedReportSaysSoTest(unittest.TestCase):
    """Nothing taken for a report without functions, or for a function without blocks."""

    def test_the_metadata_stays_and_the_report_says_it_was_released(self):
        report = _report()
        self.assertFalse(report.is_released)
        sha256, statistics = report.sha256, report.statistics.toDict()

        report.release()
        report.release()

        self.assertTrue(report.is_released)
        self.assertEqual(report.sha256, sha256)
        self.assertEqual(report.architecture, "intel")
        self.assertEqual(report.statistics.toDict(), statistics)
        self.assertIn("released", str(report))
        self.assertNotIn("functions", str(report))

    def test_whatever_needs_the_functions_raises(self):
        for source in ("analysis", "fromDict"):
            with self.subTest(source=source):
                report = _report()
                if source == "fromDict":
                    report = SmdaReport.fromDict(report.toDict())
                _useEverything(report)
                report.release()
                self._everyUseRaises(report)

    def _everyUseRaises(self, report):
        uses = {
            "getFunctions": lambda: list(report.getFunctions()),
            "getFunction": lambda: report.getFunction(BASE),
            "getExportedFunctions": lambda: list(report.getExportedFunctions()),
            "findBlockByContainedAddress": lambda: report.findBlockByContainedAddress(BASE + 7),
            "findFunctionByContainedAddress": lambda: report.findFunctionByContainedAddress(BASE + 7),
            "initCodeXrefs": report.initCodeXrefs,
            "num_functions": lambda: report.num_functions,
            "num_blocks": lambda: report.num_blocks,
            "num_instructions": lambda: report.num_instructions,
            "toDict": report.toDict,
            "xcfg[]": lambda: report.xcfg[BASE],
            "in xcfg": lambda: BASE in report.xcfg,
            "len(xcfg)": lambda: len(report.xcfg),
            "bool(xcfg)": lambda: bool(report.xcfg),
            "xcfg == {}": lambda: report.xcfg == {},
            "iter(xcfg)": lambda: list(report.xcfg),
            "xcfg.items": lambda: report.xcfg.items(),
            "xcfg.values": lambda: report.xcfg.values(),
            "dict(xcfg)": lambda: dict(report.xcfg),
            "xcfg | {}": lambda: report.xcfg | {},
            "xcfg.pop": lambda: report.xcfg.pop(BASE, None),
            "xcfg.setdefault": lambda: report.xcfg.setdefault(BASE, None),
            "xcfg[] =": lambda: report.xcfg.__setitem__(BASE, None),
        }
        for name, use in uses.items():
            with self.subTest(use=name), self.assertRaises(SmdaReportReleasedError):
                use()

    def test_a_function_kept_from_before_raises_on_every_read(self):
        report = _report()
        function = report.getFunction(BASE + 6)
        self.assertEqual(function.num_instructions, 4)

        report.release()

        self.assertIsInstance(function, SmdaFunction)
        self.assertIn("released", repr(function))
        uses = {
            "offset": lambda: function.offset,
            "blocks": lambda: function.blocks,
            "smda_report": lambda: function.smda_report,
            "num_instructions": lambda: function.num_instructions,
            "getBlocks": lambda: function.getBlocks(),
            "getInstructions": lambda: list(function.getInstructions()),
            "toDict": lambda: function.toDict(),
            "str": lambda: str(function),
            "int": lambda: int(function),
            # neither may answer as if the attribute were just missing
            "hasattr": lambda: hasattr(function, "offset"),
            "getattr with default": lambda: getattr(function, "offset", None),
        }
        for name, use in uses.items():
            with self.subTest(use=name), self.assertRaises(SmdaReportReleasedError) as raised:
                use()
            self.assertIn("release()", str(raised.exception))

    def test_a_block_or_instruction_kept_from_before_keeps_its_own_fields_only(self):
        report = _report()
        block = report.getFunction(BASE).getBlocks()[0]
        instruction, never_asked = block.instructions
        own = (block.offset, block.length, instruction.offset, instruction.mnemonic, instruction.toDict())
        self.assertEqual(block.getSuccessors(), [])
        # an answer the instruction already holds is one of its own fields
        self.assertEqual(list(instruction.getDataRefs()), [])

        report.release()

        self.assertEqual(
            (block.offset, block.length, instruction.offset, instruction.mnemonic, instruction.toDict()), own
        )
        self.assertEqual(str(instruction), "0x00400000: (    e801000000) - call 0x400006")
        self.assertEqual(list(instruction.getDataRefs()), [])
        through_the_function = {
            "block.getSuccessors": block.getSuccessors,
            "block.getPredecessors": block.getPredecessors,
            "block.getPicBlockHash": block.getPicBlockHash,
            "instruction.getDataRefs": lambda: list(never_asked.getDataRefs()),
            "instruction.getDetailed": instruction.getDetailed,
            "instruction.smda_function.offset": lambda: instruction.smda_function.offset,
        }
        for name, use in through_the_function.items():
            with self.subTest(use=name), self.assertRaises(SmdaReportReleasedError):
                use()

    def test_a_released_report_can_be_pickled_and_copied_and_stays_released(self):
        report = _report()
        report.release()
        for name, clone in (("pickle", pickle.loads(pickle.dumps(report))), ("deepcopy", copy.deepcopy(report))):
            with self.subTest(way=name):
                self.assertTrue(clone.is_released)
                self.assertEqual(clone.sha256, report.sha256)
                with self.assertRaises(SmdaReportReleasedError):
                    clone.getFunction(BASE)

    def test_toFile_of_a_released_report_leaves_the_file_as_it_was(self):
        report = _report()
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "report.smda")
            report.toFile(path)
            with open(path, "rb") as written:
                before = written.read()
            report.release()
            with self.assertRaises(SmdaReportReleasedError):
                report.toFile(path)
            with open(path, "rb") as written:
                self.assertEqual(written.read(), before)

    def test_a_function_of_a_subclass_raises_and_stays_an_instance_of_it(self):
        class Tagged(SmdaFunction):
            __slots__ = ("tag", "__private")

        report = _report()
        tagged = Tagged(smda_report=report)
        tagged.offset = BASE + 0x100
        tagged.tag = "kept"
        tagged._Tagged__private = "kept too"
        report.xcfg[tagged.offset] = tagged
        other = Tagged(smda_report=report)
        other.offset = BASE + 0x200
        report.xcfg[other.offset] = other
        plain = report.getFunction(BASE)

        report.release()

        self.assertIsInstance(tagged, Tagged)
        self.assertIs(type(tagged), type(other))
        self.assertIn("released", repr(tagged))
        self.assertEqual(object.__getattribute__(tagged, "__dict__"), {})
        for name in ("tag", "_Tagged__private"):
            with self.subTest(slot=name), self.assertRaises(AttributeError):
                object.__getattribute__(tagged, name)
        uses = {
            "offset": lambda: tagged.offset,
            "tag": lambda: tagged.tag,
            "getBlocks": lambda: tagged.getBlocks(),
            "num_blocks": lambda: tagged.num_blocks,
            "plain.offset": lambda: plain.offset,
        }
        for name, use in uses.items():
            with self.subTest(use=name), self.assertRaises(SmdaReportReleasedError):
                use()

    def test_other_reports_are_left_alone(self):
        kept, released = _report(), _report()
        before = kept.toDict()
        released.release()
        self.assertIs(type(kept.getFunction(BASE)), SmdaFunction)
        self.assertEqual(kept.toDict(), before)
        self.assertEqual(kept.num_functions, 2)


if __name__ == "__main__":
    unittest.main()
