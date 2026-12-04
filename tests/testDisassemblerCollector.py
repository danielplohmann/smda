import gc
import unittest
import weakref
from unittest import mock

from smda.common.SmdaReport import SmdaReport
from smda.Disassembler import Disassembler

X86 = bytes([0x55, 0x48, 0x89, 0xE5, 0x5D, 0xC3])  # push rbp; mov rbp, rsp; pop rbp; ret


class TestCollectorSuspendedDuringAnalysis(unittest.TestCase):
    """Full collections over the growing analysis heap find no garbage, so they are skipped."""

    def setUp(self):
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)
        self.collecting = []

    def _recordingReport(self, *args, **kwargs):
        self.collecting.append(gc.isenabled())
        return SmdaReport(*args, **kwargs)

    def test_collector_is_off_while_analysing_and_back_on_afterwards(self):
        gc.enable()
        with mock.patch("smda.Disassembler.SmdaReport", side_effect=self._recordingReport):
            report = Disassembler().disassembleBuffer(X86, 0x400000, bitness=64, architecture="intel")

        self.assertEqual(report.status, "ok")
        self.assertEqual(self.collecting, [False])
        self.assertTrue(gc.isenabled())

    def test_collector_is_back_on_after_a_failed_analysis(self):
        gc.enable()
        with mock.patch("smda.Disassembler.SmdaReport", side_effect=[RuntimeError("boom"), SmdaReport()]):
            report = Disassembler().disassembleBuffer(X86, 0x400000, bitness=64, architecture="intel")

        self.assertEqual(report.status, "error")
        self.assertTrue(gc.isenabled())

    def test_a_caller_that_disabled_the_collector_keeps_it_disabled(self):
        gc.disable()
        Disassembler().disassembleBuffer(X86, 0x400000, bitness=64, architecture="intel")

        self.assertFalse(gc.isenabled())


class TestFinishedWorkIsLetGo(unittest.TestCase):
    """The working state of an analysis is larger than its report. It has to go when the last
    reference to it does, without waiting for the collector."""

    def setUp(self):
        self.addCleanup(gc.enable if gc.isenabled() else gc.disable)
        gc.enable()

    @staticmethod
    def _analyse(disassembler):
        return disassembler.disassembleBuffer(X86, 0x400000, bitness=64, architecture="intel")

    def test_the_working_state_goes_with_its_disassembler_without_a_collector_run(self):
        disassembler = Disassembler()
        report = self._analyse(disassembler)
        engine = weakref.ref(disassembler.disassembler)
        result = weakref.ref(disassembler.disassembly)
        gc.disable()
        del disassembler

        self.assertEqual(report.status, "ok")
        self.assertIsNone(engine())
        self.assertIsNone(result())

    def test_a_function_analysed_after_the_buffer_gets_its_analyzers_back(self):
        disassembler = Disassembler()
        self._analyse(disassembler)
        engine = disassembler.disassembler
        self.assertIsNone(engine.indcall_analyzer)
        self.assertIsNone(engine.jumptable_analyzer)

        engine.analyzeFunction(0x400000)

        self.assertIsNotNone(engine.indcall_analyzer)
        self.assertIsNotNone(engine.jumptable_analyzer)

    def test_the_last_result_is_not_kept_next_to_the_new_one(self):
        disassembler = Disassembler()
        self._analyse(disassembler)
        last = weakref.ref(disassembler.disassembly)
        seen = []

        def recordingTimeoutCheck():
            seen.append(last() is None)
            return False

        # asked now and then while the analysis runs
        disassembler._callbackAnalysisTimeout = recordingTimeoutCheck
        self._analyse(disassembler)

        self.assertTrue(seen)
        self.assertEqual(set(seen), {True})


if __name__ == "__main__":
    unittest.main()
