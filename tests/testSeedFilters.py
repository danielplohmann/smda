import types
import unittest

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from smda.common.FunctionCandidateManager import FunctionCandidateManager
from smda.Disassembler import Disassembler
from smda.intel.FunctionCandidateManager import FunctionCandidateManager as IntelFunctionCandidateManager
from smda.intel.X86Backend import X86Backend
from smda.SmdaConfig import SmdaConfig


def _sections(*bounds):
    return types.SimpleNamespace(
        getSections=lambda: iter((f"s{i}", start, end) for i, (start, end) in enumerate(bounds))
    )


class SharesSectionTest(unittest.TestCase):
    def _manager(self, binary_info):
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = types.SimpleNamespace(binary_info=binary_info)
        return manager

    def test_addresses_in_one_section(self):
        manager = self._manager(_sections((0x1000, 0x2000), (0x2000, 0x3000)))
        self.assertTrue(manager.sharesSection(0x1010, 0x1FF0))
        self.assertFalse(manager.sharesSection(0x1010, 0x2010))
        self.assertFalse(manager.sharesSection(0x1010, 0x0FF0))

    def test_outside_every_section(self):
        manager = self._manager(_sections((0x1000, 0x2000)))
        self.assertFalse(manager.sharesSection(0x0800, 0x0810))
        self.assertFalse(manager.sharesSection(0x2800, 0x2810))

    def test_an_image_without_sections_does_not_restrict(self):
        manager = self._manager(_sections())
        self.assertTrue(manager.sharesSection(0x1000, 0x9000))


class CalledEntryBetweenTest(unittest.TestCase):
    def _manager(self, functions, called, uncalled):
        manager = IntelFunctionCandidateManager(SmdaConfig())
        manager.disassembly = types.SimpleNamespace(functions=dict.fromkeys(functions, []))
        manager.candidates = {}
        for addr in called:
            manager.candidates[addr] = types.SimpleNamespace(call_ref_sources={0x10})
        for addr in uncalled:
            manager.candidates[addr] = types.SimpleNamespace(call_ref_sources=set())
        return manager

    def test_short_and_long_spans_agree(self):
        # a short span is answered by looking at each address, a long one from a sorted index;
        # 0x1400 and 0x5000 are candidates nothing calls
        manager = self._manager(functions=[0x1000, 0x9000], called=[0x1800], uncalled=[0x1400, 0x5000])
        entries = (0x1000, 0x1800, 0x9000)
        for low, high in ((0x1000, 0x1800), (0x1000, 0x1801), (0x1300, 0x1500), (0x1801, 0x8FFF), (0x0FFF, 0x9001)):
            expected = any(low < addr < high for addr in entries)
            self.assertEqual(manager.calledEntryBetween(low, high), expected, (hex(low), hex(high)))


class SeedAddressTakenCodeTest(unittest.TestCase):
    def _seed(self, target, sections=((0x140001000, 0x140010000), (0x140010000, 0x140020000))):
        manager = IntelFunctionCandidateManager(SmdaConfig())
        manager.disassembly = types.SimpleNamespace(binary_info=_sections(*sections))
        seeded = []
        manager.isFunctionCandidate = lambda addr: False
        manager.declaredFdeRangeContaining = lambda addr: None
        manager.addCandidate = seeded.append
        code = bytes.fromhex("554889e531c05dc3") * 4
        d = types.SimpleNamespace(
            fc_manager=manager,
            disassembly=types.SimpleNamespace(ins2fn={}, getBytes=lambda addr, size: code[:size]),
            capstone=Cs(CS_ARCH_X86, CS_MODE_64),
            _getDisasmWindowBuffer=lambda addr, size: code[:size],
        )
        state = types.SimpleNamespace(instruction_start_bytes=set(), start_addr=0x140002000)
        X86Backend._seedAddressTakenCode(d, target, state)
        return seeded

    def test_aligned_code_in_the_same_section_is_seeded(self):
        self.assertEqual(self._seed(0x140003000), [0x140003000])

    def test_unaligned_target_is_data(self):
        self.assertEqual(self._seed(0x140003008), [])

    def test_target_in_another_section_is_data(self):
        # Go marks .rdata executable; the type descriptors its code takes the address of live there
        self.assertEqual(self._seed(0x140012000), [])


class AnalysisReleaseTest(unittest.TestCase):
    def test_noreturn_walk_state_is_dropped_after_the_analysis(self):
        # main calls a routine that loops forever, so the walk runs; its decode cache points
        # back at the disassembler and would tie the finished analysis into a cycle
        code = bytes.fromhex("e805000000c3cccccccc" + "ebfe")
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleBuffer(code, 0x1000, 32)
        self.assertGreaterEqual(report.num_functions, 1)
        self.assertNotIn("_x86_noreturn_analyzer", vars(disassembler.disassembler.fc_manager))


if __name__ == "__main__":
    unittest.main()
