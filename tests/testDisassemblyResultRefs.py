import copy
import pickle
import unittest
from unittest import mock

from smda.common.FunctionAnalysisState import FunctionAnalysisState
from smda.Disassembler import Disassembler
from smda.DisassemblyResult import AddressRefs, CodeOwners, DisassemblyResult, codeRuns, rangeBooker


class TestAddressRefs(unittest.TestCase):
    def test_a_lone_reference_is_stored_bare_and_read_as_a_set(self):
        refs = AddressRefs()
        refs.add(0x100, 0x104)

        self.assertEqual(dict.get(refs, 0x100), 0x104)
        self.assertEqual(refs[0x100], {0x104})
        self.assertEqual(refs.get(0x100), {0x104})
        self.assertEqual(list(refs.items()), [(0x100, {0x104})])
        self.assertEqual(list(refs.values()), [{0x104}])
        self.assertEqual(refs.get(0x200, ()), ())

    def test_a_second_reference_promotes_the_entry_to_a_set(self):
        refs = AddressRefs()
        refs.add(0x100, 0x104)
        refs.add(0x100, 0x104)
        self.assertEqual(dict.get(refs, 0x100), 0x104)
        refs.add(0x100, 0x200)

        self.assertEqual(dict.get(refs, 0x100), {0x104, 0x200})
        self.assertEqual(refs, {0x100: {0x104, 0x200}})

    def test_discard_leaves_an_empty_set_behind_like_the_set_based_maps_did(self):
        refs = AddressRefs()
        refs.add(0x100, 0x104)
        refs.discard(0x100, 0x104)
        refs.discard(0x300, 0x304)

        self.assertEqual(refs, {0x100: set(), 0x300: set()})
        self.assertNotEqual(refs, {0x100: set()})

    def test_copies_keep_the_stored_form(self):
        refs = AddressRefs()
        refs.add(0x100, 0x104)
        refs.add(0x200, 0x204)
        refs.add(0x200, 0x300)

        for duplicate in (refs.copy(), copy.deepcopy(refs), pickle.loads(pickle.dumps(refs))):
            self.assertIs(type(duplicate), AddressRefs)
            self.assertEqual(dict(duplicate), dict(refs))
            duplicate.add(0x100, 0x108)
            self.assertEqual(duplicate[0x100], {0x104, 0x108})
            self.assertEqual(refs[0x100], {0x104})


class TestDisassemblyResultRefs(unittest.TestCase):
    def test_finalized_fall_through_refs_are_not_boxed_in_sets(self):
        disassembly = DisassemblyResult()
        state = FunctionAnalysisState(0x100, disassembly)
        state.addInstruction(0x100, 2, "nop", "", b"\x90\x90")
        state.addInstruction(0x102, 1, "ret", "", b"\xc3")
        state.endBlock()
        state.finalizeAnalysis()

        self.assertEqual(dict.get(disassembly.code_refs_from, 0x100), 0x102)
        self.assertEqual(dict.get(disassembly.code_refs_to, 0x102), 0x100)
        self.assertEqual(disassembly.getBlockRefs(0x100), {0x100: []})
        disassembly.removeCodeRefs(0x100, 0x102)
        self.assertEqual(disassembly.code_refs_from[0x100], set())

    def test_code_map_is_the_per_byte_owner_map_not_a_copy(self):
        disassembly = DisassemblyResult()
        state = FunctionAnalysisState(0x100, disassembly)
        state.addInstruction(0x100, 2, "nop", "", b"\x90\x90")
        state.endBlock()
        state.finalizeAnalysis()

        self.assertIs(disassembly.code_map, disassembly.ins2fn)
        self.assertEqual(sorted(disassembly.code_map), [0x100, 0x101])
        state.revertAnalysis()
        self.assertEqual(disassembly.code_map, {})


class TestCodeOwners(unittest.TestCase):
    # a multiple of the span one owner list covers, whatever that is set to
    PAGE = 0x1000

    def test_reads_and_writes_like_a_dict(self):
        owners = CodeOwners()
        self.assertFalse(owners)
        self.assertEqual(len(owners), 0)
        owners[0x401000] = 0x401000
        owners[0x401001] = None

        self.assertTrue(owners)
        self.assertIn(0x401000, owners)
        self.assertIn(0x401001, owners)
        self.assertNotIn(0x401002, owners)
        self.assertNotIn(0x900000, owners)
        self.assertNotIn(None, owners)
        self.assertEqual(owners[0x401000], 0x401000)
        self.assertIsNone(owners[0x401001])
        self.assertEqual(owners.get(0x401001, 7), None)
        self.assertEqual(owners.get(0x401002, 7), 7)
        self.assertIsNone(owners.get(None))
        with self.assertRaises(KeyError):
            owners[0x401002]
        self.assertEqual(owners, {0x401000: 0x401000, 0x401001: None})
        self.assertEqual(CodeOwners({5: 1, 3: 2}), {3: 2, 5: 1})

    def test_pop_and_del_free_single_addresses(self):
        owners = CodeOwners({0x10: 1, 0x11: 1, 0x12: 1})

        self.assertEqual(owners.pop(0x11, None), 1)
        self.assertIsNone(owners.pop(0x11, None))
        self.assertIsNone(owners.pop(0x5000, None))
        with self.assertRaises(KeyError):
            owners.pop(0x11)
        del owners[0x10]
        with self.assertRaises(KeyError):
            del owners[0x10]
        self.assertEqual(list(owners), [0x12])
        owners.pop(0x12)
        self.assertFalse(owners)
        self.assertEqual(owners, {})
        self.assertEqual(owners.runs(), [])

    def test_a_range_is_booked_across_page_borders_and_the_last_writer_wins(self):
        owners = CodeOwners()
        owners.setRange(self.PAGE - 3, 2 * self.PAGE + 2, 0xA)
        owners.setRange(self.PAGE + 4, self.PAGE + 6, 0xB)
        owners.setRange(0x20, 0x20, 0xC)

        self.assertEqual(len(owners), self.PAGE + 5)
        self.assertNotIn(self.PAGE - 4, owners)
        self.assertEqual(owners[self.PAGE - 3], 0xA)
        self.assertEqual(owners[self.PAGE + 3], 0xA)
        self.assertEqual(owners[self.PAGE + 4], 0xB)
        self.assertEqual(owners[self.PAGE + 5], 0xB)
        self.assertEqual(owners[self.PAGE + 6], 0xA)
        self.assertEqual(owners[2 * self.PAGE + 1], 0xA)
        self.assertNotIn(2 * self.PAGE + 2, owners)
        self.assertNotIn(0x20, owners)

    def test_runs_and_iteration_follow_address_order(self):
        owners = CodeOwners()
        owners.setRange(5 * self.PAGE, 5 * self.PAGE + 2, 3)
        owners.setRange(self.PAGE - 2, self.PAGE + 2, 1)
        owners.setRange(2 * self.PAGE - 1, 2 * self.PAGE, 2)
        owners[0] = 0

        self.assertEqual(
            owners.runs(),
            [
                (0, 1),
                (self.PAGE - 2, self.PAGE + 2),
                (2 * self.PAGE - 1, 2 * self.PAGE),
                (5 * self.PAGE, 5 * self.PAGE + 2),
            ],
        )
        self.assertEqual(
            list(owners),
            [
                0,
                self.PAGE - 2,
                self.PAGE - 1,
                self.PAGE,
                self.PAGE + 1,
                2 * self.PAGE - 1,
                5 * self.PAGE,
                5 * self.PAGE + 1,
            ],
        )
        self.assertEqual(max(owners), 5 * self.PAGE + 1)
        # a stretch that ends on a page border is closed there when the next page is free
        owners.pop(2 * self.PAGE - 1)
        owners.setRange(3 * self.PAGE - 1, 3 * self.PAGE, 2)
        self.assertIn((3 * self.PAGE - 1, 3 * self.PAGE), owners.runs())

    def test_survives_pickle_deepcopy_and_copy(self):
        owners = CodeOwners()
        owners.setRange(self.PAGE - 1, self.PAGE + 1, 0x1000)
        for clone in (pickle.loads(pickle.dumps(owners)), copy.deepcopy(owners), owners.copy()):
            self.assertIsInstance(clone, CodeOwners)
            self.assertEqual(clone, owners)
            self.assertNotIn(self.PAGE + 1, clone)
            clone[self.PAGE + 1] = 1
            self.assertNotIn(self.PAGE + 1, owners)


class TestPlainMappingsStillWork(unittest.TestCase):
    """A dict set as ins2fn or code_map, as a stub or an older caller would, is booked and
    read with the same result as CodeOwners, only one address at a time."""

    STRETCHES = ((0x1FE, 0x204, 1), (0x100, 0x104, 2), (0x204, 0x206, 3), (0x300, 0x301, 4), (0x101, 0x102, 5))

    def _booked(self, owners):
        book = rangeBooker(owners)
        for start, end, owner in self.STRETCHES:
            book(start, end, owner)
        return owners

    def test_a_dict_is_booked_like_code_owners(self):
        self.assertEqual(self._booked({}), dict(self._booked(CodeOwners())))

    def test_a_dict_reads_as_the_same_runs(self):
        expected = [(0x100, 0x104), (0x1FE, 0x206), (0x300, 0x301)]
        self.assertEqual(codeRuns(self._booked(CodeOwners())), expected)
        self.assertEqual(codeRuns(self._booked({})), expected)
        self.assertEqual(codeRuns({}), [])

    def test_an_analysis_runs_on_a_plain_dict(self):
        # push ebp; mov ebp, esp; pop ebp; ret
        code = bytes.fromhex("5589e55dc3")
        expected = Disassembler().disassembleBuffer(code, 0x1000, 32).toDict()
        plain = {}

        def resultOwnedByADict():
            result = DisassemblyResult()
            result.ins2fn = plain
            return result

        disassembler = Disassembler()
        with mock.patch("smda.common.RecursiveDisassembler.DisassemblyResult", side_effect=resultOwnedByADict):
            report = disassembler.disassembleBuffer(code, 0x1000, 32).toDict()

        self.assertEqual(dict(plain), dict.fromkeys(range(0x1000, 0x1005), 0x1000))
        for volatile in ("execution_time", "timestamp"):
            expected.pop(volatile, None)
            report.pop(volatile, None)
        self.assertEqual(report, expected)


class TestOperandStrings(unittest.TestCase):
    def test_equal_operand_strings_of_an_analysis_are_one_object(self):
        # push ebp; mov ebp, esp; mov eax, 1; mov eax, 1; pop ebp; ret
        code = bytes.fromhex("5589e5b801000000b8010000005dc3")
        disassembler = Disassembler()
        report = disassembler.disassembleBuffer(code, 0x1000, 32)

        self.assertEqual(report.status, "ok")
        instructions = [ins for block in disassembler.disassembly.functions[0x1000] for ins in block]
        loads = [ins[3] for ins in instructions if ins[3] == "eax, 1"]
        self.assertEqual(len(loads), 2)
        self.assertIs(loads[0], loads[1])
        self.assertIs(disassembler.disassembly.operand_strings["eax, 1"], loads[0])


if __name__ == "__main__":
    unittest.main()
