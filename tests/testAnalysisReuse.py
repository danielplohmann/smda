"""Three shortcuts of the analysis: decoders without detail for the traversal, constant
propagation that picks up where the last register call left off, and a gap scan that stops
behind the last code area. Each has to give the answer of the path it replaces, so every
test compares against that path on fixture bytes. What a function's analysis kept for the
second of them has to be gone when the function is done.
"""

import copy
import random
import types
import unittest
from pathlib import Path
from unittest import mock

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from smda.aarch64.AArch64Backend import AArch64Backend
from smda.aarch64.dataflow import propagateConstants, propagateConstantsTrace
from smda.aarch64.FunctionAnalysisState import FunctionAnalysisState
from smda.aarch64.FunctionCandidateManager import FunctionCandidateManager
from smda.arm.ArmBackend import ArmCapstone
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

FIXTURES = Path(__file__).resolve().parent


def _load(name):
    data = (FIXTURES / name).read_bytes()
    return bytes(byte ^ (index % 256) for index, byte in enumerate(data))


def _decodeWindows(engine, data, start, stop, step, window, limit):
    """Decode `window` byte slices at every `step` bytes, return all instructions up to `limit`."""
    decoded = []
    for offset in range(start, stop, step):
        for item in engine(data[offset : offset + window], offset):
            decoded.append(item)
        if len(decoded) >= limit:
            break
    return decoded


class LiteDecoderTest(unittest.TestCase):
    """Lite engines skip the operand detail but must yield the same tuples as the detailed ones."""

    def _assertSameTuples(self, lite, detailed, data, start, step):
        self.assertFalse(lite.detail)
        self.assertTrue(detailed.detail)
        # the same decoder otherwise: the bytes below do not hold everything a mode decides
        self.assertEqual((lite.arch, lite.mode), (detailed.arch, detailed.mode))
        fast = _decodeWindows(lite.disasm_lite, data, start, start + 0x8000, step, 64, 3000)
        slow = _decodeWindows(detailed.disasm_lite, data, start, start + 0x8000, step, 64, 3000)
        self.assertGreaterEqual(len(slow), 3000)
        # no assertEqual on the lists: a mismatch would make unittest diff thousands of tuples
        mismatch = next((pair for pair in zip(fast, slow, strict=False) if pair[0] != pair[1]), None)
        self.assertIsNone(mismatch, "lite and detailed engine disagree")
        self.assertEqual(len(fast), len(slow))

    def test_a32(self):
        data = _load("arm_lz4_mixed_O2_xored")
        cap = ArmCapstone()
        self._assertSameTuples(cap._arm_lite, cap.arm, data, 0x1000, 4)

    def test_thumb(self):
        data = _load("arm_lz4_thumb_Os_xored")
        cap = ArmCapstone()
        self._assertSameTuples(cap._thumb_lite, cap.thumb, data, 0x1000, 2)

    def test_arm_wrapper_picks_engine_by_mode(self):
        # the wrapper must hand A32 bytes to the A32 engine and T32 bytes to the T32 one
        data = _load("arm_lz4_mixed_O2_xored")[0x1000:0x1100]
        cap = ArmCapstone()
        for thumb, detailed in ((False, cap.arm), (True, cap.thumb)):
            cap.setThumb(thumb)
            self.assertEqual(list(cap.disasm_lite(data, 0x1000)), list(detailed.disasm_lite(data, 0x1000)))

    def test_aarch64(self):
        data = _load("aarch64_static_xored")
        lite = AArch64Backend().createLiteCapstone(64)
        detailed = AArch64Backend().createCapstone(64)
        self._assertSameTuples(lite, detailed, data, 0x1000, 4)


class _FakeDisassembler:
    """What the constant writer reads from the disassembler: an in-image test and raw bytes."""

    def __init__(self, data, base):
        self.disassembly = types.SimpleNamespace(
            isAddrWithinMemoryImage=lambda a: base <= a < base + len(data),
            getBytes=lambda a, n: data[a - base : a - base + n] if base <= a < base + len(data) else None,
        )


class ResumedPropagationTest(unittest.TestCase):
    """propagateConstantsTrace(previous=...) must equal a fresh pass and leave `previous` alone."""

    def _instructions(self, name, size):
        data = _load(name)
        base = 0x400000
        cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        cs.detail = True
        insns = []
        for off in range(0, min(len(data), size) & ~3, 4):
            insn = next(cs.disasm(data[off : off + 4], base + off), None)
            if insn is not None:
                insns.append(insn)
        return _FakeDisassembler(data, base), insns

    def _run(self, name, size, trials, seed):
        disassembler, insns = self._instructions(name, size)
        self.assertGreater(len(insns), 1000)
        rng = random.Random(seed)
        total = resumed = 0
        for _ in range(trials):
            i = rng.randrange(0, len(insns) - 300)
            seq = insns[i : i + rng.randrange(0, 120)]
            previous = None
            for _step in range(rng.randrange(1, 6)):
                mode = rng.random()
                k = rng.randrange(0, len(seq) + 1)
                if mode < 0.3:  # strict prefix
                    nxt = seq[:k]
                elif mode < 0.6:  # extension
                    nxt = seq + insns[i + len(seq) : i + len(seq) + rng.randrange(0, 40)]
                elif mode < 0.9:  # shared prefix, then other code
                    j = rng.randrange(0, len(insns) - 300)
                    nxt = seq[:k] + insns[j : j + rng.randrange(0, 60)]
                else:
                    nxt = list(seq)
                snapshot = copy.deepcopy(previous[1:]) if previous else None
                history, constants = propagateConstantsTrace(nxt, disassembler, previous)
                fresh_history, fresh_constants = propagateConstantsTrace(nxt, disassembler)
                total += 1
                if previous and nxt and previous[0] and previous[0][0] is nxt[0]:
                    resumed += 1
                self.assertEqual(len(history), len(nxt))
                self.assertEqual(history, fresh_history)
                self.assertEqual(constants, fresh_constants)
                self.assertEqual(constants, propagateConstants(nxt, disassembler))
                if previous:
                    self.assertEqual(tuple(previous[1:]), snapshot, "previous trace was written to")
                previous = (nxt, history, constants)
                seq = nxt
        # the prefix reuse has to be exercised, or the comparison above proves nothing
        self.assertGreater(resumed, total // 3)

    def test_resume_equals_fresh_pass(self):
        self._run("aarch64_static_xored", 0x20000, 200, 5)

    def test_resume_equals_fresh_pass_pe(self):
        self._run("arm64_pe_probe_xored", 0x20000, 100, 11)


class GapScanBoundTest(unittest.TestCase):
    """Stopping the gap scan at the last code area must not change what it finds."""

    @staticmethod
    def _image():
        # without its ELF header the buffer has no section list, so nothing else ends the
        # sweep before the image does. That is the situation of a PE or a Mach-O
        return _load("aarch64_static_xored")[0x1000:0x21000]

    @staticmethod
    def _run(data, base, areas):
        config = SmdaConfig()
        config.TIMEOUT = 0
        report = Disassembler(config).disassembleBuffer(
            data, base, bitness=64, code_areas=areas, architecture="aarch64"
        )
        return sorted(
            (function.offset, tuple(instruction.offset for instruction in function.getInstructions()))
            for function in report.getFunctions()
        )

    def _layouts(self, base, n):
        q = n // 8
        return {
            "two_asc": [[base + q, base + 2 * q], [base + 4 * q, base + 6 * q]],
            "two_desc": [[base + 4 * q, base + 6 * q], [base + q, base + 2 * q]],
            "three_mixed": [[base + 5 * q, base + 6 * q], [base, base + q], [base + 3 * q, base + 4 * q]],
            "past_image": [[base + q, base + 2 * q], [base + 6 * q, base + n + 0x4000]],
            # the last function here is one the sweep itself finds, so it carries on behind it
            "sweep_runs_on": [[base, base + 0x2000]],
        }

    def test_bound_does_not_change_the_result(self):
        data = self._image()
        for base in (0, 0x400000):
            for name, areas in self._layouts(base, len(data)).items():
                with self.subTest(base=base, layout=name):
                    bounded = self._run(data, base, areas)
                    with mock.patch.object(FunctionCandidateManager, "_lastCodeAreaEnd", return_value=None) as end:
                        reference = self._run(data, base, areas)
                    end.assert_called()
                    self.assertTrue(bounded)
                    self.assertEqual(bounded, reference)

    def _wordsTheSweepReads(self, data, base, areas):
        read = []
        sweep = FunctionCandidateManager.nextGapCandidate
        view = FunctionCandidateManager._wordsView

        def recording(manager, start_gap_pointer=None):
            with mock.patch.object(FunctionCandidateManager, "_wordsView", lambda self: _NotedWords(view(self), read)):
                return sweep(manager, start_gap_pointer)

        with mock.patch.object(FunctionCandidateManager, "nextGapCandidate", recording):
            self._run(data, base, areas)
        return read

    def test_the_sweep_reads_nothing_behind_the_last_code_area(self):
        data = self._image()
        base = 0x400000
        areas = self._layouts(base, len(data))["sweep_runs_on"]
        behind = (areas[0][1] - base) // 4

        bounded = self._wordsTheSweepReads(data, base, areas)
        with mock.patch.object(FunctionCandidateManager, "_lastCodeAreaEnd", return_value=None):
            unbounded = self._wordsTheSweepReads(data, base, areas)

        self.assertTrue(bounded)
        self.assertEqual([index for index in bounded if index >= behind], [])
        # the reference really is the long way round: every word up to the end of the image
        self.assertGreater(sum(index >= behind for index in unbounded), 0x2000)


class _NotedWords:
    """The image's word view, noting which words are read one at a time."""

    def __init__(self, words, read):
        self._words = words
        self._read = read

    def __len__(self):
        return len(self._words)

    def __getitem__(self, index):
        if isinstance(index, int):
            self._read.append(index)
        return self._words[index]


class AnalysisCachesTest(unittest.TestCase):
    """The decodes kept for register calls are dropped with the function they belong to."""

    def test_a_finished_function_keeps_no_decodes(self):
        data = _load("aarch64_static_xored")[:0x20000]
        seen = []
        real = FunctionAnalysisState.dropAnalysisCaches

        def recording(state):
            seen.append((state, bool(state.detailed_instructions), state.constants_trace is not None))
            real(state)

        config = SmdaConfig()
        config.TIMEOUT = 0
        with mock.patch.object(FunctionAnalysisState, "dropAnalysisCaches", recording):
            Disassembler(config).disassembleBuffer(data, 0x400000, bitness=64, architecture="aarch64")

        # the drop has to come after the analyzers ran, or it drops nothing
        self.assertTrue(any(had_decodes for _state, had_decodes, _had_trace in seen))
        self.assertTrue(any(had_trace for _state, _had_decodes, had_trace in seen))
        for state, _had_decodes, _had_trace in seen:
            self.assertEqual(state.detailed_instructions, {})
            self.assertIsNone(state.constants_trace)


if __name__ == "__main__":
    unittest.main()
