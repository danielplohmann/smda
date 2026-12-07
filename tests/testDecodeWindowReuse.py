"""A decode window left open at the end of one block is continued by the block that starts
where it stopped. That has to give the instructions a fresh window at that address gives,
on every backend, and for Thumb also where capstone's IT state rides along in the window.

The Thumb buffers below were found by generating functions full of IT blocks and branches
into them and comparing an analysis with window reuse against one without, which is how
master decodes. Each group is the shortest ones that came apart under one way of getting
the guard in ArmCapstone wrong. A few of them are refused as a function altogether; a stray
condition made them pass.
"""

import collections
import random
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from capstone import Cs

from smda.aarch64.AArch64Backend import AArch64Backend
from smda.arm.ArmBackend import ArmBackend, ArmCapstone
from smda.Disassembler import Disassembler
from smda.intel.X86Backend import X86Backend
from smda.SmdaConfig import SmdaConfig

BASE = 0x10000
BACKENDS = {"arm": ArmBackend, "intel": X86Backend, "aarch64": AArch64Backend}

# a block ends inside an IT block and another block is decoded before the rest of it
BLOCK_ENDS_INSIDE_IT = (
    "7047f0b516bf0029fae710bd",
    "f0b582b0504017bf7047fae710bd",
    "f0b5c1bf00e07047f0bd",
    "f0b570473abf01e0086002b0f0bd",
)
# the block right behind an unfinished IT block, which a fresh call decodes from the ``it``
FOLLOWS_UNFINISHED_IT = (
    "0ab902bf0068fee77047f0b5f0bd",
    "04db06d248434ff0f90403bf10bd7047f0b5f0bd",
)
# an ``it`` inside an open IT block: capstone goes on with the outer block
IT_INSIDE_IT = (
    "f0b5b1bfa8bf7047fce7",
    "f0b52bbf08bffddd7047",
    "f0b5704729bf28bf10bd10bd",
    "7047c046f0b5c046c046c04607bfc0460cbfc046f8dcc046c046c046c046c046c046f0bdc046c046c046c046",
)
# the same, in a window that was taken over and runs out before a fresh one would have
KEPT_WINDOW_RUNS_OUT = (
    "f0b502b002b04ff09e0288420068022106d0884221bf8047019026bf002902b07047",
    "f0b582b0491efcd302210028086088420029cbbf804724bf1146401c14bf1146401c00f003e07047",
    "f0b500e002e011464018401c01308842484308bffae7491e8047002804dc26bf5040b3bf00297047f0bd",
)
# an ``it`` inside an IT block behind the end of a kept window, where the fresh window goes on
IT_INSIDE_IT_BEHIND_A_KEPT_WINDOW = (
    "f0b510dc0860401c02b002210860484302b040180068012001980846d5bf002840183dbf7047f0bd",
    "f0b510d1490808600221401c5040084601904908a8bf401c82b00221aabf02b0a3bf82b002217047",
    "f0b510d300280198022108600860013002b05040401cb6bf401c401c0190d2bf401ca1bf7047f0bd",
)
# an instruction that capstone decodes inside an IT block without using up a slot of it
# (vselgt here), so the block is longer than its ``it`` says: a window kept behind it
# carries a condition, and so does one decoded again from a later ``it``
IT_BLOCK_OUTLASTS_ITS_COUNT = (
    "10b5002804bf39fea86a7047012010bd",
    "10b5002808bf7047" + "0120" * 8 + "08bf39fea86a18bf022110bd",
    "10b5002804bf39fea86a704710bd0120c046" + "f0b582b001200221401802b0f0bdc046" * 8,
)
# a one-instruction block (cbz) leaves a window behind that ends two bytes before the fresh
# one at its end would: in the first that is inside a mov.w, so the rest of the fresh window
# is empty and the usual refill has to follow; in the second the rest opens with an ``it``
REST_OF_THE_FRESH_WINDOW = (
    "10b500e000bf80b100bf" + "00bf" * 14 + "4ff0010010bd",
    "10b500e000bf80b100bf" + "00bf" * 14 + "08bf012010bd",
)
# a block that stops at a literal pool it has not read yet: the window goes on behind it
BLOCK_STOPS_AT_A_LITERAL_POOL = ("10b50248002800d000e000bf4ff0010010bd",)


def _analyse(code, architecture, bitness, reuse, oep=None):
    config = SmdaConfig()
    config.TIMEOUT = 0
    with mock.patch.object(BACKENDS[architecture], "resumes_decode_windows", reuse):
        report = Disassembler(config).disassembleBuffer(code, BASE, bitness, oep=oep, architecture=architecture)
    result = report.toDict()
    del result["execution_time"], result["timestamp"]
    return result


def _instructions(result):
    return {
        ins[0]: f"{ins[2]} {ins[3]}".strip()
        for function in result["xcfg"].values()
        for block in function["blocks"].values()
        for ins in block
    }


def _thumb(hex_words):
    return bytes.fromhex(hex_words) + b"\x00" * 32


class TestThumbWindowsCarryNoStrayConditions(unittest.TestCase):
    def _assertReuseChangesNothing(self, cases, oep=None):
        for hex_words in cases:
            with self.subTest(code=hex_words):
                kept = _analyse(_thumb(hex_words), "arm", 32, reuse=True, oep=oep)
                fresh = _analyse(_thumb(hex_words), "arm", 32, reuse=False, oep=oep)
                self.assertEqual(kept["status"], "ok")
                self.assertEqual(_instructions(kept), _instructions(fresh))
                self.assertEqual(kept, fresh)

    def test_a_block_that_ends_inside_an_it_block_leaves_no_window_behind(self):
        self._assertReuseChangesNothing(BLOCK_ENDS_INSIDE_IT)

    def test_the_block_behind_an_unfinished_it_block_is_decoded_from_the_it(self):
        self._assertReuseChangesNothing(FOLLOWS_UNFINISHED_IT)

    def test_an_it_inside_an_it_block_ends_the_reuse_of_its_window(self):
        self._assertReuseChangesNothing(IT_INSIDE_IT)

    def test_a_kept_window_that_runs_out_is_finished_like_the_fresh_one(self):
        self._assertReuseChangesNothing(KEPT_WINDOW_RUNS_OUT)

    def test_a_kept_window_is_cut_where_the_fresh_one_ends(self):
        self._assertReuseChangesNothing(IT_INSIDE_IT_BEHIND_A_KEPT_WINDOW)

    def test_no_window_is_kept_behind_an_it_block_of_uncertain_length(self):
        self._assertReuseChangesNothing(IT_BLOCK_OUTLASTS_ITS_COUNT)
        # itt eq; vselgt; bxeq lr ends the block, and the eq left over is not for the next one
        result = _analyse(_thumb(IT_BLOCK_OUTLASTS_ITS_COUNT[0]), "arm", 32, reuse=True)
        self.assertEqual(_instructions(result)[0x1000C], "movs r0, #1")

    def test_the_rest_of_the_fresh_window_is_read_like_any_other(self):
        self._assertReuseChangesNothing(REST_OF_THE_FRESH_WINDOW, oep=1)
        result = _analyse(_thumb(REST_OF_THE_FRESH_WINDOW[0]), "arm", 32, reuse=True, oep=1)
        self.assertEqual(_instructions(result)[0x10026], "mov.w r0, #1")
        result = _analyse(_thumb(REST_OF_THE_FRESH_WINDOW[1]), "arm", 32, reuse=True, oep=1)
        self.assertEqual(_instructions(result)[0x10028], "moveq r0, #1")

    def test_a_window_is_filed_under_the_end_of_what_was_decoded(self):
        self._assertReuseChangesNothing(BLOCK_STOPS_AT_A_LITERAL_POOL, oep=1)

    def test_the_outer_condition_does_not_reach_past_the_block_boundary(self):
        # ittee eq at 0x1000c, ite eq inside it at 0x10010, the branch back at 0x10014 ends the block
        result = _analyse(_thumb(IT_INSIDE_IT[3]), "arm", 32, reuse=True)

        self.assertEqual(_instructions(result)[0x10016], "mov r8, r8")

    def test_generated_functions_decode_the_same_with_and_without_reuse(self):
        for seed in range(120):
            code = _generatedThumb(seed)
            with self.subTest(seed=seed):
                self.assertEqual(
                    _analyse(code, "arm", 32, reuse=True),
                    _analyse(code, "arm", 32, reuse=False),
                )


_PLAIN = (0x2001, 0x2102, 0x3001, 0x1840, 0x4608, 0x1C40, 0x1E49, 0x4050, 0x2800, 0x4288, 0x6800, 0x9001, 0xB082)
_CONDS = (0x0, 0x1, 0x2, 0x3, 0xA, 0xB, 0xC, 0xD)
_NEAR = (0, 1, 2, 3, 4, 6, 0x7FE, 0x7FC, 0x7FA, 0x7F8, 0x7F6)
# vselgt.f64 d6, d9, d24; vmaxnm.f32 s0, s0, s1; vrinta.f32 s0, s1
_RIDES_ALONG = ((0xFE39, 0x6AA8), (0xFE80, 0x0A20), (0xFEB8, 0x0A60))


def _generatedThumb(seed):
    """One to three Thumb functions, a fifth of them IT blocks of any length with whatever
    follows, the rest branches around them, plain 16-bit and 32-bit instructions and now and
    then one that capstone lets ride along in an IT block for free."""
    rng = random.Random(seed)
    words = []
    for _ in range(rng.randrange(1, 4)):
        words += [0xB5F0, 0xB082]
        for _ in range(rng.randrange(10, 40)):
            kind = rng.random()
            if kind < 0.22:
                words.append(0xBF00 | (rng.choice(_CONDS) << 4) | rng.randrange(1, 16))
                for _ in range(rng.randrange(1, 5)):
                    inside = rng.random()
                    if inside < 0.35:
                        words.append(0xE000 | rng.choice(_NEAR))
                    elif inside < 0.5:
                        words.append(rng.choice((0x4770, 0xBD10)))
                    elif inside < 0.62:
                        words += rng.choice(_RIDES_ALONG)
                    else:
                        words.append(rng.choice(_PLAIN))
            elif kind < 0.40:
                words.append(0xD000 | (rng.choice(_CONDS) << 8) | (rng.choice(_NEAR) & 0xFF))
            elif kind < 0.47:
                words.append(0xE000 | rng.choice(_NEAR))
            elif kind < 0.53:
                words.append(rng.choice((0xB100, 0xB900)) | (rng.randrange(6) << 3) | rng.randrange(4))
            elif kind < 0.65:
                # mov.w rX, #imm, so that window ends fall inside instructions as well
                words += (0xF04F, (rng.randrange(8) << 8) | rng.randrange(255))
            else:
                words.append(rng.choice(_PLAIN))
        words += [0xB002, 0xBDF0]
    return struct.pack(f"<{len(words)}H", *words) + b"\x00" * 32


class TestWindowsAreReused(unittest.TestCase):
    """The comparisons above mean nothing if no window is ever continued."""

    # per backend: a conditional branch over one instruction, so the block behind the branch
    # starts in the window that decoded it
    CODE = {
        # push {r4-r7, lr}; cmp r0, #0; beq +2; adds r0, #1; adds r0, #1; pop {r4-r7, pc}
        "arm": (struct.pack("<6H", 0xB5F0, 0x2800, 0xD000, 0x3001, 0x3001, 0xBDF0) + b"\x00" * 32, 32, 1),
        # push ebp; mov ebp, esp; test eax, eax; je +1; inc eax; inc eax; pop ebp; ret
        "intel": (bytes.fromhex("5589e585c074014040455dc3") + b"\xcc" * 16, 32, None),
        # stp x29, x30, [sp, #-16]!; cbz x0, +8; add x0, x0, #1; add x0, x0, #1; ldp ...; ret
        "aarch64": (
            struct.pack("<6I", 0xA9BF7BFD, 0xB4000040, 0x91000400, 0x91000400, 0xA8C17BFD, 0xD65F03C0) + b"\x00" * 16,
            64,
            0,
        ),
    }

    def _decodeCalls(self, architecture, reuse):
        code, bitness, oep = self.CODE[architecture]
        calls = []
        real = Cs.disasm_lite

        def counting(engine, data, offset, count=0):
            if not count:
                calls.append(offset)
            return real(engine, data, offset, count)

        with mock.patch.object(Cs, "disasm_lite", counting):
            result = _analyse(code, architecture, bitness, reuse, oep=oep)
        return result, calls

    def test_every_backend_decodes_less_and_reports_the_same(self):
        for architecture in self.CODE:
            with self.subTest(architecture=architecture):
                kept, kept_calls = self._decodeCalls(architecture, reuse=True)
                fresh, fresh_calls = self._decodeCalls(architecture, reuse=False)

                self.assertEqual(kept["status"], "ok")
                self.assertGreater(len(_instructions(kept)), 4)
                self.assertEqual(kept, fresh)
                self.assertLess(len(kept_calls), len(fresh_calls))

    def test_a_backend_has_to_ask_for_it(self):
        from smda.common.arch.ArchBackend import ArchBackend

        self.assertFalse(ArchBackend.resumes_decode_windows)
        self.assertIsNone(ArchBackend().decodeWindowGuard(None))
        # the comparisons in this file switch it on themselves; this is what ships
        for backend in BACKENDS.values():
            self.assertTrue(backend.resumes_decode_windows)


class TestThumbGuard(unittest.TestCase):
    # movs r0, #1; movs r0, #2; it eq; moveq r0, #1; movs r0, #2; movs r0, #3
    CODE = struct.pack("<6H", 0x2001, 0x2002, 0xBF08, 0x2001, 0x2002, 0x2003)

    def _guard(self):
        guard = ArmCapstone()
        guard.setThumb(True)
        return guard

    def test_a_window_is_kept_until_an_it_was_read_from_it(self):
        guard = self._guard()
        window = guard.disasm_lite(self.CODE, BASE)
        keepable = []
        for _ in range(6):
            next(window)
            keepable.append(guard.canKeepWindow())

        # not from the it on, however long its block looks
        self.assertEqual(keepable, [True, True, False, False, False, False])

    def test_a_fresh_or_taken_over_window_starts_clean(self):
        guard = self._guard()
        for _ in guard.disasm_lite(self.CODE, BASE):
            pass
        self.assertFalse(guard.canKeepWindow())

        self.assertTrue(guard.resumeWindow(BASE + 0x100))
        self.assertTrue(guard.canKeepWindow())

        for _ in guard.disasm_lite(self.CODE, BASE):
            pass
        next(guard.disasm_lite(self.CODE[:2], BASE + 0x200))
        self.assertTrue(guard.canKeepWindow())

    def test_a_window_decoded_from_an_it_is_not_kept(self):
        guard = self._guard()
        guard.binary_info = SimpleNamespace(base_addr=BASE, binary=self.CODE)
        window = guard.disasm_lite(self.CODE[:6], BASE)
        for _ in range(3):
            next(window)

        # the block is unfinished, so the next call goes back to the it at BASE + 4
        rest = guard.disasm_lite(self.CODE[6:], BASE + 6)
        self.assertEqual(next(rest)[2:], ("moveq", "r0, #1"))
        next(rest)
        self.assertFalse(guard.canKeepWindow())

    def test_the_block_right_behind_an_unfinished_it_block_gets_no_kept_window(self):
        guard = self._guard()
        window = guard.disasm_lite(self.CODE, BASE)
        for _ in range(3):
            next(window)

        self.assertFalse(guard.resumeWindow(BASE + 6))
        self.assertTrue(guard.resumeWindow(BASE + 0x100))

    def test_the_rest_of_a_window_stops_where_the_fresh_one_did(self):
        guard = self._guard()
        fresh = list(guard.disasm_lite(self.CODE[:8], BASE))
        guard.resumeWindow(BASE)

        self.assertEqual(list(guard.restOfWindow(self.CODE[:8], BASE, BASE + 2)), fresh[1:])
        self.assertIsNone(guard.restOfWindow(self.CODE[:8], BASE, BASE + 8))

    def test_the_rest_of_a_window_behind_an_it_is_decoded_from_the_start(self):
        guard = self._guard()
        fresh = list(guard.disasm_lite(self.CODE, BASE))
        guard.resumeWindow(BASE)
        window = guard.disasm_lite(self.CODE[:6], BASE)
        for _ in range(3):
            next(window)

        rest = list(guard.restOfWindow(self.CODE, BASE, BASE + 6))

        self.assertEqual(rest, fresh[3:])
        self.assertEqual(rest[0][2], "moveq")

    def test_only_the_traversal_decodes_through_the_guard(self):
        # canKeepWindow/resumeWindow/restOfWindow read the IT state the last disasm_lite call
        # left behind; an analyzer decoding through the guard in the middle of a block would
        # change it under the traversal. Analyzers have to use the arm/thumb engines instead.
        data = (Path(__file__).resolve().parent / "arm_lz4_thumb_Os_xored").read_bytes()
        image = bytes(byte ^ (index % 256) for index, byte in enumerate(data))
        callers = collections.Counter()
        real = ArmCapstone.disasm_lite

        def recording(guard, code, offset, count=0):
            callers[(sys._getframe(1).f_code.co_qualname, guard.is_thumb)] += 1
            return real(guard, code, offset, count)

        with mock.patch.object(ArmCapstone, "disasm_lite", recording):
            report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(image)

        self.assertEqual(report.status, "ok")
        self.assertGreater(callers[("RecursiveDisassembler.analyzeFunction", True)], 0)
        self.assertEqual({caller for caller, _thumb in callers}, {"RecursiveDisassembler.analyzeFunction"})

    def test_a32_functions_need_no_guard(self):
        backend = ArmBackend()
        capstone = ArmCapstone()
        capstone.setThumb(False)
        self.assertIsNone(backend.decodeWindowGuard(SimpleNamespace(capstone=capstone)))
        capstone.setThumb(True)
        self.assertIs(backend.decodeWindowGuard(SimpleNamespace(capstone=capstone)), capstone)
        self.assertIsNone(backend.decodeWindowGuard(SimpleNamespace(capstone=None)))


if __name__ == "__main__":
    unittest.main()
