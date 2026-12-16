"""MIPS collaborators of the engine: switch tables, register calls and the mnemonic scorer."""

import math
from collections import Counter

from .dataflow import SliceEvaluator
from .definitions import rs_field


class MipsJumpTableAnalyzer:
    """Switch dispatches (`jr <reg>` over a bounded table), through the slice evaluator."""

    def __init__(self, disassembler):
        self.disassembler = disassembler
        self.evaluator = SliceEvaluator(disassembler)

    def getJumpTargets(self, jump_instruction, state, via=None):
        """Targets of the dispatch `(address, register)`, as reached by `via` alone if given
        (see the evaluator); its table is booked as data."""
        address, register = jump_instruction
        resolved = self.evaluator.dispatch(state, address, register, via)
        if resolved is None:
            return []
        targets, table, size = resolved
        if table is None:
            return targets
        in_code = self.disassembler.disassembly.binary_info.isInCodeAreas(table)
        state.addDataRef(address, table, size=size, is_table=in_code)
        return targets


class MipsIndirectCallAnalyzer:
    """Second look at the `jalr` calls that did not resolve while their function was still being
    decoded: by now every block that leads to them is there to walk back over."""

    def __init__(self, disassembler):
        self.disassembler = disassembler

    def resolveRegisterCalls(self, analysis_state, block_depth=3):
        del block_depth
        d = self.disassembler
        for calling_addr in analysis_state.call_register_ins:
            word = d.wordAt(calling_addr)
            if word is None:
                continue
            resolved = d.backend._resolveRegister(d, analysis_state, calling_addr, rs_field(word))
            if resolved is None:
                continue
            if resolved[0] == "api":
                d.backend._recordImport(d, calling_addr, resolved[1], resolved[2])
            else:
                d.disassembly.addCodeRefs(calling_addr, resolved[1])
                d.fc_manager.addCandidate(resolved[1], reference_source=calling_addr)


class MipsTfIdf:
    """Mnemonic TF-IDF scorer for MIPS function confidence, same contract as the intel
    ``MnemonicTfIdf``: probabilistic IDF, raw TF, unseen mnemonics score the highest IDF.

    Document frequencies of capstone mnemonics over the functions of 104 gcc- and
    clang-built 32- and 64-bit images of both byte orders at -O0 to -O3 and -Os."""

    all_histograms = Counter(
        {
            "num_functions": 46561,
            "jr": 40055,
            "move": 39145,
            "addiu": 37380,
            "lui": 36268,
            "lw": 32503,
            "nop": 31150,
            "sw": 28140,
            "b": 23686,
            "beqz": 23317,
            "bal": 22360,
            "jalr": 20203,
            "bnez": 18484,
            "ld": 18465,
            "daddiu": 18368,
            "addu": 16593,
            "sd": 15893,
            "daddu": 15862,
            "bne": 13854,
            "beq": 13260,
            "sll": 10992,
            "andi": 10920,
            "lbu": 10881,
            "sltu": 10524,
            "sltiu": 9182,
            "sb": 8680,
            "subu": 7882,
            "ori": 7676,
            "jal": 7356,
            "slt": 5229,
            "slti": 4539,
            "blez": 4167,
            "or": 4113,
            "dsll": 3962,
            "and": 3813,
            "srl": 3467,
            "xor": 3428,
            "dsubu": 3134,
            "lhu": 2928,
            "movn": 2922,
            "movz": 2698,
            "lb": 2609,
            "dext": 2605,
            "bgtz": 2465,
            "sh": 2448,
            "bltz": 2318,
            "sra": 2290,
            "ldc1": 2130,
            "negu": 1956,
            "xori": 1915,
            "j": 1664,
            "sdc1": 1480,
            "rdhwr": 1462,
            "sllv": 1453,
            "bgez": 1406,
            "mfhi": 1309,
            "mul": 1245,
            "mflo": 1216,
            "lwu": 928,
            "ext": 900,
            "teq": 858,
            "lwr": 844,
            "lwl": 844,
            "dsrl": 791,
            "dsll32": 785,
            "multu": 763,
            "mov.d": 751,
            "sync": 685,
            "swl": 672,
            "swr": 672,
            "nor": 649,
            "srlv": 587,
            "mtc1": 586,
            "dsra": 581,
            "mul.d": 577,
            "ll": 570,
            "sc": 570,
            "seb": 550,
            "mfc1": 548,
            "mfhc1": 509,
            "add.d": 496,
            "bc1f": 485,
            "syscall": 476,
            "bc1t": 469,
            "lh": 464,
            "divu": 460,
            "dmult": 453,
            "c.eq.d": 449,
            "mthc1": 406,
            "not": 372,
            "dmtc1": 366,
            "ldl": 351,
            "ldr": 351,
            "div.d": 348,
            "rotr": 331,
            "wsbh": 330,
            "clz": 327,
            "c.lt.d": 310,
            "dmfc1": 302,
            "sdr": 288,
            "sdl": 284,
            "dsrl32": 273,
            "ins": 259,
            "mult": 247,
            "dsrlv": 247,
            "cvt.d.w": 233,
            "dsllv": 227,
            "c.le.d": 223,
            "srav": 219,
            "ddivu": 196,
            "dinsu": 188,
            "sub.d": 184,
            "dmultu": 174,
            "madd": 163,
            "movf": 156,
            "seh": 154,
            "dsra32": 150,
            "cvt.d.l": 150,
            "div": 136,
            "dextu": 129,
            "mtlo": 129,
            "dins": 119,
            "dclz": 117,
            "c.olt.d": 104,
            "trunc.l.d": 86,
            "c.ule.d": 76,
            "ddiv": 74,
            "c.ult.d": 72,
            "dextm": 69,
            "movt": 65,
            "cfc1": 59,
            "drotr32": 51,
            "rotrv": 47,
            "dsbh": 46,
            "dshd": 46,
            "ctc1": 40,
            "lwc1": 39,
            "c.un.d": 36,
            "swc1": 34,
            "madd.d": 32,
            "cvt.s.d": 28,
            "cvt.d.s": 28,
            "mthi": 27,
            "dinsm": 26,
            "trunc.w.d": 26,
            "movz.d": 24,
            "drotr": 24,
            "sqrt.d": 24,
            "break": 21,
            "movf.d": 21,
            "c.ole.d": 21,
            "scd": 16,
            "lld": 16,
            "neg.d": 15,
            "maddu": 14,
            "movt.d": 12,
            "dsrav": 12,
            "pref": 12,
        }
    )

    def __init__(self, bitness=32):
        del bitness
        self.num_functions = self.all_histograms["num_functions"]
        self._max_idf = self._calculateIdf(self.num_functions, 1)

    def getTfIdfFromBlocks(self, blocks):
        term_counts = Counter(ins[2] for block in blocks.values() for ins in block)
        return self.tfidf(term_counts)

    def tfidf(self, term_counts):
        num_terms = sum(term_counts.values())
        if not num_terms:
            return 0.0
        score = 0.0
        for term, count in term_counts.items():
            frequency = self.all_histograms.get(term, 0)
            idf = self._calculateIdf(self.num_functions, frequency) if frequency else self._max_idf
            score += (count / num_terms) * idf
        return score

    @staticmethod
    def _calculateIdf(num_documents, value_count):
        return math.log((num_documents - value_count + 0.5) / (value_count + 0.5))
