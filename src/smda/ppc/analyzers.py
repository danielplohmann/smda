"""PowerPC collaborators of the engine: switch tables, register calls and the mnemonic scorer."""

import math
from collections import Counter

from .definitions import INSTRUCTION_SIZE
from .SliceEvaluator import PpcSliceEvaluator


class PpcJumpTableAnalyzer:
    """Switch dispatches (`mtctr; bctr` over a bounded table), through the slice evaluator."""

    def __init__(self, disassembler):
        self.disassembler = disassembler
        self.evaluator = PpcSliceEvaluator(disassembler)

    def getJumpTargets(self, jump_instruction, state):
        d = self.disassembler
        fcm = d.fc_manager
        address = jump_instruction[0]
        start = state.start_addr

        def isCodePointer(target):
            return not target % INSTRUCTION_SIZE and fcm.isCodeAddress(target)

        def endsMaskedTable(target, entry_address):
            del entry_address
            # a table shorter than its mask runs on into the next one: an entry that leads
            # in front of the function or across another's start is not its own. A frame
            # opened behind the dispatch is another function's where this one has its own
            # by then (without one, a case of this function may open it)
            return (
                target < start <= address
                or fcm.crossesEntry(start, target)
                or (
                    target > address
                    and fcm.opensFrameBetween(address, target)
                    and fcm.opensFrameBetween(start - INSTRUCTION_SIZE, address)
                )
            )

        if not self.evaluator.useState(state):
            return []
        targets, reads = self.evaluator.resolve(jump_instruction, state, isCodePointer, endsMaskedTable)
        candidates = fcm.candidates
        for target in targets:
            candidate = candidates.get(target)
            # a table of other functions' entries is a tail-call table, not a switch
            if candidate is not None and target != start and (candidate.is_symbol or fcm.isCallTarget(target)):
                return []
        is_code = d.disassembly.binary_info.isInCodeAreas
        for read_address, size in reads:
            state.addDataRef(address, read_address, size=size, is_table=is_code(read_address))
        return targets


class PpcIndirectCallAnalyzer:
    """Second look at the `bctrl` calls that did not resolve while their function was still
    being decoded: by now every block that leads to them is there to walk back over."""

    def __init__(self, disassembler):
        self.disassembler = disassembler

    def resolveRegisterCalls(self, analysis_state, block_depth=3):
        del block_depth
        d = self.disassembler
        for calling_addr in analysis_state.call_register_ins:
            word = d.wordAt(calling_addr)
            if word is None:
                continue
            resolved = d.backend._registerTarget(d, analysis_state, calling_addr, word)
            if resolved is None:
                continue
            if resolved[0] == "api":
                d.backend._recordImport(d, calling_addr, resolved[1], resolved[2])
            else:
                d.disassembly.addCodeRefs(calling_addr, resolved[1])
                d.fc_manager.addCandidate(resolved[1], reference_source=calling_addr)


class PpcTfIdf:
    """Mnemonic TF-IDF scorer for PowerPC function confidence, same contract as the intel
    ``MnemonicTfIdf``: probabilistic IDF, raw TF, unseen mnemonics score the highest IDF.

    Document frequencies of capstone mnemonics over the functions of 98 gcc- and clang-built
    32- and 64-bit images of both byte orders at -O0 to -O3 and -Os."""

    all_histograms = Counter(
        {
            "num_functions": 39210,
            "addi": 32158,
            "blr": 27891,
            "mr": 27723,
            "mflr": 26734,
            "bl": 26124,
            "li": 25551,
            "mtlr": 23073,
            "lwz": 21414,
            "b": 21316,
            "stw": 20203,
            "ld": 19856,
            "std": 19691,
            "beq": 18279,
            "addis": 16884,
            "stdu": 15905,
            "cmpwi": 15605,
            "bne": 15242,
            "stwu": 14185,
            "nop": 13316,
            "add": 11259,
            "lis": 9987,
            "lbz": 9330,
            "cmplwi": 8765,
            "mtctr": 8381,
            "bgt": 7712,
            "ble": 7239,
            "ori": 7114,
            "subf": 6850,
            "extsw": 6716,
            "stb": 6349,
            "clrlwi": 5829,
            "cmpdi": 5688,
            "blt": 5531,
            "bge": 5465,
            "cmpw": 5331,
            "bctr": 5325,
            "cmplw": 4693,
            "xor.": 4138,
            "slwi": 4026,
            "andi.": 3905,
            "clrldi": 3846,
            "srwi": 3685,
            "cmpld": 3340,
            "rlwinm": 3287,
            "sldi": 3286,
            "lwa": 3163,
            "or.": 3126,
            "lhz": 2342,
            "cmpldi": 2293,
            "cmpd": 2127,
            "sth": 2083,
            "isel": 2061,
            "cntlzw": 1909,
            "or": 1902,
            "crclr": 1823,
            "lfd": 1821,
            "rldicl": 1784,
            "lwzx": 1707,
            "bdnz": 1609,
            "subfic": 1549,
            "mulli": 1529,
            "rldic": 1487,
            "neg": 1473,
            "srawi": 1441,
            "bctrl": 1419,
            "subfe": 1412,
            "xor": 1408,
            "stmw": 1404,
            "and": 1360,
            "nor": 1331,
            "stfd": 1262,
            "xori": 1241,
            "slw": 1215,
            "addic": 1212,
            "lbzx": 1184,
            "stbx": 1163,
            "rlwimi": 1125,
            "mullw": 915,
            "mfcr": 899,
            "stwx": 894,
            "fmr": 872,
            "lbzu": 872,
            "addze": 782,
            "mtocrf": 779,
            "oris": 696,
            "ldx": 685,
            "fcmpu": 671,
            "lwzu": 660,
            "beqlr": 652,
            "sradi": 633,
            "lhzx": 601,
            "subfc": 592,
            "mfocrf": 592,
            "mulhwu": 576,
            "mulld": 570,
            "bdz": 569,
            "mtcrf": 534,
            "sthx": 534,
            "addc": 497,
            "lfs": 493,
            "addic.": 475,
            "lwax": 450,
            "ldu": 437,
            "xxlxor": 429,
            "fmul": 408,
            "srw": 407,
            "extswsli": 378,
            "adde": 373,
            "subf.": 354,
            "stbu": 344,
            "stdx": 341,
            "cntlzd": 338,
            "stxvd2x": 336,
            "rotlwi": 332,
            "xoris": 327,
            "bcl": 323,
            "cror": 316,
            "rldicr": 296,
            "crmove": 292,
            "fsub": 291,
            "bne-": 288,
            "extsb": 286,
            "fadd": 285,
            "beq-": 285,
            "divwu": 280,
            "lha": 279,
            "fdiv": 277,
            "mulhdu": 274,
            "and.": 270,
            "stxv": 256,
            "crset": 253,
            "lwzux": 244,
            "crnot": 241,
            "rldimi": 229,
            "addme": 215,
            "bnelr": 212,
            "lxv": 211,
            "lxvd2x": 210,
            "andis.": 195,
            "mffprd": 194,
            "andc": 194,
            "divdu": 189,
            "rotldi": 187,
            "sld": 186,
            "srd": 183,
            "mtvsrd": 179,
            "subfze": 167,
            "lwbrx": 159,
            "sraw": 147,
            "lhbrx": 141,
            "beq+": 139,
            "fcfid": 138,
            "add.": 134,
            "mfvsrwz": 134,
            "bge-": 132,
            "mtvsrwz": 127,
            "sthbrx": 121,
            "mcrf": 118,
            "fabs": 117,
            "blt-": 115,
            "rldicl.": 115,
            "crand": 114,
            "bgtlr": 113,
            "addze.": 112,
            "divw": 109,
            "extsh": 109,
            "lhzu": 109,
            "stwux": 102,
            "xscvsxddp": 100,
            "xxswapd": 100,
            "ble-": 99,
            "blelr": 98,
            "stwbrx": 98,
            "fmadd": 96,
            "xxspltib": 95,
            "stxvx": 94,
            "bltlr": 94,
            "divd": 93,
            "rlwinm.": 92,
            "crorc": 92,
            "vspltisw": 91,
            "mulhw": 89,
            "fneg": 88,
            "lbzux": 87,
            "xsmuldp": 80,
            "extsb.": 76,
            "xscmpudp": 75,
            "orc.": 75,
            "fcfidu": 73,
            "cmpb": 72,
            "rldcl": 72,
            "lxvb16x": 72,
            "vclzlsbb": 72,
            "vextublx": 72,
            "vcmpnezb.": 72,
            "frim": 68,
            "xscvuxddp": 67,
            "xsdivdp": 66,
            "stxsdx": 64,
            "lmw": 64,
            "maddld": 62,
            "crxor": 60,
            "stbux": 60,
            "lxsdx": 59,
            "trap": 59,
            "xscvdpsxds": 59,
            "bgelr": 59,
            "crandc": 59,
            "lxvx": 56,
            "rotlw": 53,
            "extsw.": 52,
            "fctidz": 52,
            "ldux": 52,
            "cnttzd": 50,
            "lfdx": 49,
            "stfdx": 49,
            "mtvsrdd": 49,
            "fmsub": 48,
            "stxvw4x": 45,
            "lhzux": 45,
            "crnor": 44,
            "xsadddp": 41,
            "xxlor": 40,
            "vadduwm": 40,
            "popcntd": 40,
            "sthu": 39,
            "xvcvsxwdp": 37,
            "bgt-": 37,
            "lxsd": 37,
            "bne+": 36,
            "ldbrx": 36,
            "xsrdpim": 36,
            "stdux": 34,
            "lhax": 34,
            "lfiwax": 33,
            "xxspltw": 33,
            "vperm": 32,
            "lvx": 31,
            "mfvsrd": 30,
            "mtvsrwa": 29,
            "orc": 29,
            "sradi.": 27,
            "addme.": 26,
            "clrldi.": 26,
            "stfs": 25,
            "rldicr.": 24,
            "mtvsrws": 24,
            "popcntw": 22,
            "stxsd": 22,
            "frsp": 21,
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
