"""AArch64 control-flow definitions for the architecture-agnostic CFG engine.

Mnemonic classes and raw-encoding masks used by the AArch64 backend. The
control-flow semantics here were verified against capstone (CS_ARCH_ARM64);
see the classifier in :mod:`smda.aarch64.AArch64Backend` for how they are applied.

Counter-evidence baked into these choices (verified live against capstone 5.0.7,
do not "simplify" away):
- ``blr`` carries capstone's BRANCH_RELATIVE group despite being an indirect
  (register) call, so calls are classified by mnemonic, never by group id.
- ``brk``/``hlt``/``udf`` expose *empty* capstone groups, so trap terminators
  are matched by mnemonic.
- ``svc`` is sequential (a supervisor call returns), not a terminator.
- ``b.cs``/``b.cc`` disassemble as the ``b.hs``/``b.lo`` aliases, so conditional
  branches are matched with a ``b.`` prefix test rather than an explicit list.
- Pointer-auth (PAC) branches keep distinct mnemonics: ``braa``/``brab``/``braaz``/
  ``brabz`` are indirect *jumps* (capstone group JUMP) and ``blraa``/``blrab``/
  ``blraaz``/``blrabz`` are indirect *calls* (group CALL). They MUST be matched by
  mnemonic — a ``br``/``bl`` prefix test would also swallow ``brk``. Likewise the
  PAC returns ``retaa``/``retab`` carry the RET group like ``ret``.
- ``b.al``/``b.nv`` live in the conditional-branch encoding space (capstone still
  spells them ``b.<cond>``) but ALWAYS branch — they have no live fall-through, so
  they are classified as unconditional and checked before the generic ``b.`` test.
- ``eret``/``eretaa``/``eretab`` return from an exception level with *no* capstone
  groups at all, so they too must be matched by mnemonic (kernel/firmware code).
- ``drps`` (Debug Restore PState, Debug-state only) also carries *no* capstone groups
  and 0 operands; it transfers control to ``ELR_ELx`` like an exception return, so it
  is folded into ``EXCEPTION_RETURN_INS`` rather than falling through as sequential.
- FEAT_HBC's hinted conditional branch ``bc.<cond>`` (ARMv8.8/9.3, e.g. LLVM ``+hbc``)
  shares the b.<cond> encoding with bit 4 set and, like the trap/return instructions
  above, carries *no* capstone groups either. It is a distinct mnemonic prefix
  (``bc.`` not ``b.``), so every ``b.``-prefix test in this backend must also test
  ``bc.`` or it silently drops the taken-branch edge; ``bc.al``/``bc.nv`` are its
  always-taken aliases, mirroring ``b.al``/``b.nv``.
"""

from smda.common.instruction_set_probe import countCodeReturnSites

# fixed AArch64 instruction width (bytes); also the recursion stride
INSTRUCTION_SIZE = 4
NOP = 0xD503201F

# --- control-flow mnemonic classes (capstone arm64) ----------------------
#: function-return terminators, incl. pointer-auth variants (retaa/retab)
RET_INS = {"ret", "retaa", "retab"}
#: exception-level returns, incl. pointer-auth variants (kernel/firmware code),
#: and drps (Debug Restore PState: transfers control to ELR_ELx, no operands)
EXCEPTION_RETURN_INS = {"eret", "eretaa", "eretab", "drps"}
#: direct (bl) and indirect (blr + pointer-auth blra*) calls — none terminate a block
CALL_INS = {"bl", "blr", "blraa", "blrab", "blraaz", "blrabz"}
#: trap / undefined-instruction terminators (verified: empty capstone groups)
END_INS = {"brk", "hlt", "udf"}
#: compare-and-branch / test-and-branch conditionals (fall-through + target)
COND_BRANCH_INS = {"cbz", "cbnz", "tbz", "tbnz"}
#: always-true conditional branches (b.al/b.nv and FEAT_HBC's bc.al/bc.nv):
#: single successor, no fall-through
ALWAYS_BRANCH_INS = {"b.al", "b.nv", "bc.al", "bc.nv"}
#: mnemonic prefixes covering every plain and FEAT_HBC-hinted conditional branch
#: (b.eq/b.ne/... and bc.eq/bc.ne/...); ALWAYS_BRANCH_INS above must be checked
#: first since b.al/b.nv/bc.al/bc.nv also match these prefixes but never fall through
COND_BRANCH_PREFIXES = ("b.", "bc.")
#: unconditional direct branch (single successor; may be a tailcall)
UNCOND_JUMP_INS = {"b"}
#: indirect branch through a register, incl. pointer-auth variants (bra*)
INDIRECT_JUMP_INS = {"br", "braa", "brab", "braaz", "brabz"}

# Block-boundary mnemonic sets consumed by the AArch64 FunctionAnalysisState
# subclass (FunctionAnalysisState.getBlocks): calls do NOT end a basic block;
# returns (incl. exception returns) and traps do. Conditional / unconditional
# branches are handled by the engine via the block-ending flag, so they need not
# appear here.
BLOCK_CALL_MNEMONICS = frozenset(CALL_INS)
BLOCK_END_MNEMONICS = frozenset(RET_INS | EXCEPTION_RETURN_INS | END_INS)

# --- raw little-endian 32-bit encoding masks -----------------------------
# BL imm26 :  100101 iiiiiiiiiiiiiiiiiiiiiiiiii  -> (word & MASK) == VALUE
BL_MASK = 0xFC000000
BL_VALUE = 0x94000000
BL_IMM_MASK = 0x03FFFFFF
BL_IMM_SIGN_BIT = 0x02000000  # bit 25 of the 26-bit immediate

# --- control-flow masks consumed by the gap scan --------------------------
# Used by FunctionCandidateManager.nextGapCandidate to skip padding/stray tails
# and detect run terminators. Verified live against capstone 5.0.7.
B_MASK = 0xFC000000
B_VALUE = 0x14000000  # b <label> (unconditional direct branch; BL shares the mask at 0x94000000)
RET_MASK = 0xFFFFFC1F
RET_VALUE = 0xD65F0000  # ret {Xn}
# "ret" with the default link register, little-endian: the single most repeated word in
# any AArch64 text section, and the byte sequence used to recognize AArch64 machine code
# in a raw buffer that carries no container header.
RET_X30_BYTES = b"\xc0\x03\x5f\xd6"
#: evidence a raw buffer must carry before it is read as AArch64 rather than x86
MIN_RETURN_WORDS = 4
MAX_BYTES_PER_RETURN_WORD = 64 * 1024
BR_MASK = 0xFFFFFC1F
BR_VALUE = 0xD61F0000  # br Xn (indirect branch)
BLR_MASK = 0xFFFFFC1F
BLR_VALUE = 0xD63F0000  # blr Xn (indirect call)
CBZ_CBNZ_MASK = 0x7E000000
CBZ_CBNZ_VALUE = 0x34000000
TBZ_TBNZ_MASK = 0x7E000000
TBZ_TBNZ_VALUE = 0x36000000
BCOND_MASK = 0xFF000000
BCOND_VALUE = 0x54000000  # b.<cond> and FEAT_HBC's hinted bc.<cond> (bit 4 = o1,
# unset for b.<cond>, set for bc.<cond>) share this encoding; also matches the
# always-branches b.al/b.nv/bc.al/bc.nv. Bit 4 is deliberately left unmasked so
# both hinted and unhinted forms match.

# --- PC-relative address materialization (reference recovery) -------------
# adrp Xd, #page and adr Xd, #imm share the mask; bit 31 selects adrp vs adr.
ADRP_MASK = 0x9F000000
ADRP_VALUE = 0x90000000
ADR_VALUE = 0x10000000
# add Xd, Xn, #imm12 — the lo12 of an adrp+add pair (sh=0 is required by the mask).
ADD_IMM64_MASK = 0xFFC00000
ADD_IMM64_VALUE = 0x91000000
# ldr Xt, [Xn, #imm12] — unsigned-offset 64-bit load, the third leg of an
# adrp+[add+]ldr GOT/data-pointer materialization.
LDR_UNSIGNED_64_MASK = 0xFFC00000
LDR_UNSIGNED_64_VALUE = 0xF9400000


def adrp_page_value(word, pc):
    """Absolute 4 KiB page address materialized by ``adrp`` at ``pc``.

    page = (pc & ~0xFFF) + sign_extend21(immhi:immlo) << 12. Cross-checked against
    capstone 5.0.7's resolved page for every adrp in the reference fixture's .text.
    """
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return (pc & ~0xFFF) + (imm << 12)


def adr_pc_value(word, pc):
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= 1 << 21
    return pc + imm


def rd_field(word):
    """Destination register index (bits [4:0]) of a raw AArch64 instruction word."""
    return word & 0x1F


def rn_field(word):
    """First source register index (bits [9:5]) of a raw AArch64 instruction word."""
    return (word >> 5) & 0x1F


def is_conditional_branch(word):
    """True for cbz/cbnz, tbz/tbnz, b.<cond> and FEAT_HBC's bc.<cond>
    (compare/test/condition branches, hinted or not).

    A decode question, not a judgement about entries: a compiler hoists an argument
    guard above the frame setup routinely at -O2, so a function may well open with one
    of these. b.al/b.nv/bc.al/bc.nv match too -- they occupy the b.<cond>/bc.<cond>
    encoding whatever the condition field says.
    """
    return (
        (word & CBZ_CBNZ_MASK) == CBZ_CBNZ_VALUE
        or (word & TBZ_TBNZ_MASK) == TBZ_TBNZ_VALUE
        or (word & BCOND_MASK) == BCOND_VALUE
    )


# --- trap / permanently-undefined encodings --------------------------------
# udf #imm16 occupies the reserved all-zero-top-halfword space (0x0000iiii);
# brk/hlt carry imm16 at bits [20:5]. Verified live against capstone 5.0.7.
UDF_MASK = 0xFFFF0000
UDF_VALUE = 0x00000000
BRK_MASK = 0xFFE0001F
BRK_VALUE = 0xD4200000
HLT_MASK = 0xFFE0001F
HLT_VALUE = 0xD4400000


def is_trap(word):
    """True for udf/brk/hlt (trap and permanently-undefined encodings).

    A function never opens with one of these: in unclaimed gaps such words are
    embedded data that happens to decode into the udf space, or trap filler
    between functions, so the gap scan must not promote them to entries.
    """
    return (word & UDF_MASK) == UDF_VALUE or (word & BRK_MASK) == BRK_VALUE or (word & HLT_MASK) == HLT_VALUE


# --- function-entry prologues ---------------------------------------------
# AArch64 has no single dominant byte prologue (no `push ebp`). The recognized
# strong, position-independent function-start markers are, in rough frequency
# order, the frame-record store, a callee-saved GPR-pair save, the link-register
# save, and the pointer-auth sign. Masks/values verified live against capstone 5.0.7.

# stp x29, x30, [sp, #imm]!  — pre-index frame-record store (any immediate)
STP_FP_LR_PREINDEX_MASK = 0xFFC07FFF
STP_FP_LR_PREINDEX_VALUE = 0xA9807BFD
# stp <Xt>, <Xt2>, [sp, #imm]!  — pre-index, 64-bit GPR pair (opcode bits 31:22)
STP_PREINDEX_MASK = 0xFFC00000
STP_PREINDEX_VALUE = 0xA9800000
STP_IMM7_NEGATIVE = 0x00200000  # imm7 sign bit (instr bit 21): stack-allocating

#: `sub sp, sp, #imm` with no shift -- a stack allocation, on its own as common
#: mid-function as at an entry, so never a prologue signal by itself
SUB_SP_IMM_MASK = 0xFFC003FF
SUB_SP_IMM_VALUE = 0xD10003FF

#: `stp x29, x30, [sp, #imm]` in signed-offset form: the frame record written into
#: a frame the previous instruction already allocated. The pre-indexed form above
#: allocates and stores at once and is a prologue signal on its own.
STP_FP_LR_OFFSET_MASK = 0xFFC07FFF
STP_FP_LR_OFFSET_VALUE = 0xA9007BFD

#: how far past a stack allocation the frame record may be written before the pair
#: stops reading as one prologue
FRAME_RECORD_WINDOW = 3

# str <Xt>, [sp, #imm]!  — pre-index, 64-bit store (pre-index marker in bits 11:10)
STR_PREINDEX_MASK = 0xFFE00C00
STR_PREINDEX_VALUE = 0xF8000C00
STR_IMM9_NEGATIVE = 0x00100000  # imm9 sign bit (instr bit 20)
# pointer-auth sign LR, emitted at the top of PAC frames
PACIAZ = 0xD503231F
PACIASP = 0xD503233F
PACIBZ = 0xD503235F
PACIBSP = 0xD503237F
PAC_PROLOGUES = frozenset({PACIAZ, PACIASP, PACIBZ, PACIBSP})

# BTI landing pads, emitted at entries and indirect-branch targets.
BTI = 0xD503241F
BTI_C = 0xD503245F
BTI_J = 0xD503249F
BTI_JC = 0xD50324DF
BTI_PROLOGUES = frozenset({BTI, BTI_C, BTI_J, BTI_JC})

_SP = 31  # x31 in an Rn field denotes the stack pointer
_CALLEE_SAVED_GPR = frozenset(range(19, 29))  # x19..x28
_LINK_REGISTER = 30  # x30


def is_bti_landing_pad(word):
    """Whether a word is a BTI landing-pad instruction."""
    return word in BTI_PROLOGUES


def opens_stack_frame(words):
    """Whether `words` opens a frame: a stack allocation, then the frame record.

    `sub sp, sp, #imm` alone means nothing -- a function allocates a frame with it and
    so does a mid-function alloca, which is why `is_function_prologue` does not
    recognise it. Followed within a few instructions by `stp x29, x30, [sp, #imm]`,
    storing the frame pointer and link register into the frame that allocation just
    made, the pair is not ambiguous: nothing mid-function re-saves the incoming link
    register into a frame it has just created.

    `words` is the instruction word at the candidate address and the few after it; a
    short or missing tail simply fails to match.
    """
    if not words or words[0] is None:
        return False
    if (words[0] & SUB_SP_IMM_MASK) != SUB_SP_IMM_VALUE:
        return False
    for word in words[1 : 1 + FRAME_RECORD_WINDOW]:
        if word is not None and (word & STP_FP_LR_OFFSET_MASK) == STP_FP_LR_OFFSET_VALUE:
            return True
    return False


def is_function_prologue(word):
    """Whether a 32-bit little-endian word is a recognized AArch64 entry prologue.

    Covers PAC sign instructions, BTI landing pads, the frame-record store
    ``stp x29,x30,[sp,#imm]!``, a
    callee-saved GPR-pair pre-index store ``stp x{19..28},x{19..28},[sp,#-imm]!``,
    and the link-register save ``str x30,[sp,#-imm]!``. The pair/LR-save forms
    require a *negative* (stack-allocating) immediate to an SP base — the
    unambiguous prologue signal. Mid-function nested frames that reuse the same
    encoding are absorbed by the engine's collision-abort when the enclosing
    function claims the bytes first, so no terminator-preceded guard is applied
    (such a guard would wrongly drop functions that follow a no-return call).
    """
    if word in PAC_PROLOGUES or word in BTI_PROLOGUES:
        return True
    # frame-record store: stp x29, x30, [sp, #imm]!
    if (word & STP_FP_LR_PREINDEX_MASK) == STP_FP_LR_PREINDEX_VALUE:
        return True
    rn = (word >> 5) & 0x1F
    # callee-saved pair: stp x{19..28}, x{19..28}, [sp, #-imm]!
    if (
        (word & STP_PREINDEX_MASK) == STP_PREINDEX_VALUE
        and rn == _SP
        and word & STP_IMM7_NEGATIVE
        and (word & 0x1F) in _CALLEE_SAVED_GPR
        and ((word >> 10) & 0x1F) in _CALLEE_SAVED_GPR
    ):
        return True
    # link-register save: str x30, [sp, #-imm]!
    return bool(
        (word & STR_PREINDEX_MASK) == STR_PREINDEX_VALUE
        and rn == _SP
        and word & STR_IMM9_NEGATIVE
        and (word & 0x1F) == _LINK_REGISTER
    )


# movz (64-bit, any hw shift); Rd in the intra-procedure-call scratch registers
# x16/x17 marks veneer/thunk immediate setup - compilers reserve IP0/IP1 for
# linker-generated stubs, so ordinary function bodies do not load them first.
MOVZ_64_MASK = 0xFF800000
MOVZ_64_VALUE = 0xD2800000
_IP_REGISTERS = frozenset({16, 17})


def is_exception_record_entry(word):
    """Whether an exception record's begin word looks like an independent
    function entry rather than a funclet/fragment continuation.

    PE ARM64 exception records also name funclets and function fragments,
    whose begin address is an ordinary mid-body word (ldr/mov/adrp/branch)
    continuing the enclosing function. Independent entries named by records
    open with a recognized prologue or BTI pad, or with one of the
    thunk-shaped bodies MSVC emits records for: a bare indirect branch
    (``br xN`` import/guard dispatch), a single callee-saved pre-index store
    (``str x{19..28}, [sp, #-imm]!``), or veneer immediate setup
    (``movz x16/x17, #imm``).
    """
    if is_function_prologue(word):
        return True
    # sub sp, sp, #imm: MSVC opens a small frame by allocating it before the stores
    if (word & _SUB_SP_ANY_SHIFT_MASK) == SUB_SP_IMM_VALUE:
        return True
    # br xN: single-instruction dispatch/import thunk
    if (word & BR_MASK) == BR_VALUE:
        return True
    # callee-saved single-register save: str x{19..28}, [sp, #-imm]!
    if (
        (word & STR_PREINDEX_MASK) == STR_PREINDEX_VALUE
        and ((word >> 5) & 0x1F) == _SP
        and word & STR_IMM9_NEGATIVE
        and (word & 0x1F) in _CALLEE_SAVED_GPR
    ):
        return True
    return (word & MOVZ_64_MASK) == MOVZ_64_VALUE and (word & 0x1F) in _IP_REGISTERS


# --- shrink-wrapped entries ------------------------------------------------
def direct_branch_target(word, pc):
    """Target of a direct `b`, `b.<cond>`/`bc.<cond>`, `cbz`/`cbnz` or `tbz`/`tbnz` at `pc`.

    None for any other word. `bl` shares the imm26 layout with `b` but is a call, not a
    branch, and is not decoded here.
    """
    if (word & B_MASK) == B_VALUE:
        imm, bits = word & 0x03FFFFFF, 26
    elif (word & BCOND_MASK) == BCOND_VALUE or (word & CBZ_CBNZ_MASK) == CBZ_CBNZ_VALUE:
        imm, bits = (word >> 5) & 0x7FFFF, 19
    elif (word & TBZ_TBNZ_MASK) == TBZ_TBNZ_VALUE:
        imm, bits = (word >> 5) & 0x3FFF, 14
    else:
        return None
    if imm & (1 << (bits - 1)):
        imm -= 1 << bits
    return pc + imm * INSTRUCTION_SIZE


# stack allocation and callee-saved register stores into the frame: `sub sp, sp, #imm`
# (either shift), and stp/str of an X, D or Q register to an sp base, pre-indexed or
# at an offset. These are what a prologue runs ahead of the store `is_function_prologue`
# recognizes when it saves FP registers or allocates the frame first.
_SUB_SP_ANY_SHIFT_MASK = 0xFF8003FF
_FRAME_STORE_PAIR_MASK = 0xFFC00000
_FRAME_STORE_PAIR_VALUES = frozenset({0xA9800000, 0xA9000000, 0x6D800000, 0x6D000000, 0xAD800000, 0xAD000000})
_FRAME_STORE_PREINDEX_MASK = 0xFFE00C00
_FRAME_STORE_PREINDEX_VALUES = frozenset({0xF8000C00, 0xFC000C00, 0x3C800C00})
_FRAME_STORE_OFFSET_MASK = 0xFFC00000
_FRAME_STORE_OFFSET_VALUES = frozenset({0xF9000000, 0xFD000000, 0x3D800000})


def is_frame_setup(word):
    """Whether a word allocates stack or stores a register into the frame at an sp base."""
    if (word & _SUB_SP_ANY_SHIFT_MASK) == SUB_SP_IMM_VALUE:
        return True
    if (word >> 5) & 0x1F != _SP:
        return False
    return (
        (word & _FRAME_STORE_PAIR_MASK) in _FRAME_STORE_PAIR_VALUES
        or (word & _FRAME_STORE_PREINDEX_MASK) in _FRAME_STORE_PREINDEX_VALUES
        or (word & _FRAME_STORE_OFFSET_MASK) in _FRAME_STORE_OFFSET_VALUES
    )


#: how many words ahead of a frame setup a hoisted early-exit check may begin
HOISTED_ENTRY_WINDOW = 16
# retaa/retab: the pointer-auth returns, outside RET_MASK's `ret {Xn}` space
_RET_AUTH_MASK = 0xFFFFFBFF
_RET_AUTH_VALUE = 0xD65F0BFF


def is_unconditional_branch(word):
    """True for `b` and the always-taken `b.al`/`b.nv`/`bc.al`/`bc.nv` (no fall-through)."""
    return (word & B_MASK) == B_VALUE or ((word & BCOND_MASK) == BCOND_VALUE and (word & 0xE) == 0xE)


def ends_flow(word):
    """True for a word execution does not continue past: a return, `br`, `b` or a trap."""
    return (
        (word & RET_MASK) == RET_VALUE
        or (word & _RET_AUTH_MASK) == _RET_AUTH_VALUE
        or (word & BR_MASK) == BR_VALUE
        or is_unconditional_branch(word)
        or is_trap(word)
    )


def flows_into(words, pc, end):
    """Whether code from `pc` reaches each word before `end`, and `end` itself.

    `words` holds the instruction words from `pc` up to `end`. A word is reached when the
    word before it falls through to it or a reached branch targets it. A branch back past
    `pc` means `pc` is not where this code is entered, so it fails the test. Branches past
    `end` are fine: an early exit may jump into the body or to its epilogue.
    """
    reached = {pc}
    for offset, word in enumerate(words):
        addr = pc + offset * INSTRUCTION_SIZE
        if addr not in reached:
            return False
        target = direct_branch_target(word, addr)
        falls_through = True
        if target is not None:
            if target < pc:
                return False
            falls_through = not is_unconditional_branch(word)
            # an unconditional `b` to `end` is how a function tail-calls the next one, so
            # only a conditional branch or falling through enters `end` from here
            if falls_through or target != end:
                reached.add(target)
        elif ends_flow(word):
            falls_through = False
        if falls_through:
            reached.add(addr + INSTRUCTION_SIZE)
    return end in reached


def looksLikeAArch64(buffer):
    """Whether a raw buffer's bytes are AArch64 machine code.

    Counts aligned ``ret`` words, which every non-leaf function ends with, skipping any
    that sit inside text rather than code. Measured over 37 images spanning PE/ELF/Mach-O/
    DEX/CIL, nine non-AArch64 instruction sets and both x86 modes, and again over 50
    locally built x86 binaries: no non-AArch64 image held a single aligned occurrence,
    while the smallest AArch64 one held five in 48 KiB.

    A count is evidence, not proof. Whoever supplies the buffer chooses its bytes, so a
    handful of planted words can steer this either way; a caller that knows the instruction
    set should pass ``architecture`` rather than rely on the guess.
    """
    required = max(MIN_RETURN_WORDS, -(-len(buffer) // MAX_BYTES_PER_RETURN_WORD))
    return countCodeReturnSites(buffer, RET_X30_BYTES, INSTRUCTION_SIZE, required) >= required
