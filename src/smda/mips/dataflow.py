"""What MIPS registers hold: a forward pass per block and a backward slice per indirect branch.

The forward pass (`trackConstants`) follows `lui` / `addiu` / gp-relative loads through one
block. It is what names the data an instruction pair addresses, and what finds a function's gp.

The slice evaluator answers the question an indirect `jr` or `jalr` poses: what is in that
register? It walks back from the branch over the instructions the function has decoded so far,
substituting each register's definition into an expression for the target, until only
constants and the index a bound check tests are left. A switch table is then read entry by
entry for the indices the bound allows. It never guesses: no bound, a write it does not model,
paths that disagree, or a target that is not code, and it resolves nothing.

Expressions are small tuples:
    ("c", value)                  a constant
    ("r", register)               a register's value at the current point of the walk
    ("s", base, displacement)     a stack slot's value (a spilled local)
    ("a", base, displacement)     the same slot seen from before the stack pointer moved
    ("i",)                        the switch index, as the bound check saw it
    ("add", a, b), ("or", a, b)   arithmetic
    ("shl", a, k), ("and", a, m)  scaling, a mask
    ("sx", a)                     the low 32 bits, sign-extended (a 32-bit result on mips64)
    ("ld", address, size, signed) a load from the image
"""

from .definitions import (
    ADDU_GP_GP_T9,
    CALLEE_SAVED,
    DADDU_GP_GP_T9,
    FLOW_CALL,
    FLOW_CALL_REG,
    FLOW_COND,
    FLOW_JUMP,
    FLOW_RETURN,
    INSTRUCTION_SIZE,
    REG_FP,
    REG_GP,
    REG_SP,
    REG_T9,
    UNCONDITIONAL,
    branchTarget,
    directTarget,
    flowOf,
    isLikely,
    movesStackForCall,
    opensStackFrame,
    rd_field,
    rs_field,
    rt_field,
    signed16,
    writtenRegister,
)

_MAX_ENTRIES = 4096
_MAX_STEPS = 4096
# steps all the walks of one function may take together
_FUNCTION_STEPS = 32 * _MAX_STEPS
_MAX_NODES = 256
# how far a dispatch looks on for its own bound once its table is known from another one
_KNOWN_STEPS = 256
# what a prologue saves (s0..s7, gp, fp, ra), and how far behind the frame opening
_SAVED = frozenset((*range(16, 24), 28, 30, 31))
_SAVE_REACH = 8
# instructions one path of the walk may go back
_WINDOW = 96
_MAX_BODY = 1 << 18
# bound of a table nothing checks the index of
_OPEN = object()
_MIN_OPEN_ENTRIES = 4
_FRAME = (REG_SP, REG_FP)
_INDEX = ("i",)
# places setting one register or slot that are looked at for a switch table
_MAX_STORES = 8
_WRITTEN_STEPS = 256
_WRITTEN_NODES = 32
# how long a callee may be for a look at what it leaves alone
_CALLEE_REACH = 256
# the allowance of a walk up one of the ways to a shared jump
_VIA_STEPS = 1024
_STRAIGHT = (0, FLOW_CALL, FLOW_CALL_REG)
# what a function can keep one value in from its prologue on
_KEPT = {"r": frozenset((16, 17, 18, 19, 20, 21, 22, 23, REG_FP)), "s": _FRAME, "a": frozenset()}
# opcode -> (bytes, signed) of the loads the passes model
_LOADS = {
    0x20: (1, True),
    0x21: (2, True),
    0x23: (4, True),
    0x24: (1, False),
    0x25: (2, False),
    0x27: (4, False),
    0x37: (8, False),
}
_STORES = {0x28: 1, 0x29: 2, 0x2B: 4, 0x3F: 8}
_OP_LUI = 0x0F
_OP_ADDIU = 0x09
_OP_DADDIU = 0x19
_OP_ORI = 0x0D
_OP_ANDI = 0x0C
_OP_SLTIU = 0x0B
_FN_SLL = 0x00
_FN_ADDU = 0x21
_FN_OR = 0x25
_FN_SLTU = 0x2B
_FN_DADDU = 0x2D
_FN_DSLL = 0x38
_FN_DSLL32 = 0x3C
_FN_DSRL32 = 0x3E
_FN_SRL = 0x02
_FN_AND = 0x24
_ADD_T9_TO_GP = (ADDU_GP_GP_T9, DADDU_GP_GP_T9)
_GP_SETUP_REACH = 12
# and how far behind the entry a shrink-wrapped setup is still taken to see the entry in t9
_SHRINK_WRAP_REACH = 64


_WORD64 = 0xFFFFFFFFFFFFFFFF


def _signExtend32(value):
    value &= 0xFFFFFFFF
    return value | 0xFFFFFFFF00000000 if value & 0x80000000 else value


def _entryStillInT9(disassembler, start, address):
    """Whether nothing between the entry and `address` writes t9 or calls."""
    if not 0 < address - start <= _SHRINK_WRAP_REACH * INSTRUCTION_SIZE:
        return False
    for before in range(start, address, INSTRUCTION_SIZE):
        word = disassembler.wordAt(before)
        if word is None or writtenRegister(word) == REG_T9 or flowOf(word) in (FLOW_CALL, FLOW_CALL_REG):
            return False
    return True


def trackConstants(disassembler, state, word, address):
    """Apply one instruction to `state.consts` and record the data it addresses."""
    consts = state.consts
    opcode = word >> 26
    rt = rt_field(word)
    wide = disassembler.pointer_size == 8
    setup = state.gp_setup
    if setup is not None and address <= setup[0] and writtenRegister(word) == REG_GP:
        # the rest of a gp setup, whose outcome was settled at its `lui`
        if address == setup[0] and setup[1] is not None:
            consts[REG_GP] = state.gp = setup[1]
        return
    if opcode == _OP_LUI and rt == REG_GP:
        # `.cpload` / `.cpsetup`: gp is the entry address in t9 plus a constant, added in
        # either order and with the odd register save in between
        low = add = None
        for step in range(1, _GP_SETUP_REACH):
            following = disassembler.wordAt(address + step * INSTRUCTION_SIZE)
            if following in _ADD_T9_TO_GP:
                add = step
            elif following is not None and following >> 16 in (0x279C, 0x679C):
                low = low or (step, signed16(following))
        if add and low:
            # where t9 is not known any more, the outcome is the gp this function had all along
            entry = consts.get(REG_T9)
            if entry is None and _entryStillInT9(disassembler, state.start_addr, address):
                # a setup the compiler moved behind an early exit (shrink-wrapping)
                entry = state.start_addr
            if entry is not None:
                entry = (entry + _signExtend32((word & 0xFFFF) << 16) + low[1]) & disassembler.address_mask
            state.gp_setup = (address + max(add, low[0]) * INSTRUCTION_SIZE, entry if entry is not None else state.gp)
            return
    if opcode == _OP_LUI:
        if rt:
            value = (word & 0xFFFF) << 16
            consts[rt] = _signExtend32(value) if wide else value
        return
    rs = rs_field(word)
    base = consts.get(rs) if rs else 0
    if opcode in (_OP_ADDIU, _OP_DADDIU, _OP_ORI):
        if base is None:
            if rt != REG_GP:
                consts.pop(rt, None)
            return
        if opcode == _OP_ORI:
            value = base | (word & 0xFFFF)
        elif rt == rs == REG_GP and base == state.gp and word & 0xFFFF and not (base ^ word) & 0xFFFF:
            # the low half of gp's setup in a block of its own (gcc, behind an early exit), on a
            # gp that is whole already
            return
        elif wide and opcode == _OP_ADDIU:
            value = _signExtend32(base + signed16(word))
        else:
            value = (base + signed16(word)) & disassembler.address_mask
        if rt:
            consts[rt] = value
            if rt == REG_GP:
                state.gp = value
        if rs:
            _recordDataRef(disassembler, state, address, value)
        return
    if opcode == 0 and word & 0x3F in (_FN_ADDU, _FN_DADDU, _FN_OR):
        rd = rd_field(word)
        other = consts.get(rt) if rt else 0
        if base is None or other is None:
            if rd != REG_GP:
                consts.pop(rd, None)
        elif rd:
            funct = word & 0x3F
            if funct == _FN_OR:
                value = base | other
            elif wide and funct == _FN_ADDU:
                value = _signExtend32(base + other)
            else:
                value = (base + other) & disassembler.address_mask
            consts[rd] = value
            if rd == REG_GP:
                state.gp = value
        return
    load = _LOADS.get(opcode)
    if load is not None:
        value = None
        if base is not None:
            target = (base + signed16(word)) & disassembler.address_mask
            _recordDataRef(disassembler, state, address, target)
            if load[0] == disassembler.pointer_size and disassembler.fc_manager.isLoadTimeConstant(target, state.gp):
                # a GOT entry: the address of a function or of a page of data
                value = disassembler.valueAt(target, load[0], False)
        if value is not None and rt:
            consts[rt] = value
        elif rt != REG_GP:
            consts.pop(rt, None)
        return
    if opcode in _STORES:
        if base is not None and rs:
            _recordDataRef(disassembler, state, address, (base + signed16(word)) & disassembler.address_mask)
        return
    written = writtenRegister(word)
    if written < 0:
        gp = consts.get(REG_GP)
        consts.clear()
        if gp is not None:
            consts[REG_GP] = gp
    elif written != REG_GP:
        consts.pop(written, None)


def _recordDataRef(disassembler, state, address, value):
    disassembly = disassembler.disassembly
    if disassembly.isAddrWithinMemoryImage(value) and not disassembly.binary_info.isInCodeAreas(value):
        state.addDataRef(address, value)


class _Unresolvable(Exception):
    pass


class _Dead(_Unresolvable):
    """The walk went back over a call that never returns."""


class _Known(Exception):
    """One way to a shared jump reads the table another way there has brought already."""


def _substitute(expr, leaf, value):
    if expr == leaf:
        return value
    kind = expr[0]
    if kind in ("add", "or"):
        return (kind, _substitute(expr[1], leaf, value), _substitute(expr[2], leaf, value))
    if kind in ("shl", "and", "ld"):
        return (kind, _substitute(expr[1], leaf, value), *expr[2:])
    if kind == "sx":
        return (kind, _substitute(expr[1], leaf, value))
    return expr


def _leaves(expr, found, budget=None):
    """The registers and slots `expr` reads. No table address takes more than `_MAX_NODES`
    operations, and `addu $v0, $v0, $v0` in a row would double the expression each time."""
    if budget is None:
        budget = [_MAX_NODES]
    budget[0] -= 1
    if budget[0] < 0:
        raise _Unresolvable
    kind = expr[0]
    if kind in ("r", "s", "a"):
        found.add(expr)
    elif kind in ("add", "or"):
        _leaves(expr[1], found, budget)
        _leaves(expr[2], found, budget)
    elif kind in ("shl", "and", "ld", "sx"):
        _leaves(expr[1], found, budget)
    return found


def _isSmall(expr):
    try:
        _leaves(expr, set())
    except _Unresolvable:
        return False
    return True


def _scaledOperands(expr, found):
    """Every ("shl", x, k) with k = 2 or 3 inside `expr`: what a table index looks like."""
    kind = expr[0]
    if kind == "shl" and expr[2] in (2, 3):
        found.append(expr)
    if kind in ("add", "or"):
        _scaledOperands(expr[1], found)
        _scaledOperands(expr[2], found)
    elif kind in ("shl", "and", "ld", "sx"):
        _scaledOperands(expr[1], found)
    return found


def _indexedLoad(expr):
    """The innermost load whose address depends on the index: the table read."""
    kind = expr[0]
    if kind == "ld":
        return _indexedLoad(expr[1]) or (expr if _mentionsIndex(expr[1]) else None)
    if kind in ("add", "or"):
        return _indexedLoad(expr[1]) or _indexedLoad(expr[2])
    if kind in ("shl", "and", "sx"):
        return _indexedLoad(expr[1])
    return None


def _mentionsIndex(expr):
    kind = expr[0]
    if kind == "i":
        return True
    if kind in ("add", "or"):
        return _mentionsIndex(expr[1]) or _mentionsIndex(expr[2])
    if kind in ("shl", "and", "ld", "sx"):
        return _mentionsIndex(expr[1])
    return False


class SliceEvaluator:
    def __init__(self, disassembler):
        self._d = disassembler
        self.through_table = False

    # --- public questions --------------------------------------------------
    def constant(self, state, address, register):
        """(value, slot) of `register` as the instruction at `address` reads it, slot being the
        address the value was loaded from if it came straight out of memory; or None."""
        try:
            self._any_path = False
            self.through_table = False
            expr, bound = self._slice(state, address, register)
            # a table read at an index: constant only on the path that is decoded so far
            self.through_table = bool(self._open)
            if bound is not None:
                return None
            slot = self._evaluate(expr[1], None) if expr[0] == "ld" else None
            return self._evaluate(expr, None), slot
        except _Unresolvable:
            return None

    def dispatch(self, state, address, register, via=None):
        """(targets, table address, table size) of a bounded switch dispatch through
        `register` at `address`, or None. With `via` (where the ways there meet, predecessor),
        as reached from that predecessor alone: a jump many dispatches share has a table, or
        one target, for each of them."""
        try:
            self._any_path = True
            expr, bound = self._slice(state, address, register, via)
            read = (address, expr, bound, self._open_limit if bound is _OPEN else 0)
            if via is not None and read in state.dispatched:
                raise _Known
            if via is not None and bound is None:
                # a constant over one way in: a label or the leaf behind the function, not told
                # apart before the function's end is known
                return None
            fc_manager = self._d.fc_manager
            computed_goto = bound is _OPEN and register != REG_T9
            if bound is None:
                # a switch on a global the compiler knows the range of: the variable is the
                # index, whatever the file holds for it
                for scaled in _scaledOperands(expr, []):
                    operand = scaled[1]
                    if operand[0] == "ld" and fc_manager.isWritable(self._evaluate(operand[1], None)):
                        expr, bound = _substitute(expr, scaled, ("shl", _INDEX, scaled[2])), _OPEN
                        self._open_limit = _MAX_ENTRIES
                        break
            table = _indexedLoad(expr)
            if bound is None or table is None:
                return None
            if not computed_goto and fc_manager.isWritable(self._evaluate(table[1], 0)):
                # a table the program can change holds function pointers, not a switch; a
                # computed goto's table of labels is only constant if it was declared so
                return None
            targets = []
            entries = 0
            low = state.start_addr
            high = fc_manager.nextEntryAfter(address)
            if bound is _OPEN:
                # a table without a bound check (computed goto): it runs for as long as its
                # entries point into this function
                reached = address
                framed = any(opensStackFrame(self._d.wordAt(before) or 0) for before in range(low, address, 4))
                # a frame opening is taken for an entry on sight, an alloca's too
                while high is not None and fc_manager.isOpeningOnly(high) and not self._opensForeignFrame(high, framed):
                    high = fc_manager.nextEntryAfter(high)
                returns = 0
                for index in range(self._open_limit):
                    try:
                        target = self._evaluate(expr, index)
                    except _Unresolvable:
                        break
                    # nor is an opening the next function's where the entry points right at it
                    # (a table of the next function points past its prologue) or where a later
                    # entry comes back in front of it: a case that opens the frame for itself
                    while (
                        high is not None
                        and target >= high
                        and not target % INSTRUCTION_SIZE
                        and fc_manager.isOpeningOnly(high)
                        and (self._returnsBelow(expr, index, low, high) or (target == high and not framed))
                    ):
                        high = fc_manager.nextEntryAfter(high)
                    if target == high:
                        # clang's label of a default that cannot be reached: the function's end
                        if index >= returns:
                            returns = self._returnsBelow(expr, index, address, high)
                        if index < returns:
                            continue
                    if target % INSTRUCTION_SIZE or target < low or (high is not None and target >= high):
                        break
                    if not fc_manager.isCodeAddress(target) or not self._d.wordAt(target):
                        # outside the code, or at the nop that pads the end of a function:
                        # this entry belongs to the table that comes next
                        break
                    if target > reached:
                        # so does one behind the place where a function nothing has named yet
                        # opens its frame: a second frame, or one behind a return or jump; not
                        # the frame this function opens late
                        foreign = [
                            between
                            for between in range(reached + INSTRUCTION_SIZE, target + 1, INSTRUCTION_SIZE)
                            if self._opensForeignFrame(between, framed) and (framed or between != target)
                        ]
                        if foreign and not self._returnsBelow(expr, index, low, foreign[0]):
                            break
                        reached = target
                    targets.append(target)
                    entries = index + 1
                if len(targets) < _MIN_OPEN_ENTRIES:
                    return None
            elif not isinstance(bound, int) or not 0 < bound <= _MAX_ENTRIES:
                return None
            else:
                entries = bound
                for index in range(bound):
                    target = self._evaluate(expr, index)
                    if target % INSTRUCTION_SIZE or not fc_manager.isCodeAddress(target):
                        return None
                    if register == REG_T9 and (target < low or (high is not None and target >= high)):
                        # abicalls code enters a function through t9: a table of functions
                        return None
                    targets.append(target)
            state.dispatched.add(read)
            return targets, self._evaluate(table[1], 0), table[2] * entries
        except _Known:
            return [], None, 0
        except _Unresolvable:
            return None

    def _inFunction(self, target, address):
        fc_manager = self._d.fc_manager
        high = fc_manager.nextEntryAfter(address)
        return fc_manager.isCodeAddress(target) and (high is None or target < high)

    def _returnsBelow(self, expr, index, low, bound):
        """The index of an entry behind `index` that points into the function in front of `bound`,
        or 0: with one, the table goes on in this function."""
        for later in range(index + 1, index + 65):
            try:
                target = self._evaluate(expr, later)
            except _Unresolvable:
                return 0
            if target % INSTRUCTION_SIZE or target < low or not self._d.fc_manager.isCodeAddress(target):
                return 0
            if target < bound:
                return later
        return 0

    def _opensForeignFrame(self, address, framed):
        """Whether another function's frame opens at `address`. Behind a return or jump it
        does, unless this function keeps a frame pointer and no saves follow (an alloca under
        a label of its own). Where the code runs into it, it is this function's late frame,
        or, in one that has its frame and with saves behind it, the next function behind a
        call that does not return."""
        wordAt = self._d.wordAt
        if not opensStackFrame(wordAt(address) or 0):
            return False
        saves = any(
            word >> 26 in (0x2B, 0x3F) and rs_field(word) == REG_SP and rt_field(word) in _SAVED
            for word in (wordAt(address + step * INSTRUCTION_SIZE) or 0 for step in range(1, _SAVE_REACH))
        )
        # behind a transfer: its delay slot, padding and what a prologue does first lie between
        for back in range(2, _SAVE_REACH):
            flow = flowOf(wordAt(address - back * INSTRUCTION_SIZE) or 0)
            if flow in UNCONDITIONAL:
                return saves or not self._state.frame_pointer
            if flow:
                break
        return framed and saves

    # --- evaluation ----------------------------------------------------------
    def _evaluate(self, expr, index):
        kind = expr[0]
        mask = self._d.address_mask
        if kind == "c":
            return expr[1] & mask
        if kind == "i":
            if index is None:
                raise _Unresolvable
            return index
        if kind == "add":
            return (self._evaluate(expr[1], index) + self._evaluate(expr[2], index)) & mask
        if kind == "or":
            return self._evaluate(expr[1], index) | self._evaluate(expr[2], index)
        if kind == "shl":
            inner, amount = expr[1], expr[2]
            if amount < 0 and inner[0] == "shl" and inner[2] == -amount:
                # shifted up and back down in a 64-bit register, whatever an address is wide
                return self._evaluate(inner[1], index) & (_WORD64 >> -amount) & mask
            value = self._evaluate(inner, index)
            return (value << amount if amount >= 0 else value >> -amount) & mask
        if kind == "and":
            return self._evaluate(expr[1], index) & expr[2]
        if kind == "sx":
            return _signExtend32(self._evaluate(expr[1], index)) & mask
        if kind == "ld":
            address = self._evaluate(expr[1], index)
            if index is None and not self._d.fc_manager.isLoadTimeConstant(address, self._gp):
                # a variable, not a GOT entry: what the file holds there is only its initial value
                raise _Unresolvable
            value = self._d.valueAt(address, expr[2], expr[3])
            if value is None:
                raise _Unresolvable
            return value & mask
        raise _Unresolvable

    # --- the backward walk -----------------------------------------------------
    def _slice(self, state, address, register, via=None):
        self._state = state
        self._gp = state.gp
        self._steps = 0
        # the steps the walk had taken where it first went on past a place it used to end at
        self._plain = self._outer = None
        self._nodes = _MAX_NODES
        self._visited = set()
        self._open = {}
        # a switch looks further for its table than the walk reaches (see _reachingConstant)
        self._reaching = self._any_path
        self._reached = {}
        self._skipped = 0
        allowance = 0
        if (state.slice_steps if via is None else state.via_steps) > _FUNCTION_STEPS:
            # hostile code can make every walk run its budget dry: one function gets so many,
            # and as many again for the walks from a shared jump
            raise _Unresolvable
        try:
            start = (address, ("r", register), (), ())
            self._shared = via and address
            if via is not None:
                self._steps = allowance = _MAX_STEPS - _VIA_STEPS
                # down the one way to where the ways meet, then up the one asked for
                meeting, source = via
                while start[0] != meeting:
                    befores = [at for at in state.code_refs_to[start[0]] if at in state.instruction_start_bytes]
                    if len(befores) != 1:
                        # a case found since then lands between the meeting and the jump
                        raise _Unresolvable
                    start = self._step(befores[0], *start)
                    _leaves(start[1], set())
                if start[1][0] not in ("r", "s"):
                    # the table is read behind the meeting: one switch, whichever way it is reached
                    raise _Unresolvable
                start = self._step(source, *start)
            result = self._walk(*start, window=_WINDOW)
        except _Unresolvable:
            result = None
        finally:
            steps = self._steps - self._skipped - allowance
            plain = 0 if via is not None else steps if self._plain is None else min(steps, self._plain)
            state.slice_steps += plain
            state.via_steps += steps - plain
        if result is not None and result[1] is None and self._any_path and register != REG_T9 and len(self._open) == 1:
            # the one path the walk came up had a constant for the index of a table: the other
            # paths have theirs
            result = None
        if result is None:
            if len(self._open) != 1:
                raise _Unresolvable from None
            expr, self._open_limit = self._open.popitem()
            if self._any_path and self._open_limit == _MAX_ENTRIES:
                state.open_tables.add(expr)
            return expr, _OPEN
        return result

    def _noteOpenTable(self, expr, leaves):
        """Remember `expr` if it reads a table of constants at an index nothing bounds yet:
        every non-constant part of it sits inside one scaled operand of the load address."""
        if self._open is None or expr[0] == "c" or self._gp is None and ("r", REG_GP) in leaves:
            return
        for scaled in _scaledOperands(expr, []):
            indexed = _substitute(expr, scaled, ("shl", ("i",), scaled[2]))
            if not _leaves(indexed, set()) and _indexedLoad(indexed) is not None:
                # an index that is the low bits of something cannot run past them
                mask = scaled[1][2] if scaled[1][0] == "and" else -1
                limit = mask + 1 if 0 < mask < _MAX_ENTRIES and not mask & (mask + 1) else _MAX_ENTRIES
                if limit == _MAX_ENTRIES and not self._skipped and indexed in self._state.open_tables:
                    # the function's other dispatches read the same table, and one of them
                    # has been walked to the end already (threaded code): this one looks only
                    # a little further for a bound or mask of its own
                    self._skipped = max(0, _MAX_STEPS - _KNOWN_STEPS - self._steps)
                    self._steps += self._skipped
                # the mask may only show further up the walk
                self._open[indexed] = limit = min(limit, self._open.get(indexed, limit))
                if (self._shared, indexed, _OPEN, limit) in self._state.dispatched:
                    raise _Known
                return

    def _keptConstant(self, leaf, cursor):
        """The constant the function keeps in a callee-saved register or a frame slot for its
        whole body: one place (or one straight line) writes it, behind the one place the frame
        opens, and what is written there is a constant. None for anything else, and between
        the steps of that line."""
        state = self._state
        kept = state.kept
        decoded = len(state.instruction_start_bytes)
        known = kept.get(leaf)
        if known is not None and (known[1] is not None or known[0] == decoded):
            # a miss only holds for as long as no more of the function has been decoded
            return None if known[2] < cursor <= known[3] else known[1]
        kept[leaf] = (decoded, None, 0, 0)
        d = self._d
        start = state.start_addr
        # as far as the function is known to reach, and on through what is not decoded yet up to
        # where the next one starts: a second write may wait there
        reached = max(state.instruction_start_bytes, default=start)
        end = d.fc_manager.nextEntryAfter(reached) or start + _MAX_BODY
        is_slot = leaf[0] == "s"
        first = written_at = None
        opened = 0
        for address in range(start, min(end, start + _MAX_BODY), INSTRUCTION_SIZE):
            word = d.wordAt(address)
            if word is None:
                break
            if opensStackFrame(word):
                if address > reached:
                    # the next function's prologue
                    break
                opened += not movesStackForCall(d.wordAt, address)
            elif is_slot:
                if self._storesTo(word, leaf):
                    if written_at is not None or opened != 1 or signed16(word) != leaf[2]:
                        return None
                    written_at = address
            elif writtenRegister(word) == leaf[1] and not (word >> 26 in _LOADS and rs_field(word) == REG_SP):
                # the reload in an epilogue gives the caller's value back, not a new one
                if written_at is not None and any(
                    flowOf(d.wordAt(between)) not in _STRAIGHT
                    for between in range(written_at, address, INSTRUCTION_SIZE)
                ):
                    return None
                # a value built in steps, on one straight line (calls leave it alone)
                written_at = address
                first = first or address
        if opened != 1 or written_at is None or written_at not in state.instruction_start_bytes:
            return None
        value = self._writtenConstant(leaf, written_at)
        first = first or written_at
        kept[leaf] = (decoded, value, first, written_at)
        # between the steps it is half built; in front of them a loop has brought it round
        return None if first < cursor <= written_at else value

    def _storesTo(self, word, slot):
        size = _STORES.get(word >> 26)
        return size and rs_field(word) == slot[1] and -size < signed16(word) - slot[2] < self._d.pointer_size

    def _goesOn(self):
        """Whether the walk may go on where it used to end: what it takes from there is not on
        the account every walk of the function has had, so no walk finds less of that left."""
        if self._state.via_steps > _FUNCTION_STEPS:
            return False
        if self._plain is None:
            self._plain = self._steps - self._skipped if self._outer is None else self._outer
        return True

    def _writtenConstant(self, leaf, address):
        """The constant the instruction at `address` leaves in the register or slot `leaf`, or None."""
        outer = self._visited, self._open, self._reaching, self._steps, self._any_path, self._nodes
        nested = self._outer
        if nested is None:
            # the walk below counts on its own: the one around it stands where it stood
            self._outer = self._steps - self._skipped
        # a fresh walk that notes no open table of its own, on a small allowance of its own, and
        # that every path has to agree on
        self._visited, self._open, self._reaching, self._any_path = set(), None, False, False
        self._steps = _MAX_STEPS - _WRITTEN_STEPS
        self._nodes = _WRITTEN_NODES
        try:
            if leaf[0] == "s":
                if signed16(self._d.wordAt(address)) != leaf[2]:
                    return None
                result = self._walk(address, ("r", rt_field(self._d.wordAt(address))), (), (), _WINDOW)
            else:
                result = self._walk(*self._step(address, address + INSTRUCTION_SIZE, leaf, (), ()), window=_WINDOW)
            if result is not None and result[1] is None:
                return self._evaluate(result[0], None)
        except _Unresolvable:
            pass
        finally:
            self._written_steps = self._steps - (_MAX_STEPS - _WRITTEN_STEPS)
            self._visited, self._open, self._reaching, self._steps, self._any_path, self._nodes = outer
            self._outer = nested
        return None

    def _reachingConstant(self, leaf, cursor, strict=False):
        """The constant in the register or slot `leaf` at `cursor` going by the places that set
        it and reach there, however far up: the one constant among them, or None. A switch
        reads one table whichever way it is reached. `strict` for a register the function does
        not keep: no way there may come from the entry or across a call without setting it."""
        state = self._state
        d = self._d
        decoded = state.instruction_start_bytes
        refs_to = state.code_refs_to
        is_slot = leaf[0] == "s"
        seen = set()
        queue = [cursor]
        written = []
        while queue:
            reached = queue.pop()
            if strict and reached == state.start_addr:
                return None
            for address in refs_to.get(reached, ()):
                if address in seen or address not in decoded:
                    continue
                seen.add(address)
                if strict:
                    # the search is on the walk's account
                    self._steps += 1
                    if self._steps > _MAX_STEPS:
                        return None
                word = d.wordAt(address)
                before = address - INSTRUCTION_SIZE
                if strict and before in decoded:
                    owner = d.wordAt(before)
                    # (a likely branch that falls through has not run its delay slot)
                    if not self._callKeeps(before, leaf[1]) or (flowOf(owner) == FLOW_COND and isLikely(owner)):
                        return None
                if self._storesTo(word, leaf) if is_slot else writtenRegister(word) == leaf[1]:
                    written.append(address)
                else:
                    queue.append(address)
        values = set()
        for address in written[:_MAX_STORES]:
            values.add(self._writtenConstant(leaf, address))
            if strict:
                # as are the walks from the places that set it
                self._steps += self._written_steps
                if self._steps > _MAX_STEPS:
                    return None
        if strict and (None in values or len(written) > _MAX_STORES):
            return None
        values.discard(None)
        return values.pop() if len(values) == 1 else None

    def _callKeeps(self, call, register):
        """Whether the instruction at `call` is no call, or a direct one that leaves the
        caller-saved `register` alone, as a compiler that sees the callee may rely on: the
        callee, up to the next entry, neither writes it nor leaves that stretch."""
        word = self._d.wordAt(call)
        if flowOf(word) != FLOW_CALL:
            return flowOf(word) != FLOW_CALL_REG
        target = directTarget(word, call)
        keeps = self._state.callee_keeps
        if (target, register) not in keeps:
            end = self._d.fc_manager.nextEntryAfter(target)
            kept = False
            if end is not None and 0 < end - target <= _CALLEE_REACH * INSTRUCTION_SIZE:
                furthest = target
                for address in range(target, end, INSTRUCTION_SIZE):
                    if not self._staysAndKeeps(address, register, target, end):
                        break
                    word = self._d.wordAt(address)
                    flow = flowOf(word)
                    if flow in (FLOW_JUMP, FLOW_COND):
                        furthest = max(furthest, directTarget(word, address))
                    if address - INSTRUCTION_SIZE >= furthest and flowOf(
                        self._d.wordAt(address - INSTRUCTION_SIZE)
                    ) in (
                        FLOW_JUMP,
                        FLOW_RETURN,
                    ):
                        # the delay slot of the last way out: nothing runs on into the next entry
                        kept = True
                        break
            keeps[target, register] = kept
        return keeps[target, register]

    def _staysAndKeeps(self, address, register, low, high):
        word = self._d.wordAt(address)
        if word is None or word & 0xFC00003F == 0x0C or writtenRegister(word) in (register, -1):
            return False
        flow = flowOf(word)
        if flow in (FLOW_JUMP, FLOW_COND):
            return low <= directTarget(word, address) < high
        return flow in (0, FLOW_RETURN)

    def _settle(self, expr):
        """Replace the registers whose value does not depend on the path."""
        expr = _substitute(expr, ("r", 0), ("c", 0))
        if self._gp is not None:
            expr = _substitute(expr, ("r", REG_GP), ("c", self._gp))
        return expr

    def _walk(self, cursor, expr, guards, conditions, window):
        """(expression, bound or None) for `expr` as the instruction at `cursor` sees it, or
        None when this path only leads back to where the walk has been.

        `guards` are (index expression, bound) pairs of the bound checks passed so far;
        `conditions` are (register, wants nonzero) for branches passed whose test is not found yet.
        """
        state = self._state
        while True:
            window -= 1
            expr = self._settle(expr)
            leaves = _leaves(expr, set(), [self._nodes])
            if window < 0:
                raise _Unresolvable
            # a table index is left alone: a switch on a value the function keeps still has
            # its other cases in the code
            scaled = set()
            for operand in _scaledOperands(expr, []):
                _leaves(operand, scaled)
            for leaf in leaves:
                if leaf[1] in _KEPT[leaf[0]] and leaf not in scaled:
                    constant = self._keptConstant(leaf, cursor)
                    if constant is None and self._reaching:
                        if leaf not in self._reached:
                            self._reached[leaf] = self._reachingConstant(leaf, cursor)
                        constant = self._reached[leaf]
                    if constant is not None:
                        expr = _substitute(expr, leaf, ("c", constant))
                        leaves = _leaves(expr, set())
            for guard, bound in guards:
                indexed = _substitute(expr, guard, _INDEX)
                if indexed == expr and guard[0] == "and":
                    # the check is on the zero-extended value, the index the value itself
                    # where the compiler knows it to fit
                    indexed = _substitute(expr, guard[1], _INDEX)
                elif indexed == expr and guard[0] == "ld":
                    # checked as loaded by `lw`, indexed as loaded by `lwu`
                    indexed = _substitute(expr, (*guard[:3], not guard[3]), _INDEX)
                if indexed != expr or guard == _INDEX:
                    # the nearest check that bounds a part of the expression makes that part
                    # the index; how the index came about no longer matters
                    expr, guards = indexed, ((_INDEX, bound),)
                    leaves = _leaves(expr, set())
                    if not leaves:
                        return expr, bound
                    break
            if not leaves:
                return expr, None
            if self._open is not None:
                self._noteOpenTable(expr, leaves)
            key = (cursor, expr, guards)
            if key in self._visited:
                return None
            self._visited.add(key)
            sources = state.code_refs_to.get(cursor)
            predecessors = [source for source in sources if source in state.instruction_start_bytes] if sources else ()
            at_entry = cursor == state.start_addr and ("r", REG_T9) in leaves
            if not predecessors or at_entry:
                if not at_entry:
                    raise _Unresolvable
                # an abicalls function is entered with its own address in t9, also where it
                # calls itself or loops back to its first instruction
                expr = _substitute(expr, ("r", REG_T9), ("c", cursor))
                for guard, bound in guards:
                    indexed = _substitute(expr, guard, _INDEX)
                    if not _leaves(indexed, set()):
                        return indexed, bound
                if not _leaves(expr, set()):
                    return expr, None
                if self._open is not None:
                    self._noteOpenTable(expr, _leaves(expr, set()))
                raise _Unresolvable
            if len(predecessors) > 1 and self._reaching:
                # where ways meet, a register every one of them set to the same constant
                settled = expr
                for leaf in leaves:
                    if leaf[0] == "r" and leaf not in scaled and leaf[1] not in _KEPT["r"]:
                        if (leaf, cursor) not in self._reached:
                            self._reached[leaf, cursor] = (
                                self._reachingConstant(leaf, cursor, True) if self._goesOn() else None
                            )
                        constant = self._reached[leaf, cursor]
                        if constant is not None:
                            settled = _substitute(settled, leaf, ("c", constant))
                if settled != expr:
                    expr = settled
                    window += 1
                    continue
            if len(predecessors) > 1:
                results = set()
                for predecessor in predecessors:
                    try:
                        result = self._walk(*self._step(predecessor, cursor, expr, guards, conditions), window=window)
                    except _Dead:
                        continue
                    except _Unresolvable:
                        # a switch reads one table whichever way it is reached, so the ways
                        # that can be followed speak for the ones that cannot
                        if not self._any_path or self._steps > _MAX_STEPS:
                            raise
                        continue
                    if result is not None:
                        results.add(result)
                if len(results) != 1:
                    raise _Unresolvable
                return results.pop()
            cursor, expr, guards, conditions = self._step(predecessors[0], cursor, expr, guards, conditions)

    def _step(self, address, successor, expr, guards, conditions):
        """Take the walk back over the instruction at `address`, which ran before `successor`."""
        self._steps += 1
        if self._steps > _MAX_STEPS:
            raise _Unresolvable
        d = self._d
        state = self._state
        word = d.wordAt(address)
        if word is None:
            raise _Unresolvable
        before = address - INSTRUCTION_SIZE
        owner = d.wordAt(before) if before in state.instruction_start_bytes else None
        owner_flow = flowOf(owner) if owner is not None else 0
        if owner_flow in (FLOW_CALL, FLOW_CALL_REG) and not (
            owner_flow == FLOW_CALL and directTarget(owner, before) == address + INSTRUCTION_SIZE
        ):
            # `address` is a call's delay slot: the callee ran after it
            if before in state.dead_calls:
                # and did not come back: the code behind it is on no way to here
                raise _Dead
            for leaf in _leaves(expr, set()):
                kept = leaf[0] != "r" or leaf[1] in CALLEE_SAVED
                if not kept and not (self._callKeeps(before, leaf[1]) and self._goesOn()):
                    raise _Unresolvable
            guards = tuple(
                guard
                for guard in guards
                if all(leaf[0] != "r" or leaf[1] in CALLEE_SAVED for leaf in _leaves(guard[0], set()))
            )
            conditions = tuple(condition for condition in conditions if condition[0] in CALLEE_SAVED)
        if not (owner_flow == FLOW_COND and isLikely(owner) and successor == address + INSTRUCTION_SIZE):
            # (a likely branch that falls through has not run its delay slot)
            expr, guards, conditions = self._apply(word, address, expr, guards, conditions)
        if owner_flow == FLOW_COND:
            condition = self._branchCondition(owner, before, successor)
            if condition is not None:
                conditions = (*conditions, condition)
        return address, expr, guards, conditions

    @staticmethod
    def _branchCondition(word, address, successor):
        """(register, wants nonzero) that held on the way from a `beq`/`bne` against $zero at
        `address` to `successor`, or None for any other test."""
        opcode = word >> 26
        if opcode not in (0x04, 0x05, 0x14, 0x15):
            return None
        rs, rt = rs_field(word), rt_field(word)
        if rt and rs:
            return None
        register = rs or rt
        target = branchTarget(word, address)
        fallthrough = address + 2 * INSTRUCTION_SIZE
        if target == fallthrough:
            return None
        if successor == target:
            taken = True
        elif successor == fallthrough:
            taken = False
        else:
            return None
        is_bne = opcode in (0x05, 0x15)
        return register, taken == is_bne

    def _apply(self, word, address, expr, guards, conditions):
        """Substitute what the instruction at `address` writes into everything the walk carries."""
        opcode = word >> 26
        rs, rt = rs_field(word), rt_field(word)
        wide = self._d.pointer_size == 8
        written = writtenRegister(word)
        # $fp is one more callee-saved register where the function sets up no frame pointer
        frame = _FRAME if self._state.frame_pointer else (REG_SP,)
        value = None
        if opcode == _OP_LUI:
            value = ("c", _signExtend32((word & 0xFFFF) << 16) if wide else (word & 0xFFFF) << 16)
        elif opcode in (_OP_ADDIU, _OP_DADDIU):
            value = ("add", ("r", rs), ("c", signed16(word)))
            if wide and opcode == _OP_ADDIU:
                value = ("sx", value)
        elif opcode == _OP_ORI:
            value = ("or", ("r", rs), ("c", word & 0xFFFF))
        elif opcode == _OP_ANDI:
            value = ("and", ("r", rs), word & 0xFFFF)
        elif opcode == 0:
            funct = word & 0x3F
            if funct in (_FN_ADDU, _FN_DADDU):
                value = ("add", ("r", rs), ("r", rt))
                if wide and funct == _FN_ADDU:
                    value = ("sx", value)
            elif funct == _FN_OR:
                value = ("or", ("r", rs), ("r", rt))
            elif funct in (_FN_SLL, _FN_DSLL, _FN_DSLL32) and not rs:
                # dsll32 builds the upper half of a 64-bit absolute address
                value = ("shl", ("r", rt), ((word >> 6) & 0x1F) + (32 if funct == _FN_DSLL32 else 0))
                if wide and funct == _FN_SLL:
                    value = ("sx", value)
            elif funct == _FN_SRL and not rs and not word >> 6 & 0x1F and self._goesOn():
                # clang -O0 extracts a bit field at bit 0 with a shift by nothing
                value = ("sx", ("r", rt)) if wide else ("r", rt)
            elif funct == _FN_AND:
                # the mask in a register, loaded right in front (clang -O0)
                loaded = self._d.wordAt(address - INSTRUCTION_SIZE) or 0
                mask = rt_field(loaded)
                if (
                    loaded >> 16 in (0x2400 | mask, 0x3400 | mask)
                    and mask in (rs, rt)
                    and rs != rt
                    and not loaded & 0x8000
                    and tuple(self._state.code_refs_to.get(address, ())) == (address - INSTRUCTION_SIZE,)
                    and not flowOf(self._d.wordAt(address - 2 * INSTRUCTION_SIZE) or 0)
                    and self._goesOn()
                ):
                    value = ("and", ("r", rs if mask == rt else rt), loaded & 0xFFFF)
            elif funct == _FN_DSRL32 and not rs and not word >> 6 & 0x1F:
                # behind `dsll32 r, r, 0`: an index zero-extended
                value = ("and", ("shl", ("r", rt), -32), 0xFFFFFFFF)
        elif opcode == 0x1F and word & 0x7FF in (0x00, 0x01, 0x03):
            # ext / dextm / dext from bit 0: the low bits of rs, zero-extended
            width = rd_field(word) + (33 if word & 0x3F == 0x01 else 1)
            value = ("and", ("r", rs), (1 << width) - 1)
        elif opcode in _LOADS:
            size, signed = _LOADS[opcode]
            if rs in frame:
                value = ("s", rs, signed16(word))
            else:
                value = ("ld", ("add", ("r", rs), ("c", signed16(word))), size, signed)
        elif opcode in _STORES and rs in frame:
            source = ("r", rt)
            for kind in ("s", "a"):
                slot = (kind, rs, signed16(word))
                expr = _substitute(expr, slot, source)
                guards = tuple((_substitute(guard, slot, source), bound) for guard, bound in guards)
            return expr, guards, conditions
        if written == 0:
            return expr, guards, conditions

        if written < 0:
            # an encoding nobody modelled
            raise _Unresolvable
        if written in frame:
            # the frame moved under the slots the walk carries: by a constant they are found
            # again, the frame's opening included, but what the function keeps in a slot of
            # that number (see _keptConstant) is not theirs any more
            moved = signed16(word) if opcode in (_OP_ADDIU, _OP_DADDIU) and rs == written else None

            def rebased(carried):
                slots = [leaf for leaf in _leaves(carried, set()) if leaf[0] != "r" and leaf[1] == written]
                if moved is None:
                    return None if slots else carried
                for slot in sorted(slots, key=lambda slot: (slot[0] == "s", -slot[2] if moved > 0 else slot[2])):
                    carried = _substitute(carried, slot, ("a", written, slot[2] + moved))
                return carried

            expr = rebased(expr)
            if expr is None:
                raise _Unresolvable
            guards = tuple(
                (guard, bound) for guard, bound in ((rebased(guard), bound) for guard, bound in guards) if guard
            )
        target = ("r", written)
        # a branch passed on the way tested this register: is this the bound check?
        remaining = []
        found = []
        for register, wants_nonzero in conditions:
            if register != written:
                remaining.append((register, wants_nonzero))
                continue
            guard = self._boundCheck(word, address, wants_nonzero)
            if guard is not None:
                found.append(guard)
        conditions = tuple(remaining)
        if value is None:
            if target in _leaves(expr, set()):
                raise _Unresolvable
            guards = tuple(guard for guard in guards if target not in _leaves(guard[0], set()))
        else:
            expr = _substitute(expr, target, value)
            guards = tuple((_substitute(guard, target, value), bound) for guard, bound in guards)
            # a check on something that doubles with every step is no bound check
            guards = tuple(guard for guard in guards if _isSmall(guard[0]))
        # what a bound check compares is the register as it was before this instruction
        return expr, (*guards, *found), conditions

    def _boundCheck(self, word, address, wants_nonzero):
        """(index expression, bound) if the instruction is an unsigned compare that the path
        passed on its in-range side."""
        opcode = word >> 26
        rs, rt = rs_field(word), rt_field(word)
        if opcode == _OP_SLTIU:
            # rt = rs < imm
            bound = signed16(word)
            return (("r", rs), bound) if wants_nonzero and bound > 0 else None
        if opcode == 0 and word & 0x3F == _FN_SLTU:
            # rd = rs < rt, with the limit in whichever register a constant reached
            limit = self._limit(address, rt)
            if limit is not None:
                return (("r", rs), limit) if wants_nonzero else None
            limit = self._limit(address, rs)
            if limit is not None and not wants_nonzero:
                return ("r", rt), limit + 1
        return None

    def _limit(self, address, register):
        """The small constant `register` holds at `address`, from the lines right above it."""
        if not register:
            return None
        cursor = address
        for _ in range(8):
            cursor -= INSTRUCTION_SIZE
            if cursor not in self._state.instruction_start_bytes or self._state.code_refs_to.get(cursor + 4) != {
                cursor
            }:
                return None
            word = self._d.wordAt(cursor)
            if writtenRegister(word) != register:
                if writtenRegister(word) < 0 or flowOf(word):
                    return None
                continue
            if word >> 26 in (_OP_ADDIU, _OP_ORI) and not rs_field(word):
                value = signed16(word) if word >> 26 == _OP_ADDIU else word & 0xFFFF
                return value if 0 < value <= _MAX_ENTRIES else None
            return None
        return None
