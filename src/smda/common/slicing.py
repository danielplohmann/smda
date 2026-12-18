"""Resolve switch dispatches from what the instructions compute: the architecture-neutral part.

A backend's evaluator walks back from an indirect jump, substituting each register's definition
into an expression for the branch target, until only constants and the index the bound check
tests are left. The table is then read entry by entry for the indices the bound allows. Nothing
is guessed: no bound, a write the backend does not model, or a target that is not code, and the
dispatch stays unresolved.

Expressions are small tuples:
    ("c", value)                     a constant
    ("r", register)                  a register's value at the current point of the walk
    ("m", base, displacement, size)  a stack slot's value (a spilled local)
    ("i",)                           the switch index, as the bound check saw it
    ("add", a, b), ("mul", a, k)     arithmetic
    ("and", a, mask)                 a zero extension or mask
    ("shr", a, k)                    a logical shift right
    ("sx", a, bits)                  the low `bits` of a, sign extended
    ("ld", address, size, signed)    a load from the image
"""

import logging
from bisect import bisect_left
from math import inf
from operator import itemgetter
from typing import Literal

LOGGER = logging.getLogger(__name__)

INDEX = ("i",)
_LEAF_KINDS = frozenset(("c", "r", "m", "i"))


class Unresolvable(Exception):
    pass


def mentions(expr, leaf):
    if expr == leaf:
        return True
    if expr[0] not in _LEAF_KINDS:
        for part in expr[1:]:
            if isinstance(part, tuple) and mentions(part, leaf):
                return True
    return False


def substitute(expr, leaf, value):
    if expr == leaf:
        return value
    if expr[0] in _LEAF_KINDS:
        return expr
    parts = [expr[0]]
    for part in expr[1:]:
        parts.append(substitute(part, leaf, value) if isinstance(part, tuple) else part)
    return tuple(parts)


def leaves(expr, kinds, found):
    """The leaves of `expr` of a kind in `kinds`, added to `found`."""
    if expr[0] in kinds:
        found.add(expr)
    elif expr[0] not in _LEAF_KINDS:
        for part in expr[1:]:
            if isinstance(part, tuple):
                leaves(part, kinds, found)
    return found


def size(expr):
    count = 1
    if expr[0] not in _LEAF_KINDS:
        for part in expr[1:]:
            if isinstance(part, tuple):
                count += size(part)
    return count


def reaches(state, source, address, limit, seen=None):
    """Whether control gets from `source` to `address` over the code decoded so far; None if
    more than `limit` instructions lie on the ways out of `source`. A set given as `seen`
    is filled with the instructions looked at."""
    code_refs_from = state.code_refs_from
    if seen is None:
        seen = set()
    seen.add(source)
    pending = [source]
    while pending:
        for destination in code_refs_from.get(pending.pop(), ()):
            if destination == address:
                return True
            if destination not in seen:
                seen.add(destination)
                pending.append(destination)
        if len(seen) > limit:
            return None
    return False


def frameFloor(instructions, frame_pointers=()):
    """The lowest sp offset the function takes the address of: what is stored through such an
    address may be any slot from there up, so only the slots below it can be followed. inf with
    no address taken, -inf where the offset is not plain to see, sp is lowered after an address
    was taken, or something stores below its base. Setting a register of `frame_pointers` from
    sp is the prologue's business and does not count."""
    floor = inf
    below = False
    for _address, _size, mnemonic, op_str, *_rest in instructions:
        if mnemonic.startswith("st") and "#-" in op_str and "[sp" not in op_str:
            below = True
        if "sp" not in op_str and not any(pointer in op_str for pointer in frame_pointers):
            continue
        parts = op_str.replace("wsp", "sp").split(", ")
        if parts[0].rstrip("!") == "sp" or "sp, #-" in op_str and "]!" in op_str:
            if floor != inf and (mnemonic.startswith("sub") or "]!" in op_str):
                return -inf
            continue
        if not mnemonic.startswith(("add", "sub", "mov")):
            continue
        if parts[0] in frame_pointers and parts[1:2] == ["sp"]:
            continue
        if not any(part == "sp" or part in frame_pointers for part in parts[1:]):
            continue
        if mnemonic.startswith("sub") or parts[1] != "sp" or len(parts) > 3:
            return -inf
        if len(parts) == 2:
            floor = 0
            continue
        try:
            floor = min(floor, int(parts[2].removeprefix("#"), 0))
        except ValueError:
            return -inf
    return -inf if below and floor != inf else floor


def free(expr):
    return bool(leaves(expr, ("r",), set()) or leaves(expr, ("m",), set()))


def indexedLoad(expr):
    """Whether a load in `expr` reads at an address that moves with the index: a table."""
    if expr[0] == "ld":
        return mentions(expr[1], INDEX) or indexedLoad(expr[1])
    if expr[0] in _LEAF_KINDS:
        return False
    return any(isinstance(part, tuple) and indexedLoad(part) for part in expr[1:])


def path(state, address, limit):
    """Up to `limit` (address, size, mnemonic, op_str) on the way into `address`, oldest first, and the
    positions of the conditional jumps the way takes the branch of. Where several ways merge,
    the fall-through one is followed; with none, the walk stops."""
    state.backtrackInstructions(address, 0)
    instructions = state.instructions
    code_refs_to = state.code_refs_to
    found = []
    taken = []
    current = address
    while len(found) < limit:
        sources = code_refs_to.get(current)
        if not sources:
            break
        chosen = None
        for source in sources:
            position = bisect_left(instructions, source, key=itemgetter(0))
            if position == len(instructions) or instructions[position][0] != source:
                continue
            instruction = instructions[position]
            if source + instruction[1] == current:
                chosen = (instruction, False)
                break
            if len(sources) == 1:
                chosen = (instruction, True)
        if chosen is None:
            break
        found.append(chosen[0][:4])
        taken.append(chosen[1])
        current = chosen[0][0]
    found.reverse()
    count = len(found)
    return found, {count - 1 - position for position, jumped in enumerate(taken) if jumped}


class SliceEvaluator:
    """The walk and the table read. A backend supplies the instruction semantics:

    _decode(address, size, mnemonic)  the detailed instruction, or None
    _mayBound(way, jump)         cheap test whether a path can hold a bound at all
    _boundCheck(path, taken, dispatch)  (position, key, entries) of the last compare bounding an
                                 index; `dispatch` unset for a path cut short of the dispatch
    _dispatch(jump)              the expression of the jump's target
    _accept(expr)                refuses a resolved expression that is no table (optional)
    _step(insn, expr)            `expr` in terms of the state in front of `insn`
    _writers(state, leaf)        the (address, size) of every instruction of the function that
                                 writes a register or slot the function keeps a value in
    _branches(mnemonic, op_str)  whether the instruction may leave the way: a conditional branch
    _tests(mnemonic, op_str, key)  whether the instruction tests the register of leaf `key`
    _defines(mnemonic, op_str, key)  whether it gives that register a new value
    """

    MAX_ENTRIES = 4096
    # a value that feeds itself (`add x0, x0, x0`) doubles the expression at every step
    MAX_SIZE = 64
    WINDOW = 40
    FAR_WINDOW = 160
    REACH = 4096
    #: byte order of what a load reads from the image
    BYTEORDER: Literal["little", "big"] = "little"

    def __init__(self, disassembler, bitness):
        self._disassembler = disassembler
        self._disassembly = disassembler.disassembly
        self._bitness = bitness
        self._mask = (1 << bitness) - 1
        self._reads = []
        self._entries = 0
        # set once a mask, not a compare, bounds the index: the table may end before the mask does
        self._masked = False
        self._keeping = False
        self._bounded = False
        self._ahead = ()
        # the instruction in front of the one being stepped over, None at the start of the way
        self._behind = None

    def _read(self, address, size):
        raw = self._disassembly.getBytes(address, size) if self._disassembly.isAddrWithinMemoryImage(address) else None
        if not raw or len(raw) != size:
            raise Unresolvable("read")
        return raw

    def _maskBound(self, expr, leaf, entries):
        """The index in place of `leaf`, if a mask to `entries` values may bound this dispatch."""
        if self._keeping or self._bounded or mentions(expr, INDEX) or not 1 < entries <= self.MAX_ENTRIES:
            return None
        if any(self._branches(instruction[2], instruction[3]) for instruction in self._ahead):
            # the branch may be on the real bound, tighter than the mask
            return None
        if not indexedLoad(substitute(expr, leaf, INDEX)):
            return None
        self._entries = entries
        self._masked = True
        return INDEX

    def _evaluate(self, expr, index):
        kind = expr[0]
        if kind == "c":
            return expr[1]
        if kind == "i":
            return index
        if kind == "add":
            return self._evaluate(expr[1], index) + self._evaluate(expr[2], index)
        if kind == "mul":
            return self._evaluate(expr[1], index) * expr[2]
        if kind == "and":
            return self._evaluate(expr[1], index) & expr[2]
        if kind == "shr":
            return (self._evaluate(expr[1], index) & self._mask) >> expr[2]
        if kind == "sx":
            sign = 1 << (expr[2] - 1)
            return ((self._evaluate(expr[1], index) & (2 * sign - 1)) ^ sign) - sign
        if kind == "ld":
            address = self._evaluate(expr[1], index) & self._mask
            raw = self._read(address, expr[2])
            self._reads.append((address, expr[2]))
            return int.from_bytes(raw, self.BYTEORDER, signed=expr[3])
        raise Unresolvable(kind)

    def resolve(self, jump_instruction, state, is_code_pointer, ends_masked_table=None):
        """The targets of a bounded table dispatch, with the table reads behind them.

        `ends_masked_table(target, read_address)` says where a table bounded by a mask alone
        stops short of the mask; a table a compare bounds is read whole or not at all."""
        address, size = jump_instruction[0], jump_instruction[1]
        way, taken = path(state, address, self.WINDOW)
        # the index a table needs comes from a bound; most indirect jumps have none
        if not self._mayBound(way, jump_instruction):
            return [], []
        jump = self._decode(address, size, jump_instruction[2])
        if jump is None:
            return [], []
        try:
            expr = self._dispatch(jump)
            bound = self._boundCheck(way, taken)
            if bound is not None:
                bound = self._onlyBound(way, taken, bound)
            position, key, self._entries = bound if bound is not None else (None, None, 0)
            self._bounded = bound is not None
            self._masked = False
            current = len(way)
            extended = len(way) < self.WINDOW
            while free(expr):
                if current == 0:
                    if extended:
                        break
                    # what the table is read against (a GOT, a base spilled to the frame) can be
                    # set up further back than the dispatch's own block
                    extended = True
                    farther = path(state, way[0][0], self.FAR_WINDOW)[0]
                    if not farther:
                        break
                    way = farther + way
                    if position is not None:
                        position += len(farther)
                    current = len(farther)
                current -= 1
                if current == position and not self._masked:
                    expr, current = self._bind(way, current, key, expr)
                    continue
                insn = self._decode(*way[current][:3])
                if insn is None:
                    raise Unresolvable("decode")
                self._ahead = way[current + 1 :]
                self._behind = way[current - 1] if current else None
                expr = self._advance(insn, expr)
            if free(expr):
                expr = self._keep(state, address, expr)
            if not self._entries or not mentions(expr, INDEX):
                # one target computed outright is as often a tail call as a local branch, and a
                # load without an index is a pointer, not a table
                raise Unresolvable("no table")
            self._accept(expr)
            targets = []
            self._reads = []
            # a table ends where the first of its own cases begins: the bound a compare gives
            # can lie past that, where the default was proven unreachable
            start = None
            limit = inf
            for index in range(self._entries):
                seen = len(self._reads)
                try:
                    target = self._target(self._evaluate(expr, index) & self._mask)
                    if not target or not is_code_pointer(target):
                        raise Unresolvable(f"entry {index} 0x{target:x} not code")
                except Unresolvable:
                    past = len(self._reads) > seen and self._reads[-1][0] >= limit
                    if not past and not (self._masked and index):
                        raise
                    del self._reads[seen:]
                    break
                if len(self._reads) > seen:
                    # the entry is the last read of an index: a base loaded from a literal pool or the
                    # GOT comes first
                    entry = self._reads[-1][0]
                    if entry >= limit or (
                        self._masked and ends_masked_table is not None and ends_masked_table(target, entry)
                    ):
                        del self._reads[seen:]
                        break
                    if start is None:
                        start = entry
                    if target > start:
                        limit = min(limit, target)
                targets.append(target)
            return sorted(set(targets)), self._reads
        except Unresolvable as reason:
            LOGGER.debug("slice at 0x%x unresolved: %s", address, reason)
            return [], []

    def constant(self, state, address, leaf):
        """(value, address of the last load behind it or None) of a register or slot in front of
        the instruction at `address`, where the walk back gets it down to constants and loads
        from the image; None otherwise."""
        way = path(state, address, self.WINDOW)[0]
        self._bounded = self._masked = False
        self._entries = 0
        expr = leaf
        try:
            for position in range(len(way) - 1, -1, -1):
                if not free(expr):
                    break
                insn = self._decode(*way[position][:3])
                if insn is None:
                    raise Unresolvable("decode")
                self._ahead = way[position + 1 :]
                self._behind = way[position - 1] if position else None
                expr = self._advance(insn, expr)
            if free(expr):
                expr = self._keep(state, address, expr)
            if mentions(expr, INDEX):
                raise Unresolvable("indexed")
            self._reads = []
            return self._evaluate(expr, 0) & self._mask, self._reads[-1][0] if self._reads else None
        except Unresolvable as reason:
            LOGGER.debug("constant at 0x%x unresolved: %s", address, reason)
            return None

    def _advance(self, insn, expr):
        stepped = self._step(insn, expr)
        if stepped is not expr and size(stepped) > self.MAX_SIZE:
            raise Unresolvable("expression grows")
        return stepped

    def _accept(self, expr):
        """Raises Unresolvable if the resolved expression is no table of this backend's."""

    @staticmethod
    def _target(value):
        """The address a table entry's value branches to."""
        return value

    def _writers(self, state, leaf):
        raise Unresolvable(f"unresolved {leaf}")

    def _reaches(self, state, source, address):
        return reaches(state, source, address, self.REACH)

    def _bind(self, way, position, key, expr):
        """`expr` with the value the compare at way[position] bounds in `key` made the index,
        and the position the walk goes on from."""
        if not mentions(expr, key):
            raise Unresolvable("index not the bounded value")
        return substitute(expr, key, INDEX), position

    def _onlyBound(self, way, taken, bound):
        """`bound`, made sure nothing bounds the index tighter than what was understood: no
        branch behind it, and no other test of the register while it holds this value, save
        further bound checks of the same kind, the tightest of which counts, and checks that
        only keep the index above some value."""
        at, tested, entries = bound
        known = {}
        while bound is not None:
            if bound[1] == tested:
                known[bound[0]] = bound[2]
            bound = self._boundCheck(way[: bound[0]], taken, False)
        for number in range(len(way) - 1, -1, -1):
            if number in known:
                entries = min(entries, known[number])
            elif number - 1 not in known and not any(
                self._boundsBelow(way, n, taken, tested) for n in (number, number - 1)
            ):
                _address, _size, mnemonic, op_str = way[number]
                if self._tests(mnemonic, op_str, tested) or (number > at and self._branches(mnemonic, op_str)):
                    raise Unresolvable("bound not the only test")
                if number < at and self._defines(mnemonic, op_str, tested):
                    break
        return at, tested, entries

    @staticmethod
    def _boundsBelow(way, number, taken, key):
        """Whether way[number] and the branch behind it only keep the register above a value."""
        return False

    @staticmethod
    def _branches(mnemonic, op_str):
        raise NotImplementedError

    @staticmethod
    def _tests(mnemonic, op_str, key):
        raise NotImplementedError

    @staticmethod
    def _defines(mnemonic, op_str, key):
        raise NotImplementedError

    def _keep(self, state, address, expr):
        """`expr` with what the walk could not reach replaced by the value the function keeps
        there: a table base set once in the prologue, in a callee-saved register or a frame
        slot, and used by dispatches far from it. Every write to the place has to lie on the
        one straight way that gives the value, and that way has to lead to the dispatch."""
        self._keeping = True
        try:
            for leaf in leaves(expr, ("r",), set()) | leaves(expr, ("m",), set()):
                # a write that never gets to the dispatch (an epilogue's reload) does not count
                writers = [
                    writer
                    for writer in self._writers(state, leaf)
                    if self._reaches(state, writer[0], address) is not False
                ]
                if not writers:
                    raise Unresolvable(f"unresolved {leaf}")
                pending = {writer[0] for writer in writers}
                last = max(writers)
                value = leaf
                for instruction in reversed(path(state, last[0] + last[1], self.FAR_WINDOW)[0]):
                    insn = self._decode(*instruction[:3])
                    if insn is None:
                        break
                    value = self._advance(insn, value)
                    pending.discard(instruction[0])
                    if not free(value):
                        break
                if pending or free(value):
                    raise Unresolvable(f"unresolved {leaf}")
                expr = substitute(expr, leaf, value)
        finally:
            self._keeping = False
        return expr
