"""Delphi exception frames: the handler stub and what the runtime returns into stay in the routine."""

import struct

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000
CODE = 0x1000
ROUTINE = BASE + CODE
RUNTIME = BASE + 0x1100  # HandleAnyException / HandleFinally stand-in
HELPER = BASE + 0x1180  # something the try and except bodies call


def rel32(at, size, target):
    return struct.pack("<i", target - (at + size))


class Asm:
    def __init__(self, start):
        self.start = start
        self.code = bytearray()
        self.labels = {}
        self.fixups = []

    @property
    def here(self):
        return self.start + len(self.code)

    def emit(self, hex_bytes):
        self.code += bytes.fromhex(hex_bytes)

    def label(self, name):
        self.labels[name] = self.here

    def push_label(self, name):
        self.code += b"\x68"
        self.fixups.append(("abs", len(self.code), name))
        self.code += b"\x00" * 4

    def call(self, target):
        self.code += b"\xe8" + rel32(self.here, 5, target)

    def jmp(self, target):
        self.code += b"\xe9" + rel32(self.here, 5, target)

    def jmp_label(self, name):
        self.code += b"\xe9"
        self.fixups.append(("rel", len(self.code), name))
        self.code += b"\x00" * 4

    def finish(self):
        for kind, offset, name in self.fixups:
            target = self.labels[name]
            value = target if kind == "abs" else target - (self.start + offset + 4)
            struct.pack_into("<i" if kind == "rel" else "<I", self.code, offset, value)
        return bytes(self.code)


def frame_prologue(asm):
    asm.emit("55 8bec 33c0 55")
    asm.push_label("handler")
    asm.emit("64ff30 648920")


def frame_unlink(asm):
    asm.emit("33c0 5a 59 59 648910")


def try_except():
    asm = Asm(ROUTINE)
    frame_prologue(asm)
    asm.call(HELPER)
    frame_unlink(asm)
    asm.jmp_label("after")
    asm.label("handler")
    asm.jmp(RUNTIME)
    asm.label("except_body")
    asm.call(HELPER)
    asm.call(HELPER)
    asm.label("after")
    asm.emit("5d c3")
    return asm.finish(), asm.labels


def try_finally():
    asm = Asm(ROUTINE)
    frame_prologue(asm)
    asm.call(HELPER)
    frame_unlink(asm)
    asm.push_label("after")
    asm.label("finally_code")
    asm.call(HELPER)
    asm.emit("c3")
    asm.label("handler")
    asm.jmp(RUNTIME)
    asm.emit("eb")
    asm.code += struct.pack("<b", asm.labels["finally_code"] - (asm.here + 1))
    asm.label("after")
    asm.emit("5d c3")
    return asm.finish(), asm.labels


def analyze(routine):
    data = bytearray(0x2000)
    data[:2] = b"MZ"
    data[CODE : CODE + len(routine)] = routine
    # the runtime routine and the helper: a frame of their own, so they open like functions
    data[0x1100:0x1104] = bytes.fromhex("558bec5d")
    data[0x1104] = 0xC3
    data[0x1180:0x1184] = bytes.fromhex("558bec5d")
    data[0x1184] = 0xC3
    config = SmdaConfig()
    config.USE_ALIGNMENT = False
    return Disassembler(config).disassembleBuffer(
        bytes(data), BASE, bitness=32, code_areas=[(BASE + CODE, BASE + 0x1200)]
    )


def owned(report, start):
    function = report.getFunction(start)
    assert function is not None
    return {ins.offset for block in function.getBlocks() for ins in block.getInstructions()}


def test_except_handler_stub_and_body_belong_to_the_routine():
    routine, labels = try_except()
    report = analyze(routine)
    instructions = owned(report, ROUTINE)
    assert labels["handler"] in instructions
    assert labels["except_body"] in instructions
    assert report.getFunction(labels["handler"]) is None
    assert report.getFunction(labels["except_body"]) is None
    # the stub's jump goes to the runtime, which stays a function of its own
    assert RUNTIME not in instructions
    assert report.getFunction(RUNTIME) is not None


def test_finally_continuation_behind_the_stub_belongs_to_the_routine():
    routine, labels = try_finally()
    report = analyze(routine)
    instructions = owned(report, ROUTINE)
    assert labels["handler"] in instructions
    assert labels["after"] in instructions
    assert report.getFunction(labels["after"]) is None
    assert report.getFunction(RUNTIME) is not None


def test_a_pushed_address_without_the_frame_link_is_no_handler():
    routine, labels = try_except()
    # break `push dword ptr fs:[eax]`: the pushed address is then only an argument
    patched = bytearray(routine)
    link = patched.index(bytes.fromhex("64ff30"))
    patched[link : link + 3] = bytes.fromhex("909090")
    report = analyze(bytes(patched))
    assert labels["handler"] not in owned(report, ROUTINE)
