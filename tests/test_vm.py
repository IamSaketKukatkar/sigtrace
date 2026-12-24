from __future__ import annotations

import base64
import hashlib

import pytest

from sigtrace.vm import VMError, disassemble, emulate, load_program

PROG = {
    "opcodes": {"PUSH": 1, "PUSH_INPUT": 2, "CONCAT": 3, "SHA256": 10, "HEX": 11, "HALT": 99},
    "code": [[2, "a"], [1, "-"], [3], [2, "b"], [3], [10], [11], [99]],
}


def test_disassemble_lists_opcodes():
    text = disassemble(load_program(PROG))
    assert "PUSH_INPUT" in text and "SHA256" in text


def test_emulate_matches_reference():
    prog = load_program(PROG)
    out = emulate(prog, {"a": "x", "b": "y"})
    expected = hashlib.sha256(b"x-y").hexdigest().encode()
    assert out == expected


def test_b64_opcode():
    prog = load_program({"opcodes": {"PUSH": 1, "B64": 20, "HALT": 99}, "code": [[1, "hi"], [20], [99]]})
    assert emulate(prog, {}) == base64.b64encode(b"hi")


def test_xor_opcode():
    prog = load_program(
        {
            "opcodes": {"PUSH": 1, "XOR": 30, "HEX": 11, "HALT": 99},
            "code": [[1, "AAAA"], [1, "\x01"], [30], [11], [99]],
        }
    )
    out = emulate(prog, {})
    assert out == bytes(c ^ 1 for c in b"AAAA").hex().encode()


def test_bad_program_rejected():
    with pytest.raises(VMError):
        load_program({"opcodes": {"NOPE": 1}, "code": [[1]]})
    with pytest.raises(VMError):
        load_program({"opcodes": {}, "code": "not a list"})


def test_stack_underflow():
    with pytest.raises(VMError):
        emulate(load_program({"opcodes": {"CONCAT": 3, "HALT": 99}, "code": [[3], [99]]}), {})


def test_missing_input():
    with pytest.raises(VMError):
        emulate(load_program(PROG), {"a": "x"})


def test_step_limit():
    prog = load_program({"opcodes": {"PUSH": 1}, "code": [[1, "x"]] * 10})
    with pytest.raises(VMError):
        emulate(prog, {}, max_steps=3)


def test_modulo_by_zero():
    prog = load_program({"opcodes": {"PUSH": 1, "MOD": 40, "HALT": 99}, "code": [[1, 5], [1, 0], [40], [99]]})
    with pytest.raises(VMError):
        emulate(prog, {})
