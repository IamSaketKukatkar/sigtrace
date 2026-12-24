"""A tiny stack-machine disassembler and emulator.

Many obfuscated client-side signers are small virtual machines: a table of
opcodes and an array of bytecode. This module reads a JSON description of such
a machine and either lists it in a readable form (:func:`disassemble`) or runs
it (:func:`emulate`). It is deliberately small and fully bounded: a step limit
and a stack-size limit stop runaway or hostile programs. It never evaluates
Python; opcodes are a fixed, closed set.

Program format (JSON)::

    {
      "opcodes": {"PUSH": 1, "PUSH_INPUT": 2, "CONCAT": 3, ...},
      "code": [[1, "salt"], [2, "path"], [3], [10], [12]]
    }

Each code item is ``[opcode_number]`` or ``[opcode_number, argument]``.
Stack values are ``bytes`` or ``int``.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

MAX_STEPS = 100_000
MAX_STACK = 1024
MAX_VALUE_BYTES = 1 << 20  # 1 MiB per stack value


class VMError(Exception):
    """Raised for a malformed program or a runtime fault."""


# Canonical opcode names and their stack effect, for documentation and the
# disassembler. The numeric mapping comes from the program's "opcodes" table.
OPS = {
    "PUSH": "push an immediate (string->bytes, or int)",
    "PUSH_INPUT": "push an input value by name (as bytes)",
    "CONCAT": "pop b, a; push a+b (bytes)",
    "LEN": "pop a; push len(a) (int)",
    "SHA256": "pop a; push sha256(a) raw bytes",
    "MD5": "pop a; push md5(a) raw bytes",
    "HEX": "pop a; push lowercase hex of a (bytes)",
    "B64": "pop a; push base64 of a (bytes)",
    "XOR": "pop key, a; push a XOR repeating key (bytes)",
    "SLICE": "pop a; push a[arg0:arg1] (bytes)",
    "ADD": "pop b, a; push a+b (int)",
    "MUL": "pop b, a; push a*b (int)",
    "MOD": "pop b, a; push a%b (int)",
    "DUP": "duplicate top",
    "SWAP": "swap top two",
    "HALT": "stop; top of stack is the result",
}


@dataclass
class Program:
    opcodes: dict[str, int]
    code: list[list]

    @property
    def num_to_name(self) -> dict[int, str]:
        return {v: k for k, v in self.opcodes.items()}


def load_program(data: dict) -> Program:
    if not isinstance(data, dict):
        raise VMError("program must be a JSON object")
    opcodes = data.get("opcodes")
    code = data.get("code")
    if not isinstance(opcodes, dict) or not all(isinstance(v, int) for v in opcodes.values()):
        raise VMError("'opcodes' must map names to integers")
    if not isinstance(code, list):
        raise VMError("'code' must be an array")
    for item in code:
        if not isinstance(item, list) or not item:
            raise VMError(f"bad code item: {item!r}")
        if not isinstance(item[0], int):
            raise VMError(f"opcode must be an integer: {item!r}")
    unknown = set(opcodes) - set(OPS)
    if unknown:
        raise VMError(f"unknown opcode name(s): {', '.join(sorted(unknown))}")
    return Program(opcodes=opcodes, code=[list(i) for i in code])


def disassemble(program: Program) -> str:
    """Return a human-readable listing of the bytecode."""
    num_to_name = program.num_to_name
    lines = []
    for i, item in enumerate(program.code):
        name = num_to_name.get(item[0], f"OP_{item[0]}")
        args = " ".join(repr(a) for a in item[1:])
        comment = OPS.get(name, "unknown opcode")
        lines.append(f"{i:3d}: {name:<12} {args:<20} ; {comment}")
    return "\n".join(lines)


def _as_bytes(v: object) -> bytes:
    if isinstance(v, bytes):
        return v
    if isinstance(v, int):
        return str(v).encode()
    if isinstance(v, str):
        return v.encode()
    raise VMError(f"cannot use {type(v).__name__} as bytes")


def emulate(program: Program, inputs: dict[str, str], *, max_steps: int = MAX_STEPS) -> bytes | int:
    """Run the program and return the top-of-stack result."""
    name_of = program.num_to_name
    stack: list[object] = []

    def push(v: object) -> None:
        if len(stack) >= MAX_STACK:
            raise VMError("stack overflow")
        if isinstance(v, (bytes, str)) and len(v) > MAX_VALUE_BYTES:
            raise VMError("value too large")
        stack.append(v)

    def pop() -> object:
        if not stack:
            raise VMError("stack underflow")
        return stack.pop()

    for steps, item in enumerate(program.code, start=1):
        if steps > max_steps:
            raise VMError("step limit exceeded")
        op = name_of.get(item[0])
        if op is None:
            raise VMError(f"unknown opcode number {item[0]}")
        arg = item[1] if len(item) > 1 else None
        if op == "PUSH":
            push(arg.encode() if isinstance(arg, str) else arg)
        elif op == "PUSH_INPUT":
            if arg not in inputs:
                raise VMError(f"missing input {arg!r}")
            push(inputs[arg].encode())
        elif op == "CONCAT":
            b, a = pop(), pop()
            push(_as_bytes(a) + _as_bytes(b))
        elif op == "LEN":
            push(len(_as_bytes(pop())))
        elif op == "SHA256":
            push(hashlib.sha256(_as_bytes(pop())).digest())
        elif op == "MD5":
            # MD5 is a construction primitive a signer may use, not a security
            # control here, so weak-hash warnings do not apply.
            push(hashlib.md5(_as_bytes(pop()), usedforsecurity=False).digest())  # noqa: S324
        elif op == "HEX":
            push(_as_bytes(pop()).hex().encode())
        elif op == "B64":
            push(base64.b64encode(_as_bytes(pop())))
        elif op == "XOR":
            key, a = _as_bytes(pop()), _as_bytes(pop())
            if not key:
                raise VMError("empty XOR key")
            push(bytes(c ^ key[i % len(key)] for i, c in enumerate(a)))
        elif op == "SLICE":
            a = _as_bytes(pop())
            lo = item[1] if len(item) > 1 else 0
            hi = item[2] if len(item) > 2 else len(a)
            push(a[lo:hi])
        elif op == "ADD":
            b, a = pop(), pop()
            push(int(a) + int(b))
        elif op == "MUL":
            b, a = pop(), pop()
            push(int(a) * int(b))
        elif op == "MOD":
            b, a = pop(), pop()
            if int(b) == 0:
                raise VMError("modulo by zero")
            push(int(a) % int(b))
        elif op == "DUP":
            v = pop()
            push(v)
            push(v)
        elif op == "SWAP":
            b, a = pop(), pop()
            push(b)
            push(a)
        elif op == "HALT":
            break
        else:  # pragma: no cover - guarded by load_program
            raise VMError(f"unimplemented opcode {op}")

    if not stack:
        raise VMError("program ended with empty stack")
    return stack[-1]  # type: ignore[return-value]
