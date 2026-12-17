# SPDX-License-Identifier: AGPL-3.0

"""
The post-quantum signature verification precompiles of BSC (BEP-736), with
--chain-precompiles bsc-hooke: the concrete verdict, the symbolic model, and the end to
end tests of test/Bep736.t.sol on real signatures. The gas is tested in test_gas.py.
"""

import re
import sys
from pathlib import Path

import pytest
from eth_hash.auto import keccak
from z3 import ULE, BitVec, BitVecVal, Concat, Not, Solver, unsat

from dolmos import bep736
from dolmos.__main__ import _main
from dolmos.bep736 import INVALID, MLDSA65VERIFY, SLHDSASHA2128SVERIFY, VALID
from dolmos.bytevec import ByteVec

DATA = Path(__file__).parent / "regression" / "test" / "data" / "bep736"

# the message of the signatures of test/data/bep736 (see generate.py there)
MESSAGE = keccak(b"dolmos BEP-736")

FIXTURES = {
    MLDSA65VERIFY: ("mldsa65", "dilithium_py"),
    SLHDSASHA2128SVERIFY: ("slhdsa-sha2-128s", "slhdsa"),
}

VERIFIERS = pytest.mark.parametrize(
    "verifier", [MLDSA65VERIFY, SLHDSASHA2128SVERIFY], ids=lambda v: v.name
)


def signed_input(verifier) -> bytes:
    name, _ = FIXTURES[verifier]
    key = (DATA / f"{name}.pk").read_bytes()
    signature = (DATA / f"{name}.sig").read_bytes()
    return key + MESSAGE + signature


def flip(data: bytes, offset: int) -> bytes:
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1 :]


def test_sizes():
    # BEP-736, Input
    assert MLDSA65VERIFY.address == 0x71
    assert MLDSA65VERIFY.input_size == 5293
    assert SLHDSASHA2128SVERIFY.address == 0x72
    assert SLHDSASHA2128SVERIFY.input_size == 7920


def test_chain_precompiles():
    assert bep736.chain_precompiles("none") == {}
    assert bep736.chain_precompiles(None) == {}
    assert bep736.chain_precompiles("bsc-hooke") == {
        0x71: MLDSA65VERIFY,
        0x72: SLHDSASHA2128SVERIFY,
    }
    with pytest.raises(ValueError, match="bsc-hooke"):
        bep736.chain_precompiles("bsc")


#
# concrete input
#


@VERIFIERS
def test_valid_signature(verifier):
    pytest.importorskip(FIXTURES[verifier][1])
    data = signed_input(verifier)
    assert len(data) == verifier.input_size
    assert bep736.evaluate(verifier, data) == VALID


@VERIFIERS
def test_invalid_signature(verifier):
    pytest.importorskip(FIXTURES[verifier][1])
    data = signed_input(verifier)
    key_end = verifier.public_key_size
    # another key, another message, another signature
    for offset in (0, key_end - 1, key_end, key_end + 31, key_end + 32, len(data) - 1):
        assert bep736.evaluate(verifier, flip(data, offset)) == INVALID, offset
    assert bep736.evaluate(verifier, bytes(verifier.input_size)) == INVALID


def test_signature_for_the_other_precompile():
    pytest.importorskip("dilithium_py")
    pytest.importorskip("slhdsa")
    ml = signed_input(MLDSA65VERIFY)
    slh = signed_input(SLHDSASHA2128SVERIFY)
    assert bep736.evaluate(SLHDSASHA2128SVERIFY, ml) == INVALID
    assert bep736.evaluate(MLDSA65VERIFY, slh) == INVALID


@VERIFIERS
def test_wrong_length_is_invalid(verifier):
    # truncated inputs and trailing bytes are invalid (BEP-736), without verifying
    data = signed_input(verifier)
    for wrong in (b"", data[:-1], data + b"\0", data[: verifier.public_key_size]):
        assert bep736.evaluate(verifier, wrong) == INVALID


@pytest.fixture
def without_pq_packages(monkeypatch):
    """dilithium-py and slh-dsa are not installed: importing them fails"""
    for package in ("dilithium_py", "slhdsa"):
        for name in list(sys.modules):
            if name == package or name.startswith(f"{package}."):
                monkeypatch.setitem(sys.modules, name, None)
        monkeypatch.setitem(sys.modules, package, None)


@VERIFIERS
def test_unknown_without_packages(without_pq_packages, verifier):
    data = signed_input(verifier)
    # the verdict needs the package: it stays symbolic
    assert bep736.evaluate(verifier, data) is None
    # the length alone makes the input invalid
    assert bep736.evaluate(verifier, data[:-1]) == INVALID


#
# symbolic input
#


def word(ret: ByteVec):
    assert len(ret) == 32
    return ret.unwrap()


def valid(condition) -> bool:
    solver = Solver()
    solver.add(Not(condition))
    return solver.check() == unsat


@VERIFIERS
def test_symbolic_verdict_is_0_or_1(verifier):
    arg = ByteVec(BitVec("input", verifier.input_size * 8))
    verdict = word(bep736.symbolic(verifier, arg))
    assert valid(ULE(verdict, 1))
    # both verdicts are possible
    for value in (0, 1):
        solver = Solver()
        solver.add(verdict == value)
        assert solver.check() != unsat


@VERIFIERS
def test_symbolic_wrong_length_is_invalid(verifier):
    for size in (0, verifier.input_size - 1, verifier.input_size + 1):
        arg = ByteVec(BitVec("input", size * 8)) if size else ByteVec()
        assert bep736.symbolic(verifier, arg).unwrap() == INVALID


def test_symbolic_verdict_is_a_function_of_the_input():
    verifier = MLDSA65VERIFY
    key = BitVec("key", verifier.public_key_size * 8)
    signature = BitVec("signature", verifier.signature_size * 8)
    message = BitVec("message", 256)
    other = BitVec("other", 256)

    def verdict(message):
        return word(bep736.symbolic(verifier, ByteVec(Concat(key, message, signature))))

    # the same input, the same verdict
    assert valid(verdict(message) == verdict(message))
    # another message may get another verdict
    solver = Solver()
    solver.add(verdict(message) != verdict(other))
    assert solver.check() != unsat


def test_symbolic_input_with_concrete_parts():
    # a concrete public key and message, a symbolic signature
    verifier = SLHDSASHA2128SVERIFY
    signature = BitVec("signature", verifier.signature_size * 8)
    arg = ByteVec([bytes(32) + MESSAGE, signature])
    assert len(arg) == verifier.input_size
    verdict = word(bep736.symbolic(verifier, arg))
    assert valid(ULE(verdict, BitVecVal(1, 256)))
    assert re.search(r"f_slhdsasha2128sverify", verdict.sexpr())


#
# end to end: test/Bep736.t.sol, Bep736ConcreteTest
#


def test_concrete_signatures_end_to_end():
    pytest.importorskip("dilithium_py")
    pytest.importorskip("slhdsa")
    result = _main(
        [
            "--root",
            "tests/regression",
            "--contract",
            "Bep736ConcreteTest",
            "--function",
            "concrete_",
        ]
    )
    tests = {r.name: r.exitcode for rs in result.test_results.values() for r in rs}
    assert tests == {
        "concrete_mldsa65()": 0,
        "concrete_slhdsa()": 0,
        "concrete_PQAccount()": 0,
        "concrete_PQAccount_slhdsa()": 0,
    }
