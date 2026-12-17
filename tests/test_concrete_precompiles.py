# SPDX-License-Identifier: AGPL-3.0

import hashlib
import sys

import pytest

from dolmos import concrete_precompiles as cp


def word(n: int) -> bytes:
    return n.to_bytes(32, "big")


def test_ecrecover():
    data = bytes.fromhex(
        "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3"
        "000000000000000000000000000000000000000000000000000000000000001c"
        "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608"
        "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
    )
    signer = bytes.fromhex("7156526fbd7a3c72969b54f64e42c10fbb768c8a")
    assert cp.evaluate(1, data) == (True, signer.rjust(32, b"\0"))
    assert cp.cost(1, data) == 3000

    # v is neither 27 nor 28: the call succeeds and returns nothing
    assert cp.evaluate(1, data[:63] + b"\x1d" + data[64:]) == (True, b"")
    # a short input is padded with zeros
    assert cp.evaluate(1, data[:40]) == (True, b"")


def test_hashes_and_identity():
    assert cp.evaluate(2, b"abc") == (True, hashlib.sha256(b"abc").digest())
    assert cp.evaluate(4, b"abc") == (True, b"abc")
    assert len(cp.evaluate(3, b"abc")[1]) == 32
    assert (
        cp.evaluate(3, b"abc")[1]
        .hex()
        .endswith("8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
    )
    assert (cp.cost(2, b"a" * 33), cp.cost(3, b""), cp.cost(4, b"a")) == (84, 600, 18)


def test_modexp():
    data = word(1) * 3 + bytes([3, 5, 7])
    assert cp.evaluate(5, data) == (True, b"\x05")
    # the input is padded, and a zero modulus gives zero
    assert cp.evaluate(5, word(1) + word(1) + word(2)) == (True, b"\0\0")

    assert cp.cost(5, data) == 500
    assert cp.cost(5, data, eip7883=False) == 200
    # base and modulus of 64 bytes, exponent 2^255 on 32 bytes: 2 * 8^2 * 255
    big = word(64) + word(32) + word(64) + bytes(64) + b"\x80" + bytes(31) + bytes(64)
    assert cp.cost(5, big) == 2 * 8**2 * 255
    # an exponent of 40 bytes: 16 for each byte over 32, and the bits of the first 32
    long = word(1) + word(40) + word(1) + b"\x02" + b"\x01" + bytes(39) + b"\x07"
    assert cp.cost(5, long) == 16 * (16 * 8 + 248)

    # a length over 1024 bytes fails (EIP-7823)
    assert cp.evaluate(5, word(1025) + word(1) + word(1)) == (False, b"")


def test_blake2f():
    state = list(cp.BLAKE2B_IV)
    state[0] ^= 0x01010040
    data = (
        (12).to_bytes(4, "big")
        + b"".join(x.to_bytes(8, "little") for x in state)
        + b"abc".ljust(128, b"\0")
        + (3).to_bytes(8, "little")
        + bytes(8)
        + b"\x01"
    )
    assert cp.evaluate(9, data) == (True, hashlib.blake2b(b"abc").digest())
    assert cp.cost(9, data) == 12

    # another size, or a final flag that is not 0 or 1, fails
    assert cp.evaluate(9, data[:-1]) == (False, b"")
    assert cp.evaluate(9, data[:-1] + b"\x02") == (False, b"")
    # too many rounds to compute here
    assert cp.evaluate(9, b"\xff" * 4 + data[4:]) is None


def test_p256verify():
    # the input must be 160 bytes, and the key a point of the curve
    assert cp.evaluate(0x100, bytes(160)) == (True, b"")
    assert cp.evaluate(0x100, bytes(159)) == (True, b"")
    assert cp.cost(0x100, b"") == 6900

    # a signature made with the key 1, whose public key is the generator: with
    # k = 1, r is the x of the generator and s = h + r
    n, gx, gy = cp.P256[3], cp.P256[4], cp.P256[5]
    h = 0x1234
    r = gx % n
    s = (h + r) % n
    data = word(h) + word(r) + word(s) + word(gx) + word(gy)
    assert cp.evaluate(0x100, data) == (True, word(1))
    assert cp.evaluate(0x100, word(h + 1) + data[32:]) == (True, b"")


def test_alt_bn128():
    pytest.importorskip("py_ecc")
    g = word(1) + word(2)
    success, double = cp.evaluate(6, g + g)
    assert success
    assert double.hex().startswith(
        "030644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd3"
    )
    assert cp.evaluate(7, g + word(2)) == (True, double)
    # a short input is padded: the point at infinity
    assert cp.evaluate(6, b"") == (True, bytes(64))
    # a point that is not on the curve
    assert cp.evaluate(6, word(1) + word(1)) == (False, b"")

    # no pair: the product is one
    assert cp.evaluate(8, b"") == (True, word(1))
    assert cp.evaluate(8, bytes(191)) == (False, b"")
    assert cp.evaluate(8, bytes(192)) == (True, word(1))
    assert (cp.cost(6, b""), cp.cost(7, b""), cp.cost(8, bytes(384))) == (
        150,
        6000,
        113000,
    )


def test_point_evaluation():
    pytest.importorskip("py_ecc")
    # the zero polynomial: its commitment and its proofs are the point at infinity
    infinity = b"\xc0" + bytes(47)
    versioned_hash = b"\x01" + hashlib.sha256(infinity).digest()[1:]
    data = versioned_hash + word(5) + word(0) + infinity + infinity
    output = word(4096) + word(cp.BLS_MODULUS)
    assert cp.evaluate(0x0A, data) == (True, output)
    assert cp.cost(0x0A, data) == 50000

    # another value at the point, a wrong hash, a wrong size
    assert cp.evaluate(0x0A, versioned_hash + word(5) + word(1) + data[96:]) == (
        False,
        b"",
    )
    assert cp.evaluate(0x0A, bytes(32) + data[32:]) == (False, b"")
    assert cp.evaluate(0x0A, data + b"\0") == (False, b"")


def test_bls12_381():
    pytest.importorskip("py_ecc")
    from py_ecc.optimized_bls12_381 import G1, G2, double, normalize

    def g1(point) -> bytes:
        x, y = normalize(point)
        return int(x).to_bytes(64, "big") + int(y).to_bytes(64, "big")

    def g2(point) -> bytes:
        x, y = normalize(point)
        return b"".join(int(c).to_bytes(64, "big") for c in (*x.coeffs, *y.coeffs))

    assert cp.evaluate(0x0B, g1(G1) + g1(G1)) == (True, g1(double(G1)))
    assert cp.evaluate(0x0C, g1(G1) + word(2)) == (True, g1(double(G1)))
    assert cp.evaluate(0x0D, g2(G2) + g2(G2)) == (True, g2(double(G2)))
    assert cp.evaluate(0x0E, g2(G2) + word(2)) == (True, g2(double(G2)))
    # e(G1, G2) is not one; e(G1, G2) e(-G1, G2) is
    pair = g1(G1) + g2(G2)
    negated = g1((G1[0], -G1[1], G1[2])) + g2(G2)
    assert cp.evaluate(0x0F, pair) == (True, word(0))
    assert cp.evaluate(0x0F, pair + negated) == (True, word(1))
    assert len(cp.evaluate(0x10, bytes(64))[1]) == 128
    assert len(cp.evaluate(0x11, bytes(128))[1]) == 256

    # wrong sizes, a coordinate that is not on 48 bytes, a point not on the curve
    assert cp.evaluate(0x0B, bytes(255)) == (False, b"")
    assert cp.evaluate(0x0C, b"") == (False, b"")
    assert cp.evaluate(0x0B, b"\x01" + bytes(255)) == (False, b"")
    assert cp.evaluate(0x0B, g1(G1)[:127] + b"\0" + bytes(128)) == (False, b"")

    assert (cp.cost(0x0B, b""), cp.cost(0x0D, b"")) == (375, 600)
    assert (cp.cost(0x10, b""), cp.cost(0x11, b"")) == (5500, 23800)
    assert cp.cost(0x0C, bytes(160)) == 12000
    assert cp.cost(0x0C, bytes(320)) == 2 * 12000 * 949 // 1000
    assert cp.cost(0x0E, bytes(288)) == 22500
    assert cp.cost(0x0F, bytes(768)) == 37700 + 2 * 32600


@pytest.fixture
def without_py_ecc(monkeypatch):
    """py_ecc is not installed: importing it fails, as in the CI"""
    for name in list(sys.modules):
        if name == "py_ecc" or name.startswith("py_ecc."):
            monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "py_ecc", None)


@pytest.mark.parametrize(
    "address, size",
    [
        (0x08, 191),  # alt_bn128 pairing: whole pairs of 192 bytes
        (0x08, 193),
        (0x0B, 0),  # G1ADD: 256 bytes
        (0x0B, 255),
        (0x0C, 0),  # G1MSM: pairs of 160 bytes, at least one
        (0x0C, 161),
        (0x0D, 256),  # G2ADD: 512 bytes
        (0x0E, 289),  # G2MSM: pairs of 288 bytes
        (0x0F, 0),  # PAIRING_CHECK: pairs of 384 bytes, at least one
        (0x0F, 383),
        (0x10, 63),  # MAP_FP_TO_G1: 64 bytes
        (0x11, 64),  # MAP_FP2_TO_G2: 128 bytes
    ],
)
def test_wrong_length_fails_without_py_ecc(without_py_ecc, address, size):
    # the length alone makes the call fail: no curve is needed to know it
    assert cp.evaluate(address, bytes(size)) == (False, b"")


@pytest.mark.parametrize(
    "address, size",
    [(0x06, 0), (0x08, 0), (0x08, 192), (0x0B, 256), (0x0C, 160), (0x0F, 384)],
)
def test_valid_length_is_unknown_without_py_ecc(without_py_ecc, address, size):
    # the result needs the curves: the precompile stays symbolic
    assert cp.evaluate(address, bytes(size)) is None


def test_not_a_precompile():
    assert cp.cost(0x12, b"") is None
    assert cp.evaluate(0x12, b"") is None
