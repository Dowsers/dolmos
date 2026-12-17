# SPDX-License-Identifier: AGPL-3.0

"""
The precompiles on concrete inputs: what they cost, and what they return.

`cost` gives the gas of a call, and `evaluate` its result, for the precompiles of
Osaka and Amsterdam (0x01 to 0x11, and P256VERIFY at 0x100). They are used when the
input of a call is concrete: the cost always, the result with --concrete-precompiles,
in place of the uninterpreted functions that stand for a precompile otherwise.

The pairing curves need the py_ecc package, which is optional: without it, `evaluate`
returns None for them, and the precompile stays symbolic.
"""

import hashlib

from eth_hash.auto import keccak

# gas per pair of an MSM, in thousandths, by number of pairs (EIP-2537)
G1_DISCOUNT = [
    1000,
    949,
    848,
    797,
    764,
    750,
    738,
    728,
    719,
    712,
    705,
    698,
    692,
    687,
    682,
    677,
    673,
    669,
    665,
    661,
    658,
    654,
    651,
    648,
    645,
    642,
    640,
    637,
    635,
    632,
    630,
    627,
    625,
    623,
    621,
    619,
    617,
    615,
    613,
    611,
    609,
    608,
    606,
    604,
    603,
    601,
    599,
    598,
    596,
    595,
    593,
    592,
    591,
    589,
    588,
    586,
    585,
    584,
    582,
    581,
    580,
    579,
    577,
    576,
    575,
    574,
    573,
    572,
    570,
    569,
    568,
    567,
    566,
    565,
    564,
    563,
    562,
    561,
    560,
    559,
    558,
    557,
    556,
    555,
    554,
    553,
    552,
    551,
    550,
    549,
    548,
    547,
    547,
    546,
    545,
    544,
    543,
    542,
    541,
    540,
    540,
    539,
    538,
    537,
    536,
    536,
    535,
    534,
    533,
    532,
    532,
    531,
    530,
    529,
    528,
    528,
    527,
    526,
    525,
    525,
    524,
    523,
    522,
    522,
    521,
    520,
    520,
    519,
]
G2_DISCOUNT = [
    1000,
    1000,
    923,
    884,
    855,
    832,
    812,
    796,
    782,
    770,
    759,
    749,
    740,
    732,
    724,
    717,
    711,
    704,
    699,
    693,
    688,
    683,
    679,
    674,
    670,
    666,
    663,
    659,
    655,
    652,
    649,
    646,
    643,
    640,
    637,
    634,
    632,
    629,
    627,
    624,
    622,
    620,
    618,
    615,
    613,
    611,
    609,
    607,
    606,
    604,
    602,
    600,
    598,
    597,
    595,
    593,
    592,
    590,
    589,
    587,
    586,
    584,
    583,
    582,
    580,
    579,
    578,
    576,
    575,
    574,
    573,
    571,
    570,
    569,
    568,
    567,
    566,
    565,
    563,
    562,
    561,
    560,
    559,
    558,
    557,
    556,
    555,
    554,
    553,
    552,
    552,
    551,
    550,
    549,
    548,
    547,
    546,
    545,
    545,
    544,
    543,
    542,
    541,
    541,
    540,
    539,
    538,
    537,
    537,
    536,
    535,
    535,
    534,
    533,
    532,
    532,
    531,
    530,
    530,
    529,
    528,
    528,
    527,
    526,
    526,
    525,
    524,
    524,
]

# [tau]G2 of the KZG trusted setup (c-kzg-4844, trusted_setup.txt), compressed
KZG_SETUP_G2 = bytes.fromhex(
    "b5bfd7dd8cdeb128843bc287230af38926187075cbfbefa81009a2ce615ac53d2914e5870cb452d2afaaab24f3499f72185cbfee53492714734429b7b38608e23926c911cceceac9a36851477ba4c60b087041de621000edc98edada20c1def2"
)
BLS_MODULUS = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
FIELD_ELEMENTS_PER_BLOB = 4096

# result of a precompile that cannot be computed here
UNKNOWN = None


def cost(address: int, data: bytes, eip7883: bool = True) -> int | None:
    """the gas of a call to a precompile with this input, None if it is not known"""
    words = (len(data) + 31) // 32
    match address:
        case 0x01:
            return 3000
        case 0x02:
            return 60 + 12 * words
        case 0x03:
            return 600 + 120 * words
        case 0x04:
            return 15 + 3 * words
        case 0x05:
            return _modexp_cost(data, eip7883)
        case 0x06:
            return 150
        case 0x07:
            return 6000
        case 0x08:
            return 45000 + 34000 * (len(data) // 192)
        case 0x09:
            # 1 per round; an input of another size fails, whatever the gas
            return int.from_bytes(data[:4], "big") if len(data) == 213 else 0
        case 0x0A:
            return 50000
        case 0x0B:
            return 375
        case 0x0C:
            return _msm_cost(len(data) // 160, 12000, G1_DISCOUNT)
        case 0x0D:
            return 600
        case 0x0E:
            return _msm_cost(len(data) // 288, 22500, G2_DISCOUNT)
        case 0x0F:
            return 37700 + 32600 * (len(data) // 384)
        case 0x10:
            return 5500
        case 0x11:
            return 23800
        case 0x100:
            return 6900
    return None


def evaluate(address: int, data: bytes) -> tuple[bool, bytes] | None:
    """
    Whether a call to a precompile with this input succeeds, and what it returns.
    None if the result cannot be computed here.
    """
    try:
        match address:
            case 0x01:
                return True, _ecrecover(data)
            case 0x02:
                return True, hashlib.sha256(data).digest()
            case 0x03:
                return True, _ripemd160(data).rjust(32, b"\0")
            case 0x04:
                return True, data
            case 0x05:
                return _modexp(data)
            case 0x06 | 0x07 | 0x08:
                return _bn254(address, data)
            case 0x09:
                return _blake2f(data)
            case 0x0A:
                return _point_evaluation(data)
            case 0x0B | 0x0C | 0x0D | 0x0E | 0x0F | 0x10 | 0x11:
                return _bls12_381(address, data)
            case 0x100:
                return True, _p256verify(data)
    except ImportError:
        return UNKNOWN
    except Invalid:
        return False, b""
    return UNKNOWN


class Invalid(Exception):
    """the input of a precompile is not valid: the call fails"""


#
# modexp (EIP-198, EIP-2565, EIP-7823, EIP-7883)
#


def _modexp_lengths(data: bytes) -> tuple[int, int, int]:
    head = data[:96].ljust(96, b"\0")
    return tuple(int.from_bytes(head[i : i + 32], "big") for i in (0, 32, 64))


def _modexp_cost(data: bytes, eip7883: bool) -> int:
    base_length, exp_length, modulus_length = _modexp_lengths(data)
    if max(base_length, exp_length, modulus_length) > 1024:
        # the call fails (EIP-7823), whatever the gas
        return 0
    start = 96 + base_length
    exp_head = data[start : start + min(exp_length, 32)].ljust(
        min(exp_length, 32), b"\0"
    )
    exp_head = int.from_bytes(exp_head, "big")

    words = (max(base_length, modulus_length) + 7) // 8
    bits = max(exp_head.bit_length() - 1, 0)
    if eip7883:
        complexity = 16 if max(base_length, modulus_length) <= 32 else 2 * words**2
        iterations = bits if exp_length <= 32 else 16 * (exp_length - 32) + bits
        return max(500, complexity * max(iterations, 1))
    iterations = bits if exp_length <= 32 else 8 * (exp_length - 32) + bits
    return max(200, words**2 * max(iterations, 1) // 3)


def _modexp(data: bytes) -> tuple[bool, bytes]:
    base_length, exp_length, modulus_length = _modexp_lengths(data)
    if max(base_length, exp_length, modulus_length) > 1024:
        raise Invalid
    body = data[96:].ljust(base_length + exp_length + modulus_length, b"\0")
    base = int.from_bytes(body[:base_length], "big")
    exp = int.from_bytes(body[base_length : base_length + exp_length], "big")
    modulus = body[base_length + exp_length :][:modulus_length]
    modulus = int.from_bytes(modulus, "big")
    result = pow(base, exp, modulus) if modulus else 0
    return True, result.to_bytes(modulus_length, "big")


#
# hashes
#


def _ripemd160(data: bytes) -> bytes:
    try:
        return hashlib.new("ripemd160", data).digest()
    except ValueError:
        from Crypto.Hash import RIPEMD160

        return RIPEMD160.new(data).digest()


BLAKE2B_IV = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B, 0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F, 0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)  # fmt: skip
BLAKE2B_SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)
MASK64 = 2**64 - 1
# the most rounds of BLAKE2F that are computed here: more would take too long
BLAKE2F_MAX_ROUNDS = 2_000_000


def _blake2f(data: bytes) -> tuple[bool, bytes] | None:
    """the compression function F of BLAKE2b (EIP-152)"""
    if len(data) != 213 or data[212] not in (0, 1):
        raise Invalid
    rounds = int.from_bytes(data[:4], "big")
    if rounds > BLAKE2F_MAX_ROUNDS:
        return UNKNOWN
    h = [int.from_bytes(data[4 + 8 * i : 12 + 8 * i], "little") for i in range(8)]
    m = [int.from_bytes(data[68 + 8 * i : 76 + 8 * i], "little") for i in range(16)]
    t0 = int.from_bytes(data[196:204], "little")
    t1 = int.from_bytes(data[204:212], "little")

    v = h + list(BLAKE2B_IV)
    v[12] ^= t0
    v[13] ^= t1
    if data[212]:
        v[14] ^= MASK64

    def mix(a: int, b: int, c: int, d: int, x: int, y: int) -> None:
        va, vb, vc, vd = v[a], v[b], v[c], v[d]
        va = (va + vb + x) & MASK64
        vd ^= va
        vd = (vd >> 32) | (vd << 32) & MASK64
        vc = (vc + vd) & MASK64
        vb ^= vc
        vb = (vb >> 24) | (vb << 40) & MASK64
        va = (va + vb + y) & MASK64
        vd ^= va
        vd = (vd >> 16) | (vd << 48) & MASK64
        vc = (vc + vd) & MASK64
        vb ^= vc
        vb = (vb >> 63) | (vb << 1) & MASK64
        v[a], v[b], v[c], v[d] = va, vb, vc, vd

    for index in range(rounds):
        s = BLAKE2B_SIGMA[index % 10]
        mix(0, 4, 8, 12, m[s[0]], m[s[1]])
        mix(1, 5, 9, 13, m[s[2]], m[s[3]])
        mix(2, 6, 10, 14, m[s[4]], m[s[5]])
        mix(3, 7, 11, 15, m[s[6]], m[s[7]])
        mix(0, 5, 10, 15, m[s[8]], m[s[9]])
        mix(1, 6, 11, 12, m[s[10]], m[s[11]])
        mix(2, 7, 8, 13, m[s[12]], m[s[13]])
        mix(3, 4, 9, 14, m[s[14]], m[s[15]])

    out = [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]
    return True, b"".join(word.to_bytes(8, "little") for word in out)


#
# secp256k1 and P-256, on short Weierstrass curves y^2 = x^3 + a x + b
#

SECP256K1 = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,  # p
    0,  # a
    7,  # b
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,  # n
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
P256 = (
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def _ec_add(curve, p1, p2):
    """the sum of two points; None is the point at infinity"""
    p, a = curve[0], curve[1]
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1 + a) * pow(2 * y1, -1, p) % p
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    return x3, (slope * (x1 - x3) - y1) % p


def _ec_mul(curve, point, scalar: int):
    result = None
    while scalar:
        if scalar & 1:
            result = _ec_add(curve, result, point)
        point = _ec_add(curve, point, point)
        scalar >>= 1
    return result


def _ecrecover(data: bytes) -> bytes:
    """the address that signed a hash, on 32 bytes; nothing if there is none"""
    p, _, b, n, gx, gy = SECP256K1
    data = data[:128].ljust(128, b"\0")
    z, v, r, s = (int.from_bytes(data[i : i + 32], "big") for i in (0, 32, 64, 96))
    if v not in (27, 28) or not 0 < r < n or not 0 < s < n:
        return b""
    y_squared = (pow(r, 3, p) + b) % p
    y = pow(y_squared, (p + 1) // 4, p)
    if y * y % p != y_squared:
        return b""
    if y & 1 != v - 27:
        y = p - y
    r_inverse = pow(r, -1, n)
    signed = _ec_mul(SECP256K1, (r, y), s * r_inverse % n)
    hashed = _ec_mul(SECP256K1, (gx, gy), -z * r_inverse % n)
    key = _ec_add(SECP256K1, signed, hashed)
    if key is None:
        return b""
    public = key[0].to_bytes(32, "big") + key[1].to_bytes(32, "big")
    return keccak(public)[12:].rjust(32, b"\0")


def _p256verify(data: bytes) -> bytes:
    """1 on 32 bytes if the signature is valid, nothing otherwise (EIP-7951)"""
    p, a, b, n, gx, gy = P256
    if len(data) != 160:
        return b""
    h, r, s, qx, qy = (
        int.from_bytes(data[i : i + 32], "big") for i in range(0, 160, 32)
    )
    if not 0 < r < n or not 0 < s < n or qx >= p or qy >= p:
        return b""
    if (qx, qy) == (0, 0) or (qy * qy - (qx**3 + a * qx + b)) % p != 0:
        return b""
    s_inverse = pow(s, -1, n)
    point = _ec_add(
        P256,
        _ec_mul(P256, (gx, gy), h * s_inverse % n),
        _ec_mul(P256, (qx, qy), r * s_inverse % n),
    )
    if point is None or point[0] % n != r:
        return b""
    return (1).to_bytes(32, "big")


#
# alt_bn128 (EIP-196, EIP-197), with py_ecc
#


def _bn254(address: int, data: bytes) -> tuple[bool, bytes]:
    # the input of a pairing is made of whole pairs: a call with another length fails,
    # which is known without py_ecc
    if address == 0x08 and len(data) % 192:
        raise Invalid

    from py_ecc.optimized_bn128 import (
        FQ,
        FQ2,
        FQ12,
        Z1,
        Z2,
        add,
        b,
        b2,
        curve_order,
        field_modulus,
        is_inf,
        is_on_curve,
        multiply,
        normalize,
        pairing,
    )  # fmt: skip

    def g1(raw: bytes):
        x, y = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:64], "big")
        if x >= field_modulus or y >= field_modulus:
            raise Invalid
        if x == 0 and y == 0:
            return Z1
        point = (FQ(x), FQ(y), FQ(1))
        if not is_on_curve(point, b):
            raise Invalid
        return point

    def g2(raw: bytes):
        words = [int.from_bytes(raw[i : i + 32], "big") for i in range(0, 128, 32)]
        if any(word >= field_modulus for word in words):
            raise Invalid
        x_imaginary, x_real, y_imaginary, y_real = words
        if not any(words):
            return Z2
        point = (FQ2([x_real, x_imaginary]), FQ2([y_real, y_imaginary]), FQ2.one())
        if not is_on_curve(point, b2) or not is_inf(multiply(point, curve_order)):
            raise Invalid
        return point

    def encode(point) -> bytes:
        if is_inf(point):
            return bytes(64)
        x, y = normalize(point)
        return int(x).to_bytes(32, "big") + int(y).to_bytes(32, "big")

    if address == 0x06:
        data = data[:128].ljust(128, b"\0")
        return True, encode(add(g1(data[:64]), g1(data[64:])))
    if address == 0x07:
        data = data[:96].ljust(96, b"\0")
        scalar = int.from_bytes(data[64:], "big")
        return True, encode(multiply(g1(data[:64]), scalar))

    result = FQ12.one()
    for offset in range(0, len(data), 192):
        p1 = g1(data[offset : offset + 64])
        p2 = g2(data[offset + 64 : offset + 192])
        if not is_inf(p1) and not is_inf(p2):
            result *= pairing(p2, p1, final_exponentiate=False)
    from py_ecc.optimized_bn128 import final_exponentiate

    ok = final_exponentiate(result) == FQ12.one()
    return True, int(ok).to_bytes(32, "big")


#
# BLS12-381: point evaluation (EIP-4844) and the curve operations (EIP-2537), with
# py_ecc
#


def _point_evaluation(data: bytes) -> tuple[bool, bytes]:
    if len(data) != 192:
        raise Invalid
    versioned_hash, commitment, proof = data[:32], data[96:144], data[144:192]
    z, y = int.from_bytes(data[32:64], "big"), int.from_bytes(data[64:96], "big")
    if b"\x01" + hashlib.sha256(commitment).digest()[1:] != versioned_hash:
        raise Invalid
    if z >= BLS_MODULUS or y >= BLS_MODULUS:
        raise Invalid

    from py_ecc.bls.g2_primitives import pubkey_to_G1, signature_to_G2, subgroup_check
    from py_ecc.optimized_bls12_381 import (
        FQ12,
        G1,
        G2,
        add,
        final_exponentiate,
        multiply,
        neg,
        pairing,
    )  # fmt: skip

    def g1(raw: bytes):
        try:
            point = pubkey_to_G1(raw)
        except Exception as error:  # noqa: BLE001
            raise Invalid from error
        if not subgroup_check(point):
            raise Invalid
        return point

    # e(commitment - [y]G1, G2) == e(proof, [tau]G2 - [z]G2)
    setup = signature_to_G2(KZG_SETUP_G2)
    left = add(g1(commitment), neg(multiply(G1, y)))
    right = add(setup, neg(multiply(G2, z)))
    product = pairing(G2, left, final_exponentiate=False)
    product *= pairing(right, neg(g1(proof)), final_exponentiate=False)
    if final_exponentiate(product) != FQ12.one():
        raise Invalid
    output = FIELD_ELEMENTS_PER_BLOB.to_bytes(32, "big")
    return True, output + BLS_MODULUS.to_bytes(32, "big")


def _msm_cost(pairs: int, multiplication: int, discounts: list[int]) -> int:
    if pairs == 0:
        return 0
    discount = discounts[pairs - 1] if pairs <= len(discounts) else discounts[-1]
    return pairs * multiplication * discount // 1000


# the valid lengths of the input of each BLS12-381 precompile (EIP-2537): a point of
# G1 is 128 bytes, of G2 256, a scalar 32, an element of Fp 64 and of Fp2 128
BLS12_381_LENGTHS = {
    0x0B: lambda size: size == 2 * 128,  # G1ADD
    0x0C: lambda size: size > 0 and size % (128 + 32) == 0,  # G1MSM
    0x0D: lambda size: size == 2 * 256,  # G2ADD
    0x0E: lambda size: size > 0 and size % (256 + 32) == 0,  # G2MSM
    0x0F: lambda size: size > 0 and size % (128 + 256) == 0,  # PAIRING_CHECK
    0x10: lambda size: size == 64,  # MAP_FP_TO_G1
    0x11: lambda size: size == 128,  # MAP_FP2_TO_G2
}


def _bls12_381(address: int, data: bytes) -> tuple[bool, bytes]:
    # a call whose input has a wrong length fails, which is known without py_ecc
    size = len(data)
    if not BLS12_381_LENGTHS[address](size):
        raise Invalid

    from py_ecc.bls.hash_to_curve import clear_cofactor_G1, clear_cofactor_G2
    from py_ecc.optimized_bls12_381 import (
        FQ,
        FQ2,
        FQ12,
        Z1,
        Z2,
        add,
        b,
        b2,
        curve_order,
        field_modulus,
        final_exponentiate,
        is_inf,
        is_on_curve,
        multiply,
        normalize,
        pairing,
    )  # fmt: skip
    from py_ecc.optimized_bls12_381.optimized_swu import (
        iso_map_G1,
        iso_map_G2,
        optimized_swu_G1,
        optimized_swu_G2,
    )  # fmt: skip

    def fp(raw: bytes) -> int:
        value = int.from_bytes(raw, "big")
        if raw[:16] != bytes(16) or value >= field_modulus:
            raise Invalid
        return value

    def g1(raw: bytes, subgroup: bool):
        x, y = fp(raw[:64]), fp(raw[64:128])
        if x == 0 and y == 0:
            return Z1
        point = (FQ(x), FQ(y), FQ(1))
        if not is_on_curve(point, b):
            raise Invalid
        if subgroup and not is_inf(multiply(point, curve_order)):
            raise Invalid
        return point

    def g2(raw: bytes, subgroup: bool):
        words = [fp(raw[i : i + 64]) for i in range(0, 256, 64)]
        if not any(words):
            return Z2
        point = (FQ2(words[:2]), FQ2(words[2:]), FQ2.one())
        if not is_on_curve(point, b2):
            raise Invalid
        if subgroup and not is_inf(multiply(point, curve_order)):
            raise Invalid
        return point

    def encode_g1(point) -> bytes:
        if is_inf(point):
            return bytes(128)
        x, y = normalize(point)
        return int(x).to_bytes(64, "big") + int(y).to_bytes(64, "big")

    def encode_g2(point) -> bytes:
        if is_inf(point):
            return bytes(256)
        x, y = normalize(point)
        coefficients = [*x.coeffs, *y.coeffs]
        return b"".join(int(c).to_bytes(64, "big") for c in coefficients)

    if address == 0x0B:
        return True, encode_g1(add(g1(data[:128], False), g1(data[128:], False)))
    if address == 0x0D:
        return True, encode_g2(add(g2(data[:256], False), g2(data[256:], False)))
    if address in (0x0C, 0x0E):
        point_size = 128 if address == 0x0C else 256
        decode, encode, zero = (
            (g1, encode_g1, Z1) if address == 0x0C else (g2, encode_g2, Z2)
        )
        result = zero
        for offset in range(0, size, point_size + 32):
            point = decode(data[offset : offset + point_size], True)
            scalar = data[offset + point_size : offset + point_size + 32]
            result = add(result, multiply(point, int.from_bytes(scalar, "big")))
        return True, encode(result)
    if address == 0x0F:
        product = FQ12.one()
        for offset in range(0, size, 384):
            p1 = g1(data[offset : offset + 128], True)
            p2 = g2(data[offset + 128 : offset + 384], True)
            if not is_inf(p1) and not is_inf(p2):
                product *= pairing(p2, p1, final_exponentiate=False)
        ok = final_exponentiate(product) == FQ12.one()
        return True, int(ok).to_bytes(32, "big")
    if address == 0x10:
        point = iso_map_G1(*optimized_swu_G1(FQ(fp(data))))
        return True, encode_g1(clear_cofactor_G1(point))
    element = FQ2([fp(data[:64]), fp(data[64:])])
    point = iso_map_G2(*optimized_swu_G2(element))
    return True, encode_g2(clear_cofactor_G2(point))
