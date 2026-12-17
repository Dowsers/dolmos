# SPDX-License-Identifier: AGPL-3.0

"""
The post-quantum signature verification precompiles of BSC (BEP-736), live from the
Hooke hard fork, selected with --chain-precompiles bsc-hooke.

| name                   | algorithm                      | address | public key | signature |
|------------------------|--------------------------------|---------|------------|-----------|
| `MLDSA65VERIFY`        | ML-DSA-65 (FIPS 204)           | 0x71    | 1952 bytes | 3309 bytes |
| `SLHDSASHA2128SVERIFY` | SLH-DSA-SHA2-128s (FIPS 205)   | 0x72    | 32 bytes   | 7856 bytes |

The input is `publicKey || message || signature`, with no selector, offset or padding,
and a 32-byte message, verified in the Pure mode with an empty context. The call does
not fail, except for lack of gas: it returns the 32-byte word 1 if the signature is
valid, and 0 otherwise, also for an input of another length or an encoding that the
standard rejects. Each costs a fixed amount of gas, 9000 and 30000, the
`mldsa65_verify` and `slhdsa_sha2_128s_verify` fields of the gas schedule.

On a symbolic input, the verdict is an uninterpreted function of the public key, the
message and the signature: the same input always gets the same verdict, but any
signature may be valid for any key, a forgery included. That is enough to check what
a contract does with each verdict, not that only the holder of a key can sign.

On a concrete input, --concrete-precompiles computes the verdict with the optional
dilithium-py (ML-DSA-65) and slh-dsa (SLH-DSA-SHA2-128s) packages. Without them, the
verdict stays symbolic; an input of the wrong length gets 0 either way.

Without --chain-precompiles bsc-hooke, as on Ethereum, the two addresses are accounts
without code: a call succeeds and returns nothing.
"""

from dataclasses import dataclass

from dolmos.bytevec import ByteVec
from dolmos.utils import BitVecSorts, bytes_to_bv_value
from dolmos.zfast import BitVecRef, Function, ZeroExt, is_bv

# the verdicts, as returned by the precompiles
VALID = (1).to_bytes(32, "big")
INVALID = bytes(32)

MESSAGE_SIZE = 32


@dataclass(frozen=True)
class Verifier:
    name: str
    address: int
    public_key_size: int
    signature_size: int
    # field of the gas schedule with the cost of a call
    gas_param: str

    @property
    def input_size(self) -> int:
        return self.public_key_size + MESSAGE_SIZE + self.signature_size

    def split(self, data):
        """the public key, the message and the signature of an input of the right size"""
        key_end = self.public_key_size
        message_end = key_end + MESSAGE_SIZE
        return data[:key_end], data[key_end:message_end], data[message_end:]


MLDSA65VERIFY = Verifier(
    name="MLDSA65VERIFY",
    address=0x71,
    public_key_size=1952,
    signature_size=3309,
    gas_param="mldsa65_verify",
)

SLHDSASHA2128SVERIFY = Verifier(
    name="SLHDSASHA2128SVERIFY",
    address=0x72,
    public_key_size=32,
    signature_size=7856,
    gas_param="slhdsa_sha2_128s_verify",
)

# the precompiles that each value of --chain-precompiles adds, by address
CHAIN_PRECOMPILES: dict[str, dict[int, Verifier]] = {
    "none": {},
    "bsc-hooke": {v.address: v for v in (MLDSA65VERIFY, SLHDSASHA2128SVERIFY)},
}


def chain_precompiles(chain: str | None) -> dict[int, Verifier]:
    """the precompiles added by --chain-precompiles, by address"""
    try:
        return CHAIN_PRECOMPILES[chain or "none"]
    except KeyError:
        raise ValueError(
            f"unknown --chain-precompiles {chain!r} "
            f"(supported: {', '.join(CHAIN_PRECOMPILES)})"
        ) from None


#
# symbolic input
#


def _as_bv(data: bytes | BitVecRef) -> BitVecRef:
    return data if is_bv(data) else bytes_to_bv_value(data)


def _verdict_function(verifier: Verifier):
    return Function(
        f"f_{verifier.name.lower()}",
        BitVecSorts[verifier.public_key_size * 8],
        BitVecSorts[MESSAGE_SIZE * 8],
        BitVecSorts[verifier.signature_size * 8],
        BitVecSorts[1],
    )


def symbolic(verifier: Verifier, arg: ByteVec) -> ByteVec:
    """
    The return data of a call whose input may be symbolic: 0 for an input of the
    wrong length, otherwise a verdict, 0 or 1, that depends only on the input.
    """
    if len(arg) != verifier.input_size:
        return ByteVec(INVALID)

    key, message, signature = (_as_bv(part.unwrap()) for part in verifier.split(arg))
    verdict = _verdict_function(verifier)(key, message, signature)
    return ByteVec(ZeroExt(255, verdict))


#
# concrete input
#


def evaluate(verifier: Verifier, data: bytes) -> bytes | None:
    """
    The return data of a call with this input, None if it cannot be computed here
    (the package that verifies the signature is not installed).
    """
    if len(data) != verifier.input_size:
        return INVALID

    key, message, signature = verifier.split(data)
    match verifier.address:
        case MLDSA65VERIFY.address:
            valid = _mldsa65_verify(key, message, signature)
        case SLHDSASHA2128SVERIFY.address:
            valid = _slhdsa_sha2_128s_verify(key, message, signature)
        case _:
            return None

    if valid is None:
        return None
    return VALID if valid else INVALID


def _mldsa65_verify(key: bytes, message: bytes, signature: bytes) -> bool | None:
    try:
        from dilithium_py.ml_dsa import ML_DSA_65
    except ImportError:
        return None

    # ML-DSA.Verify (FIPS 204, Algorithm 3) with an empty context. Every public key
    # of the right size decodes; a signature whose hint is not well formed is invalid.
    try:
        return bool(ML_DSA_65.verify(key, message, signature, ctx=b""))
    except ValueError:
        return False


def _slhdsa_sha2_128s_verify(
    key: bytes, message: bytes, signature: bytes
) -> bool | None:
    try:
        from slhdsa import PublicKey, sha2_128s
    except ImportError:
        return None

    # SLH-DSA.Verify (FIPS 205, Algorithm 24) with an empty context
    try:
        public_key = PublicKey.from_digest(key, sha2_128s)
        return bool(public_key.verify_pure(message, signature, b""))
    except ValueError:
        return False
