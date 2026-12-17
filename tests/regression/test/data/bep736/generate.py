# SPDX-License-Identifier: AGPL-3.0

"""
Generates the signatures of test/Bep736.t.sol and tests/test_bep736.py: one key pair per
precompile of BEP-736, and a signature of MESSAGE in the Pure mode with an empty context.

The ML-DSA-65 signature is made with OpenSSL, through the `cryptography` package (50 or
later), so that it is not checked by the library that made it: dolmos verifies it with
dilithium-py. The SLH-DSA-SHA2-128s signature is made with the slh-dsa package, which
dolmos also uses to verify it; that package passes the SLH-DSA-SHA2-128s sigVer vectors of
NIST (ACVP-Server, gen-val/json-files/SLH-DSA-sigVer-FIPS205-tr1, Pure mode).

    python test/data/bep736/generate.py

Each run writes new keys and signatures: the tests only rely on them being valid.
"""

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from eth_hash.auto import keccak
from slhdsa import KeyPair, sha2_128s

HERE = Path(__file__).parent

# keccak256("dolmos BEP-736"), as in test/Bep736.t.sol
MESSAGE = keccak(b"dolmos BEP-736")


def main() -> None:
    private_key = mldsa.MLDSA65PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    signature = private_key.sign(MESSAGE)
    assert (len(public_key), len(signature)) == (1952, 3309)
    (HERE / "mldsa65.pk").write_bytes(public_key)
    (HERE / "mldsa65.sig").write_bytes(signature)

    key_pair = KeyPair.gen(sha2_128s)
    public_key = key_pair.pub.digest()
    signature = key_pair.sign_pure(MESSAGE, randomize=False, ctx=b"")
    assert (len(public_key), len(signature)) == (32, 7856)
    (HERE / "slhdsa-sha2-128s.pk").write_bytes(public_key)
    (HERE / "slhdsa-sha2-128s.sig").write_bytes(signature)


if __name__ == "__main__":
    main()
