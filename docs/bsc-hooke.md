# Post-quantum signatures on BSC (BEP-736)

The Hooke hard fork of BSC adds two precompiles that verify post-quantum signatures
([BEP-736](https://github.com/bnb-chain/BEPs/blob/master/BEPs/BEP-736.md)), meant for
ERC-4337 accounts whose owner signs with a post-quantum key:

| Precompile | Algorithm | Address | Public key | Signature | Gas |
|---|---|---|---:|---:|---:|
| `MLDSA65VERIFY` | ML-DSA-65 (FIPS 204) | `0x71` | 1952 bytes | 3309 bytes | 9000 |
| `SLHDSASHA2128SVERIFY` | SLH-DSA-SHA2-128s (FIPS 205) | `0x72` | 32 bytes | 7856 bytes | 30000 |

dolmos models them with `--chain-precompiles bsc-hooke`:

```sh
dolmos --chain-precompiles bsc-hooke
```

or, for one test contract or one test, with an annotation:

```solidity
/// @custom:dolmos --chain-precompiles bsc-hooke
contract PQAccountTest is SymTest, Test {
```

Nothing else of BSC is modeled: the other precompiles, the opcodes and the gas
schedule are those of `--evm-version`.

## Without the option

As on Ethereum, `0x71` and `0x72` are then accounts without code: a call succeeds and
returns nothing. A contract that checks the length of the result, as BEP-736 asks,
rejects every signature; one that only checks the success of the call accepts every
signature.

The first case is the one to watch. An account that rejects every signature passes any
property of the form "if the operation is accepted, then ...", for want of an accepted
operation: the test passes, and proves nothing. Run the tests of a contract that calls
these precompiles with `--chain-precompiles bsc-hooke`, and check that the accepting
path exists, with an assertion that must fail (see the examples below).

## What a call returns

From BEP-736, as implemented by the BSC client (`core/vm/contracts_pq.go`):

- the input is `publicKey || message || signature`, with no selector, offset or
  padding, and a 32-byte message, verified in the Pure mode with an empty context;
- the call does not fail, except for lack of gas, and always returns one 32-byte
  word: 1 for a valid signature, 0 otherwise;
- an input of another length (5293 bytes for ML-DSA-65, 7920 for SLH-DSA-SHA2-128s)
  gets 0, and so does an encoding that the standard rejects;
- the precompile runs in place of any code at its address, e.g. put there with
  `vm.etch`.

## Symbolic and concrete inputs

On a symbolic input, the verdict is an uninterpreted function of the public key, the
message and the signature, `f_mldsa65verify` or `f_slhdsasha2128sverify`: the same
input always gets the same verdict, 0 or 1, and dolmos explores both. Any signature
may then be valid for any key, a forgery included. That checks what a contract does
with each verdict, e.g. that it accepts an operation only for the owner's key and a
verdict of 1, but not that only the holder of a key can sign.

On a concrete input, `--concrete-precompiles` computes the verdict, with the optional
[dilithium-py](https://pypi.org/project/dilithium-py/) package for ML-DSA-65 and
[slh-dsa](https://pypi.org/project/slh-dsa/) for SLH-DSA-SHA2-128s:

```sh
pip install "dolmos[precompiles]"
dolmos --chain-precompiles bsc-hooke --concrete-precompiles
```

Without them, the verdict stays symbolic. An input of the wrong length gets 0 in every
case. Both packages pass the NIST ACVP signature verification vectors of their
parameter set in the Pure mode, and the ML-DSA-65 signatures of the tests are made with
OpenSSL, another implementation.

## Gas

With `--gas-model metered`, the two addresses are warm from the start of the
transaction, as the other precompiles, and a call costs 9000 or 30000 whatever its
input. These are the values of BEP-736 and of the client; the BEP is still a draft,
and `--gas-params mldsa65_verify=N,slhdsa_sha2_128s_verify=M` changes them.

## Signatures of the right size

The signatures are long, and the default lengths of `bytes` arguments
(`--default-bytes-lengths 0,65,1024`) never match them: a test that takes the
signature as an argument then never reaches the precompile. Create the inputs with
`svm.createBytes` and the exact size, or give the sizes with `--array-lengths`.

## Examples

[`tests/regression/test/Bep736.t.sol`](../tests/regression/test/Bep736.t.sol) checks the
account of the BNB Chain post-quantum wallet demo,
[`PQAccount.sol`](../tests/regression/src/bep736/PQAccount.sol):

- `check_PQAccount_validates_fail`: the account accepts an operation on some path,
  so that an assertion that it never does fails;
- `check_PQAccount_validates_only_valid_signatures`: when it accepts one, the key is
  the owner's and the precompile returned 1;
- `check_OkOnlyPQAccount_validates_only_valid_signatures_fail`: an account that only
  checks the success of the call accepts a signature that the precompile finds
  invalid;
- `Bep736WithoutHookeTest`: the same account, without the option, never accepts an
  operation, and the one that only checks the success of the call always does;
- `Bep736ConcreteTest`: real signatures, with `--concrete-precompiles`, from
  `test/data/bep736`.
