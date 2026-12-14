# Glamsterdam benchmark

Published contracts that depend on an amount of gas, and for each one a property that
the gas repricing of Glamsterdam (EIP-8037, EIP-8038) breaks. A case shows a
regression when dolmos proves its property under `osaka` and finds a counterexample
under `amsterdam`. The controls hold under both.

The contracts are the artifacts that the projects publish on npm, at the versions of
`package.json`: no compiler is needed. `harness.py` runs them on the dolmos engine
with `--gas-model metered`, one transaction at a time.

```sh
pip install -e ../.. -r ../../requirements-benchmark.txt
npm install --ignore-scripts
python run.py            # all the cases, about 4 minutes
python run.py op-relay   # one case
```

`run.py` exits with 1 if a case does not give the expected result.

The `passkey` case runs Coinbase Smart Wallet, which publishes no compiled artifact.
`build_smart_wallet.sh` clones its version 1.1.0 and builds it with forge and solc
0.8.23, with the compiler settings of the contract verified on mainnet; the case is
skipped until then. It needs no other package: P-256 is computed by dolmos.

```sh
./build_smart_wallet.sh
python run.py passkey
```

## As Foundry tests

`foundry/test/Glamsterdam.t.sol` has the same cases as `check_` tests, for the dolmos
command. `gen_artifacts.py` writes the creation code of the contracts to
`foundry/src/Artifacts.sol`, so that one compiler version is enough; the tests need
the `forge-std` submodule of `tests/lib`.

```sh
python gen_artifacts.py
cd foundry
dolmos --gas-model metered --tx-gas-limit 16777216 --evm-version osaka
dolmos --gas-model metered --tx-gas-limit 16777216 --evm-version amsterdam
```

Under `osaka` the 8 tests pass. Under `amsterdam` the 3 tests named `_control` pass and
the 5 others fail, each with a gas as counterexample: 245760 for `check_safe` and
4194304 for `check_relay`, inside the intervals below. Each run takes about 20 seconds.
`op-relay-reservoir` is `check_relay` without `--tx-gas-limit`: it passes.

## Cases

The gas of the call under test is symbolic, except in `aa-account-creation`. The
transactions have 2^24 gas, the most that leaves the state gas reservoir empty, except
in `op-relay-reservoir`.

| Case | Contract | Property |
|---|---|---|
| `forwarder` | OpenZeppelin `MinimalForwarder` 4.9.6 | A request signed with `gas = 100000` for a token transfer to a new holder: if `execute` returns, the call of the user succeeded. Otherwise the nonce is spent. |
| `forwarder-control` | | The same request, to an account that already holds the token. |
| `safe` | Safe 1.3.0 | A transfer signed with `safeTxGas = 100000`: if `execTransaction` returns, the transaction succeeded. |
| `safe-control` | | The same transfer, to an account that already holds the token. |
| `op-relay` | Optimism `L1CrossDomainMessenger` 2.4.0 | When the portal gives at least `baseGas`, `relayMessage` does not fail, whatever the target does. The portal has already marked the withdrawal as finalized. |
| `op-relay-reservoir` | | The same, in a transaction with a state gas reservoir. |
| `op-relay-eth` | with `L1StandardBridge` | The same, for the withdrawal of 1 ETH to an address never used on L1, with the default gas limit of the bridge (200000). |
| `aa-account-creation` | ERC-4337 `EntryPoint` 0.6.0, `SimpleAccountFactory` | An operation whose `initCode` deploys its account with CREATE2, with `verificationGasLimit = 400000`: the EntryPoint does not reject it for the creation (AA1x). |
| `uniswap-create-pair` | Uniswap V2 factory 1.0.1 | With at least 5000000 gas, `createPair` (CREATE2 of 11293 bytes of code) succeeds. No contract fixes that gas: it stands for a transaction prepared before the fork. |
| `passkey` | Coinbase Smart Wallet 1.1.0 | A wallet owned by a passkey, created by its factory. With at least 100000 gas, `isValidSignature` (ERC-1271) accepts a WebAuthn assertion signed with the P-256 key, which it verifies with the `P256VERIFY` precompile (EIP-7951). A control: no regression is expected. |

## Results

With dolmos at the commit that adds this benchmark. The bounds of the intervals were
checked again by running the same transactions with a concrete gas on each side.

| Case | Osaka | Amsterdam |
|---|---|---|
| `forwarder` | holds | violated for a gas in [222404, 2^24]; the call never succeeds |
| `forwarder-control` | holds | holds |
| `safe` | holds | violated for a gas in [244078, 261995] |
| `safe-control` | holds | holds |
| `op-relay` | holds | violated for a gas in [488174, 7168923], with `baseGas` = 488174 |
| `op-relay-reservoir` | holds | holds |
| `op-relay-eth` | holds | holds |
| `aa-account-creation` | holds | violated: `AA13 initCode failed or OOG` |
| `uniswap-create-pair` | holds, least gas 2502304 | violated: no gas up to 2^24 is enough |
| `passkey` | holds, least gas 31886 | holds, least gas 32286 |

What they show:

- `op-relay`: the messenger keeps 40000 gas to record a failed message. Under
  Amsterdam the new storage slot costs 108020, so `relayMessage` runs out of gas when
  its target fails with all its gas. The 64th that the messenger kept is enough from
  7168924 gas on. With a reservoir the slot is paid by the reservoir, and the property
  holds: a reservoir hides the regression.
- `op-relay-eth` holds under Amsterdam: `baseGas` leaves the bridge more gas than the
  new account costs.
- `safe`: in the interval, the transaction fails and the nonce is spent. With more
  gas, the transaction gets enough of it and succeeds.
- `aa-account-creation` and `uniswap-create-pair`: the state gas of the code is what
  blocks. The creation of the account takes 250000 to 300000 gas under Osaka, and
  1600000 to 2000000 under Amsterdam.
- `passkey`: the verification writes no state, and Amsterdam only adds the 400 gas
  of the cold access to the implementation behind the proxy. The signature is a real
  one, and the precompile is computed (`--concrete-precompiles`): the accepted paths
  call `P256VERIFY` and never reach the verifier in Solidity, which the wallet falls
  back to when the precompile returns nothing. With one unit of gas less than the
  least gas, the call fails; with a signature that is not valid, no path accepts.

## Limits

- `run.py` checks the properties on the paths that the engine returns, and gives the
  intervals of gas. The Foundry tests go through the dolmos command and give one
  counterexample each.
- The benchmark covers gas amounts that are fixed, signed or reserved (the invariants
  INV-1, INV-4, INV-6 and INV-7 of `ethereum/glamsterdam-gas-invariants`). It has no
  case for a measure by two `gasleft()` readings (INV-5), for a slot set and cleared
  in a transaction (INV-2), for the gas that a revert gives back (INV-3), nor for
  EIP-7702 (INV-8).
- The versions are those of the packages. A deployed contract may have been upgraded
  since: the results say nothing about a deployment.
- The Optimism portal and configuration contracts are stand-ins of a few bytes
  (`PORTAL_CODE` and the others in `cases.py`). The signatures of `forwarder` and
  `aa-account-creation` are not real ones: `ecrecover` is symbolic, and the paths
  where the signature is rejected are not counted.
- The gas model of dolmos is compared with the state tests of execution-specs, not
  with a client: see `benchmarks/statetests` and `docs/gas.md`.
- `passkey` has no Foundry test: the wallet is not in `Artifacts.sol`. Its build has
  the compiler settings of the contract on mainnet, and its bytecode was not compared
  with it.
