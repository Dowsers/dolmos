# State tests of execution-specs

`run.py` runs the state tests of `ethereum/execution-specs` on the metered gas model of
dolmos (`--gas-model metered --evm-version amsterdam`). For each transaction it compares
with the fixture:

- the status of the transaction;
- the storage that it leaves, in every account;
- the gas that it uses, to the unit.

The fixtures are those of a release of `ethereum/execution-specs`, which are only read:

```sh
curl -LO https://github.com/ethereum/execution-specs/releases/download/tests-glamsterdam-devnet%40v8.1.4/fixtures_glamsterdam-devnet.tar.gz
tar -xzf fixtures_glamsterdam-devnet.tar.gz --wildcards 'fixtures/state_tests/for_amsterdam/*'
python -I run.py fixtures/state_tests/for_amsterdam/amsterdam
python -I run.py fixtures/state_tests/for_amsterdam/amsterdam --match eip8037 --verbose
```

`run.py` prints the transactions that differ and exits with 1 if there is one.

## What the runner does

dolmos runs calls, not transactions, so the runner does what surrounds the call:

- the validity of the transaction: its intrinsic gas and calldata floor (EIP-2780,
  EIP-7976, EIP-7981), its fees and the balance of its sender, the size of its
  initcode, its blobs and their fee (EIP-4844). For a transaction that the fixture
  rejects, the runner must reject it too, for the same reason;
- the split of the gas between the execution and the reservoir, the access list, the
  creation of the recipient by the value of the transaction, the refund counter of
  `SSTORE` (from the storage writes of the trace) and its cap;
- a creation transaction: the address, the collision, the state gas of the account,
  and the deposit of the code, charged by the gas model of dolmos;
- the authorizations of an EIP-7702 transaction: which ones apply, what they cost
  and what comes back. The signer of each is read from the fixture;
- a transaction sent to a precompile, with the costs and results of dolmos.

It also makes dolmos use the addresses of the EVM for `CREATE` and `CREATE2`, in place
of its own short addresses, and runs with `--concrete-precompiles`.

What is compared is therefore the engine of dolmos for everything that happens inside
the call, and the runner itself for what is listed above: a transaction that is
rejected, or one that only moves value, tests the runner and not dolmos.

## Results

With the fixtures `tests-glamsterdam-devnet@v8.1.4` (3 September 2026), all run under
Amsterdam:

| Tests | Same | Different | Skipped |
|---|---|---|---|
| `amsterdam/eip8037_state_creation_gas_cost_increase` | 398 | 0 | 0 |
| `amsterdam/eip8038_state_access_gas_cost_increase` | 192 | 0 | 0 |
| `amsterdam`, the 10 other EIPs | 1302 | 0 | 0 |
| `berlin` (EIP-2929, EIP-2930) | 541 | 0 | 0 |
| `istanbul`, `shanghai`, `cancun` | 2369 | 0 | 0 |
| Total | 4802 | 0 | 0 |

The whole run takes about ten minutes on two cores, and needs `py_ecc`.

The fixtures are older than the gas schedule of dolmos, which follows EIP-8037 and
EIP-8038 as they stood in December 2026: no difference came from that.

A first run had 28 differences, on rules of the EVM that dolmos did not enforce, where
something that fails on a node succeeded: the maximum sizes of code and initcode, the
stack limit of 1024 words, and the overflow of the nonce of a creator. They are now
enforced.

3112 transactions were skipped at first. Running them needed, in dolmos: the exact
costs and the results of the precompiles, delegated code (EIP-7702), and two fixes,
on the opcode `0xEF` and on a `CALLCODE` whose value exceeds the balance.
