# Gas tracking

`--gas-tracking` reports what depends on the gas in the contracts under test:

```sh
dolmos --gas-tracking
```

It is meant to find the contracts that a gas repricing can affect, such as the one of
Glamsterdam ([glamsterdam.md](glamsterdam.md)), before checking them against the new
costs with `--gas-model metered` ([gas.md](gas.md)).

It needs the default gas model, `--gas-model symbolic`: each `gasleft()` reading is then
a fresh symbol, so whatever is computed from it can be recognized. With
`--gas-model metered`, `gasleft()` returns numbers, and dolmos refuses the option.

## What is reported

Each finding is a warning, printed once per test, with the contract and the program
counter. The source line is added when the source maps are loaded, which dolmos only
does with `--coverage-output`.

| Warning | Instruction | Example |
|---|---|---|
| [`gas-dependent-call`](warnings.md#gas-dependent-call) | a call whose gas argument is not `gasleft()` itself | `transfer`, `send`, `call{gas: 50_000}`, `call{gas: gasleft() - 10_000}` |
| [`gas-dependent-branch`](warnings.md#gas-dependent-branch) | a `JUMPI` whose condition is computed from `gasleft()` | `require(gasleft() >= limit * 64 / 63)` |
| [`gas-delta`](warnings.md#gas-delta) | a subtraction of two values that are both computed from `gasleft()` | `start - gasleft()`, to measure gas used |
| [`gas-dependent-value`](warnings.md#gas-dependent-value) | a call whose value is computed from `gasleft()` | a refund of the gas spent by a relayer |
| [`gas-dependent-store`](warnings.md#gas-dependent-store) | an `SSTORE` of a value computed from `gasleft()` | recording the gas used |

The gas argument of a call is described by what it is computed from on the path:

| Description | Gas argument |
|---|---|
| a constant gas amount | a number; the value of a storage slot that the test set to a number counts as one |
| the 2300 stipend | `2300`, or `0` with a value that may be nonzero, as `transfer` and `send` compile to |
| a gas amount computed from `gasleft()` | `gasleft()` with some arithmetic, e.g. the 63/64 rule or a reserve |
| a gas amount read from storage | a symbolic storage value |
| a gas amount taken from the input | the calldata of the test, or a value from `svm.create*` |
| a symbolic gas amount | any other symbolic value |

A call that forwards `gasleft()` unchanged (`addr.call(data)`, a high-level call) is
not reported.

## Scope

- Only the contracts under test are reported: not the test contract itself, and not
  what runs in `setUp()` or in the constructor of the test contract.
- Calls to cheatcodes and to `console` are ignored; calls to precompiles are not.
- Findings are path-sensitive: an instruction that no explored path reaches is not
  reported, and the loop and depth bounds apply.
- A finding says that the contract depends on the gas, not that it breaks: whether
  a gas amount is still enough after a repricing is a question for
  `--gas-model metered`, under both EVM versions. What happens if a bounded call
  fails is shown by `--call-failure bounded` ([call-failure.md](call-failure.md)).
