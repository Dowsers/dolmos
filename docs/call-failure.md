# Call failures

By default, dolmos does not measure gas, so a call to a contract fails only if the
callee reverts. `--call-failure` also explores the failure of the calls made by the
contracts under test, as if the callee had run out of gas:

```sh
dolmos --call-failure bounded
dolmos --call-failure all
```

At each call that it selects, dolmos adds a path where the call fails: the callee has
no effect (no storage write, no value transferred, no log), and the call returns 0
with no return data. The path where the callee runs normally is explored as before.

This is what a gas repricing does to a call that is given a fixed amount of gas, such
as the Glamsterdam repricing ([glamsterdam.md](glamsterdam.md)): the callee may no
longer have enough. It is also what a caller of a relayer can do by choosing the gas
of the transaction, so that the 63/64 rule leaves too little to the callee.

It needs the default gas model, `--gas-model symbolic`: with `--gas-model metered`,
the gas itself decides whether a call fails ([gas.md](gas.md)), and dolmos refuses
the option.

## Scope

| Option | Calls made to fail |
|---|---|
| `--call-failure none` | none (the default) |
| `--call-failure bounded` | the calls whose gas argument is not `gasleft()` itself: `transfer`, `send`, `call{gas: N}`, a gas read from storage, taken from the input or computed from `gasleft()` (see [gas tracking](gas-tracking.md)) |
| `--call-failure all` | every call to an account with code, including those that forward `gasleft()` |

In both cases, only the calls made by the contracts under test can fail: not those
made by the test contract itself, and none in `setUp()` or in the constructor of the
test contract. Calls to accounts without code, to precompiles and to cheatcodes do
not fail, nor do calls that a pending `vm.expectRevert` or `vm.expectEmit` applies to.

`--call-failure-limit N` (default 1) is the most calls made to fail on one path. Each
call that can fail doubles the paths that go through it, so a higher limit is only
useful for contracts with few calls.

## What is reported

A property that no longer holds when a call fails gives a counterexample, as usual.
A note after its values says which call was made to fail, for instance:

```
Counterexample:
    p_nonce_uint256_00 = 0x00
    the call at Relayer pc 512 fails (--call-failure)
```

The call is named by contract and program counter; the source line is added when the
source maps are loaded, which dolmos only does with `--coverage-output`.

Without a property, two warnings are printed, once per test:

- [`tolerated-call-failure`](warnings.md#tolerated-call-failure): a call was made to
  fail and the transaction (the test, or a transaction of an invariant test) still
  succeeded. The contract tolerates the failure: it may be by design, as with a
  `try`/`catch` or a best-effort hook.
- [`write-after-failed-call`](warnings.md#write-after-failed-call): after the failed
  call, storage was written, and the write persists. This is the pattern of a failure
  made permanent, such as a nonce or a request marked as processed whose action never
  ran.

A failure or a write in a frame that later reverts does not persist, and is not
reported: a contract that requires the success of its call is not reported.

## With gas tracking

`--gas-tracking` and `--call-failure` can be combined: the first lists what depends
on the gas, the second shows what happens when a bounded call fails.

```sh
dolmos --gas-tracking --call-failure bounded
```

## Limits

- The failure is injected whatever the gas: a reported failure may be impossible for
  every gas the call can actually be given. Confirm it with `--gas-model metered`, or
  by replaying the call with the gas that makes the callee run out.
- The gas used by the failed callee is not modeled: with the default gas model,
  `gasleft()` is a fresh symbol after the call as before.
- Writes are reported by program counter: two writes to the same slot at different
  instructions are two findings, and the slot is not named.
