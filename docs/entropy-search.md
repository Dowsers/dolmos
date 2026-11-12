# Entropy search

`--entropy-search` looks for the reachable state that leaves the least freedom to the
next transaction: the fewest functions that can still be called without reverting,
and, for the callable ones, the most restricted inputs. No test and no property are
needed: the search answers "what is the most locked-up state an attacker, or bad luck,
can bring the system to in N transactions?", e.g. frozen funds, a bricked protocol,
an auction nobody can bid in anymore.

- [Usage](#usage)
- [Reading the results](#reading-the-results)
- [The measure](#the-measure)
- [Concrete states](#concrete-states)
- [Options](#options)
- [Limitations](#limitations)

## Usage

The states are those of invariant testing: a test contract deploys the system in
`setUp()`, and the target contracts, selectors and senders are the invariant targets
(`targetContract`, `targetSelector`, `targetSender`, `excludeSender`, ... from
forge-std, or every contract deployed by `setUp` by default). The test contract does
not need any test function:

```solidity
contract VaultEntropyTest is Test {
    Vault vault;

    function setUp() public {
        vault = new Vault(address(0xbeef));
        targetContract(address(vault));
    }
}
```

```bash
dolmos --entropy-search --contract VaultEntropyTest --entropy-depth 3
```

Every test contract with a `setUp` function (or a forge-std `Test`) that matches
`--contract` / `--match-contract` is searched; no tests are run.

## Reading the results

```
Entropy search: 3 states measured (depth <= 2, objective: lex, inputs: args,sender,value, 38 queries, time: 0.06s)

Lowest-entropy state (depth 1): 0 of 1 target functions callable, 0 free input bits
    no target function can be called in this state
Sequence:
    1. Gate@0xcccc0000::setCap(c=0) msg.sender=0x0 msg.value=0
Target functions:
    ✗ Gate@0xcccc0000::setCap(uint256): not callable
```

- the **sequence** is a concrete witness: inputs of each transaction reaching the
  state, with the time elapsed since the previous one when it matters, e.g. `(+640s)`,
  and the calls made to fail with `--call-failure`, e.g.
  `[the call at Fragile pc 276 fails]`;
- each **target function** is `✓` callable or `✗` not callable, with its free input
  bits, e.g. `160/672 free bits (x=0x0, msg.value=0x0)`: 160 free bits out of the 672
  value bits of its inputs, `x` and `msg.value` are fixed to 0 (and `msg.sender`,
  not shown, is free);
- the tables list the lowest-entropy states (`--entropy-top`) and the lowest one for
  each depth, where `H` is `log2(Σ 2^free bits)` over the callable functions.

With `--json-output FILE`, the reports are written to `entropy_results`, one per test
contract, with every measured function of the reported states.

## The measure

In each state, every target function is executed symbolically once more, with fresh
inputs, as the next transaction of a sequence would be:

- a function is **callable** if it has a feasible path that does not revert;
- its **input domain** is the set of inputs (`--entropy-inputs`: the calldata
  arguments, `msg.sender`, `msg.value`) of its non-reverting paths, measured by its
  number of **free bits**: the value bits of the inputs (the low 8 bits of a `uint8`,
  the 160 bits of an address, the high 32 bits of a `bytes4`, ...) that are not in the
  *backbone* of `S ∧ (π₁ ∨ … ∨ πₖ)`, where the πᵢ are the path conditions of the
  non-reverting paths, i.e. that are not forced to the same value by every solution.

Since the domain only holds inputs that agree with the backbone, `log2 |domain| ≤ free
bits`: the measure is an upper bound of the entropy of a uniform input. For example,
`x < 100` gives 7 free bits (log2 100 = 6.64), `x == 3 || x == 5` gives 2. It ignores
the correlations between inputs: `x == y` counts the bits of both.

The backbone is computed incrementally with z3: a solution is found, then a solution
that differs on at least one of the remaining candidate bits is asked for; sat frees
at least one bit (usually many), unsat fixes all the remaining candidates at once.
Flipping all the bits of an input first frees an unconstrained input with one query.

The states are ordered by `--entropy-objective`:

| Objective | Order |
|---|---|
| `lex` (default) | number of callable functions, then the sum of their free bits |
| `total` | `H = log2(Σ 2^free bits)`, the entropy of a uniform choice of the next non-reverting transaction (function and inputs) |
| `callable` | number of callable functions only; the domains are not measured (fastest) |

Ties are broken by the shortest sequence.

## Concrete states

A symbolic state stands for many concrete states: after `setCap(c)`, `c` can be
anything allowed. Measuring the union of these states would miss the interesting
case: `setCap(0)` leaves nothing callable, but `setCap(c)` is callable "in some
state" for every other `c`.

By default (`--entropy-concrete`), each symbolic state is measured in one of its
concrete states, chosen to minimize the entropy: values y of the state variables Y
(the inputs of the previous transactions, symbolic `setUp` values, ...).

- **kill**: the functions are made not callable greedily, one at a time. Making f not
  callable is an ∃∀ problem, `∃y. S(y) ∧ ∀x. ¬Succ_f(y, x)`, solved by
  counterexample-guided refinement: a candidate y is checked, and each counterexample
  x* (a non-reverting call in y) adds the necessary condition `¬Succ_f(Y, x*)` for the
  next candidates. Counterexamples with the arguments at 0 (a transfer of 0 tokens
  succeeds in every state: f cannot be killed) and at their maximum (`amount > best`
  gives `best = 2^256-1` at once) are tried first; a quantified query to z3 is the
  last resort, and its answer is checked like the other candidates.
- **shrink**: the most significant free bits of the inputs of the remaining functions
  are zeroed greedily, the same way (`setCap(1)` leaves only `enter(0)` for
  `enter(x)` with `x < cap`), by binary search on the number of bits. It is kept only
  if it lowers the entropy.

Both phases are heuristics with bounded budgets: the reported state is reachable (the
witness reaches it) and has the reported entropy, but a lower one may exist. With
`--no-entropy-concrete`, the union of the concrete states is measured instead: faster,
but a function counts as callable as soon as it is callable in one of them.

Time: the next transaction happens at any time from the previous one. Its timestamp
is an input of the transaction, not a state variable, so a time-lock is never
"killed" by choosing an early time, while a deadline can be passed (bids closed).
Unlike invariant testing, this also holds between `setUp` and the first transaction.

## Options

| Option | Description |
|---|---|
| `--entropy-search` | run the entropy search instead of the tests |
| `--entropy-depth N` | max number of transactions from `setUp` (default: `--invariant-depth`) |
| `--entropy-objective {lex,total,callable}` | order of the states (default: `lex`) |
| `--entropy-concrete` / `--no-entropy-concrete` | measure a concrete state of each symbolic state, or their union (default: concrete) |
| `--entropy-inputs args,sender,value` | inputs counted in the domains (default: all three; empty: only the callable functions count) |
| `--entropy-view` | also measure the view and pure functions of the targets (they never extend the sequences) |
| `--entropy-beam WIDTH` | only extend the WIDTH lowest-entropy states of each depth (default: 0, exhaustive) |
| `--entropy-top N` | number of lowest-entropy states to report (default: 5) |
| `--entropy-solver-timeout TIMEOUT` | timeout of each query (default: `5s`; a fifth of it for the quantified queries) |

The other options apply as for invariant testing: `--evm-version`, `--gas-model`,
`--loop`, `--array-lengths`, `--default-bytes-lengths`, `--storage-layout`, `--width`,
`--call-failure`, ... With `--gas-model metered`, each transaction gets
`--tx-gas-limit` (and `setUp`, `--setup-gas-limit`): a call that runs out of gas
reverts, so it is not a non-reverting path of the function; the measure is slower.
With `--call-failure`, a path where a call made by a target fails, as if the callee
ran out of gas, is a transaction like the others: it can make a function callable,
and lead to the next states; the witness shows the calls made to fail.

The search is exhaustive by default: every unique state of every depth is measured,
and the number of states grows exponentially with the depth. For deeper searches,
`--entropy-beam` keeps the cost linear in the depth, as a greedy descent, and
`--entropy-objective callable` skips the domains.

## Limitations

- The measure is sound with respect to the paths explored by dolmos: a query that
  times out counts as callable, or as a free bit, so the entropy of the measured
  state can only be overestimated; the number of undecided queries is reported.
  Paths hidden by the loop unrolling bound (`--loop`), by stuck paths, or by the
  array and bytes lengths considered (`--array-lengths`) are not; the functions
  concerned are flagged `[incomplete]`.
- The free bits ignore correlations between inputs, and bytes and strings count all
  the bits of their content for the longest length considered.
- View and pure functions are not measured unless `--entropy-view` is given, like
  they are not invariant targets.
- With `--evm-version amsterdam`, the slot number (`SLOTNUM`, EIP-7843) is the same
  in `setUp` and in every transaction, as in invariant testing: unlike the timestamp,
  it does not advance from one transaction to the next, and once a transaction depends
  on it, a concrete state chooses its value like that of a state variable.
- The kill and shrink phases are heuristics (greedy, bounded): the minimum found is
  an upper bound of the true minimum, at a given depth.
- The queries run in-process with z3, not with the solver of `--solver`.
