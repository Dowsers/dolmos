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
- [Actors](#actors)
- [Maximal setup](#maximal-setup)
- [Excluding functions](#excluding-functions)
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
Entropy search: 3 states measured (depth <= 2, objective: lex, inputs: args,sender,value, 77 queries, time: 0.10s)

Lowest-entropy state (depth 1): 0 of 1 target functions callable, 0 free input bits
    no target function can be called in this state
Sequence:
    1. Gate@0xcccc0000::setCap(c=0) msg.sender=0x1 msg.value=0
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
| `privileges` | with [actors](#actors): the privileged rights of `setUp` still held, then as `lex` |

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

Senders: the transactions are sent by externally owned accounts. Nobody signs for
`address(0)`, and a contract only sends through its own code, so `msg.sender` is
neither of them; the test contract stays allowed, as the deployer of `setUp` (e.g.
the owner of what it deployed). The target senders (`targetSender`) are taken as
given. So an admin role handed to `address(0)`, or to a contract, is really lost.
From Prague, an account delegated with EIP-7702 (its code is a delegation designator)
is still an externally owned account: it sends transactions.

Time: the next transaction happens at any time from the previous one. Its timestamp
is an input of the transaction, not a state variable, so a time-lock is never
"killed" by choosing an early time, while a deadline can be passed (bids closed).
Unlike invariant testing, this also holds between `setUp` and the first transaction.

## Actors

With `--entropy-actors`, the rights of several senders are measured separately:
each target function is measured once per actor, as an *(actor, function)* right,
plus once for *anyone*, every other sender.

```bash
dolmos --entropy-search --contract DeskActorsTest --entropy-depth 2 \
    --entropy-actors admin,alice --entropy-objective privileges
```

An actor is given as `NAME=ADDRESS`, or as `NAME` alone for the address labeled
`NAME` in `setUp` (`vm.label`, `makeAddr("alice")`), whose address may be symbolic.
With `--entropy-auto-actors`, the target senders, the labeled accounts of `setUp`,
and the senders that are the only ones (at most 4) allowed to call a function after
`setUp` (an owner, e.g. the test contract that deployed it) are actors too. *Anyone*
is left out when every target sender is a named actor.

- the domain of a right excludes `msg.sender` for a named actor: it is the actor;
- the **privileged rights** of `setUp` (or of the [maximal setup](#maximal-setup))
  are the rights of a function that some actors can call and some others cannot,
  like the admin's `pause()`;
- each state reports the privileged rights still held, the rights **lost** and the
  rights **gained** since `setUp`, and the **timeline** of the witness: the rights
  each transaction made the actors lose or gain, in the concrete states of the
  sequence;
- `--entropy-objective privileges` minimizes the privileged rights still held, then
  as `lex`: the search for the sequence that strips the actors of their privileges;
- the other objectives count the (actor, function) rights instead of the functions;
- in concrete states, the privileged rights are made not callable first;
- the rights gained since `setUp` are also reported apart, with the first sequence
  found, whatever their entropy: e.g. anyone can `mint()` after the admin's
  `openMint()`, or alice gets the admin's rights.

```
Lowest-entropy state (depth 2): 0 of 6 rights (actor, function) callable, 0 free input bits
    no target function can be called in this state
    privileges of setUp still held: 0/3
    lost: admin: Desk.renounceAdmin(), Desk.revokeOperator(address); alice: Desk.setPrice(uint256)
Sequence:
    1. Desk@0xcccc0002::revokeOperator(account=alice) by admin msg.value=0
         loses  alice: Desk.setPrice(uint256)
    2. Desk@0xcccc0002::renounceAdmin() by admin msg.value=0
         loses  admin: Desk.renounceAdmin(), Desk.revokeOperator(address)
Rights
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━┓
┃ function                     ┃ admin  ┃ alice  ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━┩
│ Desk.renounceAdmin()         │ ✗ lost │ ✗      │
│ Desk.revokeOperator(address) │ ✗ lost │ ✗      │
│ Desk.setPrice(uint256)       │ ✗      │ ✗ lost │
└──────────────────────────────┴────────┴────────┘
```

In a concrete state, the addresses given by `vm.addr` (`makeAddr`) get a value like
the other state variables, so that an actor has the same address in every query.

## Maximal setup

With `--entropy-maxsetup` (or `--maxsetup`), the search first looks for the setup of
**maximal** entropy, with the most degrees of freedom, and starts from it: the values
of the symbols of `setUp` (`svm.createUint256("cap")`, `svm.createBool("paused")`,
...) that leave the most rights callable, then the widest input domains (or the
highest `H` with `--entropy-objective total`). The maximal setup is the reference of
the privileges: the search for the minimum measures what is lost from it.

```solidity
function setUp() public {
    address admin = makeAddr("admin");
    makeAddr("alice");
    pool = new Pool(admin, svm.createBool("paused"), svm.createUint256("cap"));
    targetContract(address(pool));
}
```

```
Maximal setup (depth 0): 5 of 12 rights (actor, function) callable, 928 free input bits, H <= 416.00 bits
...
    setUp values: cap=2**255, paused=false
```

It is the existential counterpart of the concrete states: making a set of functions
callable together is `∃y ∃x₁…xₖ. ∧ Succ_i(y, x_i)`, a single query with a copy of the
inputs for each function, grown greedily; freeing the most significant fixed bits P
of an input takes two witnesses, `x & P == P` and `x & P == 0` (again by binary
search on the number of bits). `cap=2**255` is as wide as `2**256-1` for the measure:
every bit of `amount <= cap` is free.

With `--entropy-maxsetup-depth K`, the maximal setup is also searched among the
states reachable with up to K transactions (granting roles, opening a market, ...),
which then start every sequence; the depths of the search count from the maximal
setup, and the witnesses show `-- from the maximal setup --` after them.

## Excluding functions

Some functions make the minimum trivial, or are out of scope: `renounceOwnership()`
strips the owner of every right at once. `--entropy-exclude` takes them out of the
search: they are never called after `setUp` (neither by the sequences of the search,
nor by those of the [maximal setup](#maximal-setup)), and they are not measured.
`setUp` itself can still call them.

Each entry is a name, a signature, either after a contract name, a pattern (`fnmatch`
syntax), or a selector:

| Entry | Excludes |
|---|---|
| `renounceOwnership` | every overload of `renounceOwnership`, in every target |
| `transferOwnership(address)` | that signature only |
| `Vault.setFee` | `setFee` of the `Vault` contracts only |
| `renounce*`, `Vault.set*` | the matching names or signatures |
| `0x715018a6` | the function with that selector |

The exclusions are part of the configuration of the project, like any option: in
`dolmos.toml` (a string, or a list), on a test contract (`/// @custom:dolmos
--entropy-exclude ...`), or on the command line, which takes precedence:

```toml
[global]
entropy-exclude = ["renounceOwnership", "transferOwnership(address)", "Vault.sweep*"]
```

```solidity
/// @custom:dolmos --entropy-exclude renounceOwnership
contract VaultEntropyTest is Test { ... }
```

The report lists the functions excluded, and a warning names the entries that match
no target function (a typo would otherwise exclude nothing). For the invariant
targets themselves, forge-std's `excludeSelector` still applies.

## Options

| Option | Description |
|---|---|
| `--entropy-search` | run the entropy search instead of the tests |
| `--entropy-depth N` | max number of transactions from `setUp` (default: `--invariant-depth`) |
| `--entropy-objective {lex,total,callable,privileges}` | order of the states (default: `lex`) |
| `--entropy-concrete` / `--no-entropy-concrete` | measure a concrete state of each symbolic state, or their union (default: concrete) |
| `--entropy-inputs args,sender,value` | inputs counted in the domains (default: all three; empty: only the callable functions count) |
| `--entropy-actors NAME[=ADDRESS],...` | the actors whose rights are measured separately, besides anyone |
| `--entropy-exclude FUNCTION,...` | functions never called after `setUp`, nor measured (see [Excluding functions](#excluding-functions)) |
| `--entropy-auto-actors` | also take the target senders, the labeled accounts and the only senders of a function after `setUp` as actors |
| `--entropy-maxsetup`, `--maxsetup` | start from the setup of maximal entropy |
| `--entropy-maxsetup-depth K` | the maximal setup can be reached with up to K transactions (default: 0) |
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
- The maximal setup is greedy too: a lower bound of the true maximum. It only
  chooses values allowed by `setUp`: fixed values (constructor arguments, roles
  granted in `setUp`) stay as they are.
- Each actor multiplies the number of rights to measure: the cost grows with the
  number of actors.
