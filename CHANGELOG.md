# Changelog

All notable changes to dolmos are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Dolmos is derived from halmos; see
[NOTICE](NOTICE) for the upstream commit it is based on.

## [Unreleased]

## [0.7.0] - 2026-12-18

### Added

- `--chain-precompiles bsc-hooke`: the post-quantum signature verification
  precompiles of BSC (BEP-736, Hooke hard fork), `MLDSA65VERIFY` (ML-DSA-65) at `0x71`
  and `SLHDSASHA2128SVERIFY` (SLH-DSA-SHA2-128s) at `0x72`. See
  [docs/bsc-hooke.md](docs/bsc-hooke.md)
  - a call does not fail and returns one word: 1 for a valid signature, 0 otherwise,
    and 0 for an input of the wrong length; it runs in place of any code at the
    address
  - on a symbolic input, the verdict is an uninterpreted function of the key, the
    message and the signature; with `--concrete-precompiles`, a concrete input is
    verified with the optional dilithium-py and slh-dsa packages, now in the
    `precompiles` extra
  - with `--gas-model metered`, the addresses are warm and a call costs 9000 or 30000,
    the `mldsa65_verify` and `slhdsa_sha2_128s_verify` fields of `--gas-params`
  - without the option, as on Ethereum, the addresses are accounts without code: a
    contract that checks the result rejects every signature, so that its tests pass
    for want of an accepted one
  - regression tests on the ERC-4337 account of the BNB Chain post-quantum wallet demo

## [0.6.1] - 2026-12-17

### Fixed

- `--concrete-precompiles`: a call to the alt_bn128 pairing or to a BLS12-381
  precompile (EIP-2537) whose input has a wrong length fails, as on a node, also
  without the optional `py_ecc` package. Without it, the precompile stayed symbolic,
  so that such a call could succeed, e.g. `G1ADD` with an empty input.

## [0.6.0] - 2026-12-17

### Added

- `--gas-tracking`: reports what depends on the gas in the contracts under test, to
  find those that a gas repricing such as Glamsterdam's can affect. See
  [docs/gas-tracking.md](docs/gas-tracking.md)
  - calls whose gas argument is not `gasleft()`: a constant, the 2300 stipend, a
    value read from storage or taken from the input, or computed from `gasleft()`
    (`gas-dependent-call`)
  - branches, call values and storage writes computed from `gasleft()`
    (`gas-dependent-branch`, `gas-dependent-value`, `gas-dependent-store`), and
    differences of two readings (`gas-delta`)
  - needs `--gas-model symbolic`, the default

- `--call-failure bounded|all`: also explores the failure of the calls made by the
  contracts under test, as if the callee ran out of gas: the call returns 0 and the
  callee has no effect. `bounded` selects the calls whose gas argument is not
  `gasleft()`, `all` every call to an account with code. See
  [docs/call-failure.md](docs/call-failure.md)
  - `--call-failure-limit N`, the most calls made to fail on a path (default 1)
  - the failure is noted in the counterexamples
  - `tolerated-call-failure`: a call was made to fail and the transaction still
    succeeded
  - `write-after-failed-call`: storage was written after the failure, and the write
    persists
  - needs `--gas-model symbolic`, the default

- `--setup-gas-limit`: the gas of `setUp()` and of the deployment of the test
  contract with `--gas-model metered`. `--tx-gas-limit` now only applies to the
  tests, so that a test can run without a state gas reservoir after a setup that
  deploys contracts, which takes one from Amsterdam.
- [benchmarks/glamsterdam](benchmarks/glamsterdam/README.md): published contracts
  (OpenZeppelin `MinimalForwarder`, Safe, the Optimism `L1CrossDomainMessenger`, the
  ERC-4337 `EntryPoint`, the Uniswap V2 factory), each with a property that dolmos
  proves under Osaka and refutes under Amsterdam, and controls that hold under both.
  One control is Coinbase Smart Wallet verifying a real passkey signature with the
  `P256VERIFY` precompile.

- [benchmarks/statetests](benchmarks/statetests/README.md) runs the state tests of
  `ethereum/execution-specs` on the metered gas model, and compares the status, the
  storage and the gas used of each transaction with the fixture.

- `--concrete-precompiles`: computes the result of a precompile whose input is
  concrete, in place of a symbolic value: `ecrecover`, `MODEXP`, `BLAKE2F`, the
  alt_bn128 curve, the KZG point evaluation, the BLS12-381 operations (EIP-2537) and
  `P256VERIFY` (EIP-7951). The curves need the optional `py_ecc` package
  (`pip install dolmos[precompiles]`). See [docs/gas.md](docs/gas.md)
- An account whose code is an EIP-7702 delegation designator runs the code of its
  delegate when it is called, from Prague. With `--gas-model metered`, the call pays
  for the access to the delegate.

- `--entropy-search`: without any test or property, explores the states reachable from
  `setUp` with sequences of up to `--entropy-depth` transactions to the invariant
  targets, and reports the state of minimal entropy: the fewest target functions that
  can still be called without reverting, then the most restricted input domains of the
  callable ones, measured in free bits (the value bits of the inputs outside the
  backbone of their non-reverting paths, an upper bound of log2 of the domain size),
  with a concrete witness sequence. Each symbolic state is measured in the concrete
  state that minimizes its entropy (e.g. `setCap(0)` rather than `setCap(c)`), found by
  counterexample-guided refinement of the ∃∀ problem; `--no-entropy-concrete` measures
  the union of the concrete states instead. Options: `--entropy-objective
  {lex,total,callable}`, `--entropy-inputs`, `--entropy-view`, `--entropy-beam`,
  `--entropy-top`, `--entropy-solver-timeout`; the reports are in the JSON output
  (`entropy_results`). See [docs/entropy-search.md](docs/entropy-search.md)
- entropy search, actors: `--entropy-actors admin,alice=0x...` measures the rights of
  each (actor, function) pair separately, plus anyone; the privileged rights of setUp
  (callable by some actors only), the rights lost and gained, and the timeline of the
  witness (the rights each transaction made the actors lose or gain) are reported;
  `--entropy-objective privileges` looks for the sequence that strips the actors of
  their privileges, and the rights gained since setUp (escalations) are reported with
  their first sequence. `--entropy-auto-actors` also takes the target senders, the
  labeled accounts (makeAddr) and the only senders of a function (an owner). The
  senders are externally owned accounts: not address(0), not a contract (from Prague,
  an account delegated with EIP-7702 is one)
- entropy search, maximal setup: `--entropy-maxsetup` (`--maxsetup`) first looks for the
  setup of maximal entropy (the values of the symbols of setUp that leave the most
  rights callable, with the widest domains, possibly after `--entropy-maxsetup-depth`
  transactions), which the search for the minimum starts from
- entropy search, excluded functions: `--entropy-exclude renounceOwnership,Vault.set*`
  (names, signatures, `Contract.name`, patterns or selectors) takes functions out of
  the search: never called after setUp, nor measured; configurable in `dolmos.toml`
  (a string or a list), on a test contract (`@custom:dolmos`) or on the command line,
  with a warning for the entries that match no target function

### Changed

- `--gas-model metered`: `--tx-gas-limit` no longer applies to `setUp()` and to the
  deployment of the test contract, which get `--setup-gas-limit` (default `2**30`).
  A run that lowers `--tx-gas-limit`, e.g. to test without a state gas reservoir,
  now gives `setUp()` the default unless `--setup-gas-limit` is set too.
- `--gas-model metered`: a frame whose gas is symbolic makes one out-of-gas path
  instead of one per instruction where it may run out of gas. The path is created
  when the frame ends, and its condition is that the frame lacked gas for one of its
  instructions. A contract of a few kilobytes called with a symbolic amount of gas
  now takes a second; it did not finish before.

### Fixed

- `--gas-model metered`, Amsterdam: a `CREATE` or `CREATE2` to an address that
  already exists, such as a counterfactual account funded before its deployment, no
  longer pays the state gas of a new account (EIP-8037). The account is charged once
  its address is known, after the balance of the creator is checked, and before the
  gas of its frame is set aside.
- `--gas-model metered`: when the gas of a creation is symbolic and may not cover
  the deposit of its code, the path splits, and the failure of the creation is
  explored. It was assumed to succeed, with a warning.
- `--gas-model metered`: a `JUMP`, or a `JUMPI` whose condition is concrete, pays for
  the `JUMPDEST` where it lands. The gas of a path was one short per jump taken.
- `--gas-model metered`: a jump to the first instruction of the code (pc 0) fell
  through to the next instruction, since a jump lands on its `JUMPDEST`.
- `--gas-model metered`: a `CALL` with value that is not made, for lack of balance,
  gives the stipend back with the gas of the call. It kept 2300 gas.
- `CREATE2` with an empty initcode no longer stops the path with a Z3 error.
- Code that starts with `0xEF` is rejected at its creation, from London (EIP-3541).
- A creation collides with an account that has a nonce and no code (EIP-684), and
  the nonces changed by a frame that fails are restored: a creation that fails leaves
  no nonce at its address, and the creator of a reverted frame keeps its nonce.
- `--gas-model metered`: an account with a nonce and no balance exists. Sending value
  to it, or selfdestructing to it, was charged as the creation of an account.
- `--gas-model metered`: a precompile called with a concrete input pays its exact
  cost. `MODEXP` was charged its minimum, and the BLS12-381 and `P256VERIFY`
  precompiles nothing.
- A `CALLCODE` whose value exceeds the balance of the caller is not made. A path
  where it succeeded was also explored.
- The opcode `0xEF` halts its frame as an invalid opcode; the path stopped with
  an error.
- The limits of the EVM that make a frame or a creation fail are enforced:
  - the stack holds 1024 words: a push on a full stack halts the frame
  - code over 24576 bytes is not stored (EIP-170), 65536 from Amsterdam (EIP-7954),
    and a creation whose initcode is over twice that halts its creator, from Shanghai
    (EIP-3860). `--code-size-limit` sets another limit. The test contract itself is
    not limited
  - a creator whose nonce is at its maximum cannot create (EIP-2681)
  - a creation that is not made, for lack of balance, no longer increments the nonce
    of its creator
- `--gas-model metered`: the address of a created account is warm after `CREATE` or
  `CREATE2` (EIP-2929). The first call to a contract that was just created, such as
  the initialization of a proxy by its factory, was charged a cold access.
- `--gas-model metered`, Amsterdam: a warning tells when the transactions have a
  state gas reservoir, which is the case with the default `--tx-gas-limit`.
- `--gas-model metered`: a `CREATE`, a `SELFDESTRUCT` or a `CALL` with value whose
  account has no balance yet no longer stops the path with `Z3 expression expected`.
  It happened as soon as the balance of the account had never been written.
- invariant testing: `targetSender` and `excludeSender` with symbolic addresses, such as
  those of `makeAddr`, no longer make dolmos ignore the whole invariant testing context
  (target contracts and selectors included)

## [0.5.0] - 2026-12-04

### Added

- `--evm-version amsterdam` (alias `glamsterdam`): the execution layer of the
  Glamsterdam upgrade, as listed in EIP-7773 in December 2026. It is not the default:
  without a version, dolmos still executes against `osaka`. See
  [docs/glamsterdam.md](docs/glamsterdam.md)
  - `SLOTNUM` (EIP-7843): the slot number is a symbolic `uint64`
  - `DUPN`, `SWAPN` and `EXCHANGE` (EIP-8024), with their immediate byte
  - ETH transfer logs (EIP-7708) for `CALL`, `CREATE`, `CREATE2` and `SELFDESTRUCT`
  - `SELFDESTRUCT` no longer burns the balance of a deleted account (EIP-8246)

- `--gas-model metered`: gas is measured. Instructions are charged according to the
  gas schedule of the EVM version, calls give at most 63/64 of the gas left plus the
  stipend, a frame that cannot pay halts with an out-of-gas error, and `gasleft()`
  returns the gas left. Amounts that depend on symbolic values are symbolic, and the
  path splits when the frame may or may not have enough gas. The default,
  `--gas-model symbolic`, is the previous behavior. See [docs/gas.md](docs/gas.md)
  - schedules for Berlin to Osaka, and for Amsterdam: the state access repricing of
    EIP-8038 and the state gas of EIP-8037, with its reservoir
  - `--tx-gas-limit GAS`, the gas of each transaction (default `2**30`)
  - `--gas-params NAME=VALUE,...`, to override the costs of the schedule: those of
    EIP-8037 and EIP-8038 are not final

### Changed

- before Amsterdam, the opcodes `0x4b`, `0xe6`, `0xe7` and `0xe8` halt the frame with
  an invalid-opcode error, as on a node, instead of stopping the path with
  `Unsupported opcode`

### Fixed

- `forge build` is run with `--no-lint` when forge supports it: recent forge versions
  lint the project after the build, and fail the build when the linter does even though
  the compilation succeeded, which stopped dolmos with `Build failed`

## [0.4.0] - 2026-11-26

### Added

- `--keccak-exhaustive-bits K` (disabled by default): when the preimage of a symbolic
  keccak256 has at most `K` free bits (`keccak256(abi.encode(uint8 x))`, a
  `mapping(uint8 => ...)` slot, a masked value), the queries define the hash by cases
  on its `2^K` possible preimages, computed natively. They are then exact on this hash:
  no counterexample relying on a wrong hash value, and properties that depend on the
  value of the hash can be proved. See [docs/keccak-sat.md](docs/keccak-sat.md)
- `dolmos.keccak_sat`: bit-precise CNF encodings of keccak256 (textbook, optimized,
  and by cofactoring on the free bits of the message), with Lean proofs of their
  equivalence with keccak-f[1600] in `proofs/keccak_sat`, and
  `benchmarks/keccak_sat.py`
- `vm.exists`, `vm.isFile` and `vm.isDir`, subject to `fs_permissions` like
  `vm.readFile` (the path must be readable, and concrete). They are used by setups
  that load an optional deployment or configuration file, which previously failed
  with `Unsupported cheat code: exists(string)`

### Changed

- keccak256 is computed with pycryptodome instead of pysha3 (`eth_hash[pycryptodome]`):
  pysha3 has no binary wheels and required a C toolchain to install dolmos (halmos#446).
  `eth_hash` still uses pysha3 if it is the only backend installed
- symbolic terms are interned (`dolmos.zfast`): each z3 term has a single Python object,
  which caches its structure (kind, declaration, arguments, size, value, simplified
  form), and terms are built with direct calls to the z3 library instead of going through
  z3py. Identical terms being identical objects, path conditions are found by identity
  instead of building and inspecting an equality term. Path exploration is 1.2 to 1.5
  times faster on the regression tests and the examples, with the same verdicts; solver
  time is unchanged. The z3 references of dead terms are no longer released by whichever
  thread runs the garbage collector, but queued and released by the thread that builds
  terms. `DOLMOS_NO_ZFAST=1` in the environment disables interning: terms are then plain
  z3py objects, as before

### Performance

- a branching condition that already timed out, on this path or on another one, is
  checked again with a reduced budget (`--solver-retry-rlimit N`, a z3 resource limit,
  100 by default; 0 gives the full `--solver-timeout-branching` to every check). Most
  branching checks time out, and the same conditions are checked again on many sibling
  paths. Only the pruning of infeasible paths is affected, not the results

### Fixed

- `InvalidJumpDestError` on a valid jump destination that follows a symbolic immutable.
  solar writes an address immutable held in a `PUSH20` with a read-modify-write of a
  32-byte word, so the 12 bytes of code after the immutable were part of a symbolic term
  when the immutable is symbolic (e.g. `vm.addr(1)`), and the `JUMPDEST`s after them were
  not found. The code of a contract is now split into its concrete and symbolic parts
  when it is deployed (halmos#608)
- the values of the symbolic storage (`svm.enableSymbolicStorage`) are part of the
  counterexamples, which were printed as `∅` when they only depended on the storage:
  scalar slots as `storage_<address>_<slot>_0_0_00 = <value>`, and the entries of
  mappings that the query reads as `storage_<address>_..._00[<key>]... = <value>`, with
  the models of yices and z3. They are also in the JSON output, and listed under "Other
  symbols" with `--pretty-counterexamples` (halmos#577)
- the counterexamples tell which function the calldata created by `svm.createCalldata`
  calls, e.g. `svm.createCalldata: Token.burn(uint256) [selector 0x42966c68]`, including
  for functions without arguments, `receive()` and `fallback()`. Only the arguments were
  printed. `--pretty-counterexamples` already decoded these calls (halmos#374)
- `--function` and `--match-test` in a contract annotation (`/// @custom:dolmos
  --function verify_`) select the tests of the contract: annotations are now processed
  before the tests are selected. The command line still takes precedence (halmos#184)
- a segmentation fault when Python's garbage collector, running in a solver thread,
  released z3 terms while the main thread was inside a z3 call: z3 now queues these
  releases (`Z3_enable_concurrent_dec_ref`)
- a `CALL` with a nonzero value in a static context (EIP-214) now halts the frame
  exceptionally, as `SSTORE`, `LOG`, `CREATE` and `SELFDESTRUCT` already did. The value
  was transferred. With a symbolic value, the nonzero case is a separate path

## [0.3.0] - 2026-11-09

### Added

- invariant testing through proxies (halmos#553): an ERC-1967 proxy found after
  `setUp` is called with the ABI of its implementation (read once from the
  implementation slot, upgrades during the run are not followed), and forge-std's
  `targetInterfaces()` gives the ABI to use for any address, e.g. a proxy with a
  non-standard layout (`targetInterface(FuzzInterface(proxy, ["Impl"]))`). The target
  functions panel shows the ABI used, e.g. `Proxy @ 0x… (as Impl)`. The detection of
  ERC-1967 proxies is enabled by default, and disabled with `--no-detect-proxies` or
  `detect-proxies = false` in `dolmos.toml`; `targetInterfaces()` always applies.
  Boolean options enabled by default accept `--name` and `--no-name` on the command
  line and in `@custom:dolmos` annotations

- `vm.toString` for `address`, `bytes`, `bytes32`, `bool`, `uint256` and `int256`, with
  foundry's formatting (checksummed addresses, lowercase hex, signed decimals), e.g.
  for forge-std's `bound(int256, int256, int256)`, which logs its result with it.
  Symbolic values are converted exactly for `bytes` and `bytes32`, exactly up to the
  case of the letters for `address`, with one path per value for `bool`; for `uint256`
  and `int256`, whose length depends on the value, the result is approximated by a
  string of digits of the maximal length, and a warning is printed (halmos#565)
- addresses in counterexamples are annotated with what is known about them: their
  label, set by `vm.label` (also on symbolic addresses, resolved with the values of the
  counterexample), and the contract deployed there, e.g.
  `p_user_address_… = 0xa11ce (alice)`; with `--pretty-counterexamples`, labels are
  added to the existing hints (halmos#447)
- `vm.getLabel`, which returns the latest label of an address, or
  `unlabeled:<address>` as in foundry

### Fixed

- counterexamples were empty when the solver answers `(get-model)` with equalities,
  `(= p_x_uint256_… #b…)`, instead of `define-fun` (e.g. models saved in smt files):
  both formats are parsed (halmos#449)
- solver failures are described instead of `solver_output.error=''
  (solver_output.returncode=-4)`: a negative return code is named after the signal
  that killed the solver, with the likely cause (e.g. SIGILL: a solver binary built
  for another CPU; SIGKILL: out of memory), or on Windows after the exception code
  (e.g. 0xC000001D, illegal instruction), along with the solver and its stderr
  (halmos#580)
- a counterexample printed by a solver thread while the status line starts or stops
  could crash the callback (`AttributeError: 'cell' object has no attribute
  '_FileProxy__buffer'`): the solver callbacks and the status changes are serialized,
  and the replaced stdout proxies are kept alive (halmos#557)
- `vm.addr` could return the address of a deployed contract, so a counterexample
  could sign a message "from" a contract: its result is now above `2**64`, where
  contracts are created, and differs from every concrete address with code at the
  time of the call, e.g. a contract etched at a hardcoded address (halmos#413)
- a library that links another library crashed with `non-hexadecimal number found in
  fromhex()`: the libraries linked by libraries are now deployed too, before the
  libraries that link them, and their placeholders are replaced (halmos#555)
- a RecursionError could abort a test with a deep call tree: copying the call context
  at each branch copied the whole tree of completed subcalls. The completed elements
  of the trace, which do not change, are now shared between paths, which also makes
  branching cheaper (halmos#416)
- the status line could show a frozen number of completed paths while the
  exploration went on, e.g. when every path stops at a loop bound: it now also counts
  the paths stopped at a loop bound, dropped as infeasible, or stopped by `--depth`
  (halmos#444)

- `NOT` applied to the result of a comparison (`EQ`, `LT`, `ISZERO`, ...) complements
  the 256-bit word, instead of negating it logically: `not(eq(1, 1))` is
  `2**256 - 2`, not `0` (halmos#593)
- `JUMPI` to an invalid destination with a symbolic condition halts only the path
  where the jump is taken; the fall-through path was dropped, which could hide a
  failure and report a test as passing (halmos#594)
- `ADDMOD` and `MULMOD` with a concrete zero modulus return 0 instead of crashing
  with `ZeroDivisionError` (halmos#595)
- `RETURNDATACOPY` checks `offset + size <= RETURNDATASIZE` even when `size` is 0,
  and halts exceptionally otherwise, as in the EVM (halmos#596)
- every memory access expands the active memory reported by `MSIZE`, reads
  included: `MLOAD`, `KECCAK256`, `LOG*`, the source of `MCOPY`, the input of
  `CREATE*` and `*CALL`, and the output region of `*CALL` whatever the size of the
  return data. A call with a huge output size therefore runs out of gas, as in the
  EVM, instead of succeeding (halmos#597)
- artifacts that forge writes to a subdirectory of the build output to resolve a
  name conflict (e.g. `out/nested/A.sol/Token.json` when `src/A.sol` and
  `src/nested/A.sol` both define `Token`) are no longer ignored: their test contracts
  are run, their contracts are named in traces, libraries are linked from them, and
  `vm.getCode` finds them from a source path such as `src/nested/A.sol:Token` (a
  bare file name matching several artifacts is an error, as in foundry). A contract
  name alone, e.g. `svm.createCalldata("IERC20")`, still resolves to the top-level
  artifact when nested artifacts share its name (halmos#582)

## [0.2.0] - 2026-10-16

### Added

- file cheatcodes `vm.readFile`, `vm.readFileBinary`, `vm.parseBytes` and
  `vm.projectRoot`, e.g. to deploy Huff bytecode read from a file; reads honor
  `fs_permissions` from `foundry.toml` with foundry's semantics, and
  `vm.parseBytes` accepts exactly what foundry accepts (halmos#213)
- `vm.expectRevert` (all overloads, including the reverter address and `count`
  variants), `vm.expectPartialRevert`, `vm.expectEmit` and
  `vm.expectEmitAnonymous` (including the emitter address and `count` variants),
  with foundry's semantics; symbolic revert data and event fields are matched
  symbolically and a counterexample is reported when an expectation can be
  violated (halmos#409)
- multiple setup states: when `setUp()` has several feasible successful paths,
  each test and each invariant test sequence is run from every one of them,
  instead of failing with "Multiple paths were found in setUp()" (halmos#186)
- experimental: `--dump-lassos DIR` exports each loop that reaches the unrolling
  bound as a lasso program, and `--pasttel BINARY` analyses it with PaSTTeL
  (termination proof with a ranking function, or non-termination). Lassos use
  a small-constants encoding by default, because PaSTTeL computes with doubles
  and is unsound on 2^256 constants; `--lasso-exact-constants` gives the exact
  encoding. See docs/loop-termination.md
- `SELFDESTRUCT` opcode, with the EIP-6780 (Cancun) semantics: the balance is sent to
  the beneficiary and the frame halts; the account (code, storage, balance, nonce) is
  deleted at the end of the transaction only if it was created in that transaction;
  forbidden in static contexts (halmos#411). With `BLOBHASH` and `BLOBBASEFEE`
  (0.1.0), and `TLOAD`, `TSTORE` and `MCOPY` inherited from halmos, every opcode
  introduced by Cancun is supported (halmos#290)
- EVM version setting, `--evm-version VERSION` (also usable in `dolmos.toml` and
  `@custom:dolmos` annotations): opcodes introduced after the selected fork are invalid,
  and `SELFDESTRUCT` deletes the account unconditionally before Cancun. Defaults to the
  `evmVersion` the test contract was compiled for (foundry's `evm_version`), or to the
  latest supported fork, `osaka` (halmos#128)
- `--pretty-counterexamples` (`-pcex`) prints counterexamples that can be acted upon; see
  docs/pretty-counterexamples.md:
  - test arguments decoded with the ABI of the test, with the lengths of dynamic values
    applied and values rendered by type (decimal, checksummed addresses, strings)
  - `bytes` holding calldata decoded with the ABIs of the compiled contracts, and calls
    made with calldata built by `svm.createCalldata` listed (halmos#369)
  - `bytes4` values rendered as selectors, `0x00000000` as the empty selector of plain
    ether transfers (halmos#419)
  - invariant call sequences with concrete senders, values, arguments and timestamps
  - a forge test replaying each counterexample
  - duplicate counterexamples hidden, and counted (halmos#398)
  - potentially invalid counterexamples relying on the approximation of `EXP` checked
    against the real exponentiation: they are confirmed, replaced by a valid one, or
    proven spurious; otherwise the reason is printed (halmos#280)

### Fixed

- `--early-exit` no longer reports the queries cancelled after the first counterexample as
  solver errors (`executor has been shutdown`), nor saves them as failed queries
  (halmos#398)
- SHA256, RIPEMD160 and MODEXP precompiles with symbolic input no longer crash
  with a z3 sort mismatch (input sizes were given in bytes instead of bits).
  Concrete inputs are now evaluated exactly; MODEXP follows EIP-198 (zero-padded
  input, output on `len(M)` bytes) and EIP-7823 (lengths above 1024 bytes make
  the call fail), and its symbolic model guarantees `result < M` (halmos#402)
- storage slots written as precomputed keccak256 literals (e.g. constant-folded by the
  via-IR optimizer in a constructor) and read through SHA3 at runtime now hit the same
  storage cell, instead of reading zero and reporting a false counterexample; applies to
  both storage layouts (halmos#579)
- counterexamples relying on keccak256 values that differ from the real hash function
  (keccak256 is uninterpreted, so the solver could pick e.g. `x = 0` and assume that its
  hash is the key of a storage entry) are no longer reported as valid. The real hashes of
  the preimages chosen by the model are added to the query, which is solved again, up to
  `--keccak-refinement-rounds` times (default 3, 0 disables the check); a counterexample
  that still disagrees is reported as potentially invalid (halmos#562)
- on Windows, `--solver-command` with a path such as `C:\solvers\z3.exe` is no
  longer mangled (backslashes were parsed as shell escapes); quotes still group words
- on Windows, `vm.readFile` no longer falls back to foundry's default `fs_permissions`
  when `forge config` writes non-ascii output, and `fs_permissions` paths are matched
  case-insensitively, as by foundry

## [0.1.0] - 2026-09-22

First release of dolmos.

### Added

- CREATE address derivation from `keccak256(rlp([sender, nonce]))` and account
  nonces (EIP-161), so that CREATE3-style address prediction matches execution
- nonce cheatcodes: `vm.getNonce`, `vm.setNonce`, `vm.setNonceUnsafe`,
  `vm.resetNonce`
- opcodes `CLZ` (EIP-7939, halmos#586), `BLOBHASH` and `BLOBBASEFEE` (EIP-4844)
- experimental Vyper support: Vyper test contracts, Solidity tests targeting
  Vyper contracts, `@custom:dolmos` annotations in docstrings,
  `--invalid-as-failure` (halmos#154)
- `dolmos.toml` configuration file and `@custom:dolmos` annotations
  (`halmos.toml`, `@custom:halmos` and `HALMOS_ALLOW_DOWNLOAD` remain accepted)
- PyPI package and Docker image `ghcr.io/dowsers/dolmos`

### Changed

- command, Python package and symbolic variable prefix renamed from `halmos` to
  `dolmos`; downloaded solvers are cached in `~/.dolmos/solvers`

### Fixed

- Vyper artifact lookup in the forge cache on Windows
- builds with forge ≥ 1.8: `dynamic_test_linking` is disabled when dolmos runs
  `forge build`, since it rewrites `new C()` into unsupported `vm.deployCode`
  calls

[Unreleased]: https://github.com/Dowsers/dolmos/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/Dowsers/dolmos/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/Dowsers/dolmos/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/Dowsers/dolmos/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/Dowsers/dolmos/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/Dowsers/dolmos/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Dowsers/dolmos/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Dowsers/dolmos/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Dowsers/dolmos/releases/tag/v0.1.0
