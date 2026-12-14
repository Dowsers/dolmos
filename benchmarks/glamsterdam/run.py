"""
Runs the Glamsterdam benchmark: each case under Osaka and under Amsterdam.

    python run.py [case ...]

A case shows a regression when its property holds under Osaka and is violated under
Amsterdam. The controls hold under both.
"""

import logging
import sys
import time

import cases
from cases import FRESH, HOLDER

# name: (case, whether a regression is expected)
CASES = {
    "forwarder": (lambda evm: cases.forwarder(evm, FRESH), True),
    "forwarder-control": (lambda evm: cases.forwarder(evm, HOLDER), False),
    "safe": (lambda evm: cases.safe(evm, FRESH), True),
    "safe-control": (lambda evm: cases.safe(evm, HOLDER), False),
    "op-relay": (lambda evm: cases.relay(evm, "burner"), True),
    "op-relay-reservoir": (lambda evm: cases.relay(evm, "burner", None), False),
    "op-relay-eth": (lambda evm: cases.relay(evm, "bridge"), False),
    "aa-account-creation": (cases.account_creation, True),
    "uniswap-create-pair": (cases.create_pair, True),
    "passkey": (cases.passkey, False),
}

# cases whose contracts are built by a script, and skipped when they are not
NEEDS = {"passkey": (cases.passkey_built, "build_smart_wallet.sh")}


def main(names) -> int:
    # the contracts are not in a build output, and one case has a reservoir on purpose
    for logger in ("dolmos", "dolmos.unique"):
        logging.getLogger(logger).setLevel(logging.ERROR)

    failures = 0
    for name in names or list(CASES):
        case, regression = CASES[name]
        built, script = NEEDS.get(name, (lambda: True, ""))
        if not built():
            print(f"{name:22} skipped: run {script} first")
            continue
        verdicts = {}
        for evm in ("osaka", "amsterdam"):
            start = time.time()
            verdict = verdicts[evm] = case(evm)
            status = "holds" if verdict.holds else "VIOLATED"
            never = "" if verdict.reached else " (never succeeds)"
            print(
                f"{name:22} {evm:10} {status:9} {verdict.paths:4} paths"
                f" {time.time() - start:6.1f}s  {verdict.witness}{never}",
                flush=True,
            )
        expected = verdicts["osaka"].holds and verdicts["osaka"].reached
        expected = expected and verdicts["amsterdam"].holds != regression
        if not expected:
            failures += 1
            print(f"{name}: UNEXPECTED")
    return failures


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1:]) else 0)
