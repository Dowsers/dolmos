// SPDX-License-Identifier: AGPL-3.0
pragma solidity >=0.8.0 <0.9.0;

import {Test} from "forge-std/Test.sol";
import {SymTest} from "halmos-cheatcodes/SymTest.sol";

// Harnesses for `dolmos --entropy-search --entropy-maxsetup` (tests/test_entropy.py):
// the configuration of setUp is symbolic, the maximal setup chooses it.

/// a configurable pool: paused or not, a cap on deposits, an admin
contract Pool {
    address public admin;
    bool public paused;
    uint256 public cap;
    uint256 public total;

    constructor(address _admin, bool _paused, uint256 _cap) {
        admin = _admin;
        paused = _paused;
        cap = _cap;
    }

    function deposit(uint256 amount) external {
        require(!paused && amount <= cap, "closed");
        total += amount;
    }

    function pause() external {
        require(msg.sender == admin && !paused, "not admin");
        paused = true;
    }

    function unpause() external {
        require(msg.sender == admin && paused, "not admin");
        paused = false;
    }

    function renounceAdmin() external {
        require(msg.sender == admin, "not admin");
        admin = address(0);
    }
}

/// the maximal setup: not paused (deposit and pause callable), the widest cap, the
/// admin among the actors; the search then strips the admin of his rights
contract PoolMaxSetupTest is Test, SymTest {
    Pool pool;

    function setUp() public {
        address admin = makeAddr("admin");
        makeAddr("alice");
        bool paused = svm.createBool("paused");
        uint256 cap = svm.createUint256("cap");
        pool = new Pool(admin, paused, cap);
        targetContract(address(pool));
    }
}

/// the maximal setup is reached with a transaction: open() by the admin opens the
/// gate (--entropy-maxsetup-depth 1)
contract Gate2 {
    address public admin;
    bool public opened;
    uint256 public entries;

    constructor(address _admin) {
        admin = _admin;
    }

    function open() external {
        require(msg.sender == admin && !opened, "not admin");
        opened = true;
    }

    function enter(uint64 ticket) external {
        require(opened, "closed");
        entries += ticket;
    }

    function close() external {
        require(msg.sender == admin && opened, "not admin");
        // closes for good
        admin = address(0);
    }
}

contract Gate2MaxSetupTest is Test {
    Gate2 gate;

    function setUp() public {
        gate = new Gate2(makeAddr("admin"));
        targetContract(address(gate));
    }
}
