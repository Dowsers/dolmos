// SPDX-License-Identifier: AGPL-3.0
pragma solidity >=0.8.0 <0.9.0;

// Harnesses for `dolmos --entropy-search` (tests/test_entropy.py): no test functions,
// only setUp; the targets are the contracts deployed by setUp.

/// lock() by the owner freezes everything: nothing is callable after it
contract Lock {
    address public owner;
    bool public locked;
    uint256 public cap = 1000;
    uint256 public total;

    constructor(address _owner) {
        owner = _owner;
    }

    function lock() external {
        require(msg.sender == owner && !locked);
        locked = true;
    }

    function setCap(uint8 c) external {
        require(!locked);
        cap = c;
    }

    function deposit(uint256 amount) external {
        require(!locked && amount <= cap);
        total += amount;
    }
}

contract LockEntropyTest {
    Lock lock;

    function setUp() public {
        lock = new Lock(address(0x1234));
    }
}

/// the cap can only decrease, and enter(x) needs x < cap: setCap(0) leaves nothing
/// callable, which only a concrete state shows (setCap(c) is one symbolic state)
contract Gate {
    uint256 public cap = 1000;

    function setCap(uint256 c) external {
        require(c < cap);
        cap = c;
    }

    function enter(uint256 x) external view {
        require(x < cap);
    }
}

contract GateEntropyTest {
    Gate gate;

    function setUp() public {
        gate = new Gate();
    }
}

/// nothing can be made not callable but setCap: the minimum is cap = 1, where enter()
/// only takes x = 0
contract Narrow {
    uint256 public cap = 1000;

    function setCap(uint256 c) external {
        require(c >= 1 && c < cap);
        cap = c;
    }

    function enter(uint256 x) external {
        require(x < cap);
    }
}

contract NarrowEntropyTest {
    Narrow narrow;

    function setUp() public {
        narrow = new Narrow();
    }
}

/// bids close at the deadline, and withdraw() opens there: time passes, so withdraw()
/// is always callable; bid() is not callable after a bid of 2^256-1
contract Auction {
    uint256 public end = 1000;
    uint256 public best;

    function bid(uint256 amount) external {
        require(block.timestamp < end && amount > best);
        best = amount;
    }

    function withdraw() external {
        require(block.timestamp >= end);
    }
}

contract AuctionEntropyTest {
    Auction auction;

    function setUp() public {
        auction = new Auction();
    }
}

/// poke() breaks the contract for good if its call to the callee fails: only with
/// --call-failure, which makes the call fail as if the callee ran out of gas
contract Callee {
    function ping() external {}
}

contract Fragile {
    Callee callee;
    bool public broken;

    constructor(Callee _callee) {
        callee = _callee;
    }

    function poke() external {
        require(!broken);
        (bool ok,) = address(callee).call(abi.encodeCall(Callee.ping, ()));
        if (!ok) broken = true;
    }
}

contract FragileEntropyTest {
    Fragile fragile;

    function setUp() public {
        fragile = new Fragile(new Callee());
    }
}
