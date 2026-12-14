#!/bin/sh
# Builds Coinbase Smart Wallet 1.1.0 for the `passkey` cases, in vendor/smart-wallet:
# the project publishes no compiled artifact. The build has the compiler settings of
# the contract verified on mainnet (0x000100abaad02f1cfC8Bbe32bD5a564817339E72).
#
#     ./build_smart_wallet.sh
#
# SOLC is the compiler that forge uses: a version (the default) or the path of a solc.
set -e
cd "$(dirname "$0")"
if [ ! -d vendor/smart-wallet ]; then
    git clone --depth 1 --branch v1.1.0 --recurse-submodules --shallow-submodules \
        https://github.com/coinbase/smart-wallet vendor/smart-wallet
fi
cd vendor/smart-wallet
forge build src --skip test --skip script --use "${SOLC:-0.8.23}" \
    --optimize --optimizer-runs 999999 --evm-version paris
