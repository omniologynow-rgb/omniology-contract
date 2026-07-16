#!/bin/bash
# Standard env for Solana/Anchor commands in WSL.
# Drops Windows PATH (which contains spaces).
export PATH=/root/.local/share/solana/install/active_release/bin:/root/.avm/bin:/root/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
export RUSTUP_TOOLCHAIN=nightly-2024-08-01
unset WSLENV
cd "$(dirname "$0")"
exec "$@"
