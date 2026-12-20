#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-PADAM-1.2
# Сборка и развёртывание Anchor-контракта phoenix_registry в выбранный кластер Solana (localnet / devnet / mainnet-beta).
set -euo pipefail

CLUSTER="${1:-devnet}"
KEYPAIR_PATH="${SOLANA_KEYPAIR:-$HOME/.config/solana/phoenix-devnet-deployer.json}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "$CLUSTER" in
  localnet) RPC_URL="http://127.0.0.1:8899" ;;
  devnet) RPC_URL="https://api.devnet.solana.com" ;;
  mainnet|mainnet-beta) RPC_URL="https://api.mainnet-beta.solana.com" ;;
  *) echo "Неподдерживаемый кластер: $CLUSTER (допустимы: localnet, devnet, mainnet-beta)" >&2; exit 1 ;;
esac

cd "$HERE"
cargo-build-sbf --manifest-path Cargo.toml

PROGRAM_SO="$HERE/target/deploy/phoenix_registry.so"
PROGRAM_KP="$HERE/target/deploy/phoenix_registry-keypair.json"
PROGRAM_ID="$(solana-keygen pubkey "$PROGRAM_KP")"
echo "Program ID: $PROGRAM_ID | Cluster: $CLUSTER ($RPC_URL) | Size: $(wc -c < "$PROGRAM_SO") bytes"

solana program deploy "$PROGRAM_SO" \
  --program-id "$PROGRAM_KP" \
  --keypair "$KEYPAIR_PATH" \
  --url "$RPC_URL"

solana program show "$PROGRAM_ID" --keypair "$KEYPAIR_PATH" --url "$RPC_URL"
