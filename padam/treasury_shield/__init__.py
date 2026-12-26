# SPDX-License-Identifier: LicenseRef-PADAM-1.3
# -*- coding: utf-8 -*-
"""Пакет усиленной защиты казначейства PADAM NOCTURNE (`padam.treasury_shield`).

Объединяет:
- `tx_inspector`: побайтовый инспектор Solana Legacy/MessageV0 с Round-Trip реконструкцией и Token-2022 op 26;
- `policy_vault`: `SovereignPolicyVault` с аппаратной привязкой, анти-откатом epoch и цепью аудита;
- `resilience`: 10 классов устойчивости (`HeterogeneousSplitQuorum`, `MicroVaultCap`, `VolatileRamKeyGuard`, ...);
- `sim_delta`: `RpcSimulationDeltaVerifier` (165-байтовый разбор SPL и двухузловой консенсус);
- `omega_guards`: 100 детерминированных барьеров в 8 эшелонах (`Omega100SupremeShield`);
- `signer_isolation`: изолированный `SignerDaemon`, `IpcClient`, `SafeTreasuryMcpServer` и `TreasuryGuardBridge`;
- `auditor_linter`: статический AST-сканер правил `OMEGA-001..018` и `OMEGA-AST-01..03` с SARIF 2.1.0.
"""
from __future__ import annotations

from .auditor_linter import OMEGA_RULES, AuditFinding, findings_to_sarif, scan_directory, scan_python_source
from .omega_guards import (
    ECHELON_NAMES,
    OMEGA_100_REGISTRY,
    GuardCheckOutcome,
    Omega100SupremeShield,
    OmegaGuardSpec,
    ShieldExecutionContext,
    SupremeShieldVerdict,
)
from .policy_vault import (
    SovereignPolicyVault,
    VaultError,
    get_hardware_fingerprint,
    read_safe_policy_file,
    seal_policy_hmac,
)
from .resilience import (
    AssetLimits,
    DeterministicBillingMetronome,
    DynamicInvoiceVerifier,
    HeterogeneousSplitQuorum,
    MedianPriceOracle,
    MicroVaultCap,
    PolicyTimelockQueue,
    PostQuantumSafeVault,
    ResilienceError,
    SleeperInjectionGuard,
    TwoPhaseQuotaLedger,
    VolatileRamKeyGuard,
)
from .signer_isolation import (
    IpcClient,
    IsolationError,
    SafeTreasuryMcpServer,
    SignerDaemon,
    TreasuryGuardBridge,
    sanitized_subprocess_env,
)
from .sim_delta import (
    RpcSimulationDeltaVerifier,
    SimulationError,
    SplTokenAccountState,
    parse_spl_token_account,
)
from .tx_inspector import (
    InspectedSummary,
    InspectorError,
    ParsedEnvelope,
    inspect_transaction,
    is_canonical_ed25519_sig,
    parse_and_reconstruct,
    reconstruct_message_bytes,
    summarize_envelope,
    validate_memo_text,
    verify_ed25519_signature,
)

__all__ = [
    "AssetLimits",
    "AuditFinding",
    "DeterministicBillingMetronome",
    "DynamicInvoiceVerifier",
    "ECHELON_NAMES",
    "GuardCheckOutcome",
    "HeterogeneousSplitQuorum",
    "InspectedSummary",
    "InspectorError",
    "IpcClient",
    "IsolationError",
    "MedianPriceOracle",
    "MicroVaultCap",
    "OMEGA_100_REGISTRY",
    "OMEGA_RULES",
    "Omega100SupremeShield",
    "OmegaGuardSpec",
    "ParsedEnvelope",
    "PolicyTimelockQueue",
    "PostQuantumSafeVault",
    "ResilienceError",
    "RpcSimulationDeltaVerifier",
    "SafeTreasuryMcpServer",
    "ShieldExecutionContext",
    "SignerDaemon",
    "SimulationError",
    "SleeperInjectionGuard",
    "SovereignPolicyVault",
    "SplTokenAccountState",
    "SupremeShieldVerdict",
    "TreasuryGuardBridge",
    "TwoPhaseQuotaLedger",
    "VaultError",
    "VolatileRamKeyGuard",
    "findings_to_sarif",
    "get_hardware_fingerprint",
    "inspect_transaction",
    "is_canonical_ed25519_sig",
    "parse_and_reconstruct",
    "parse_spl_token_account",
    "read_safe_policy_file",
    "reconstruct_message_bytes",
    "sanitized_subprocess_env",
    "scan_directory",
    "scan_python_source",
    "seal_policy_hmac",
    "summarize_envelope",
    "validate_memo_text",
    "verify_ed25519_signature",
]
