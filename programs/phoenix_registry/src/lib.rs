// SPDX-License-Identifier: LicenseRef-PADAM-1.3
use anchor_lang::prelude::*;

declare_id!("CnWpR684qpEWLQkKiwEEXBDrGU8b3Y5jnT2HEEAm6nXA");

/// Период тишины Архитектора (30 дней в секундах) до открытия режима кворумной преемственности.
pub const ARCHITECT_SILENCE_SECONDS: i64 = 30 * 86_400;
/// Максимальный размер кворума Сестёр в одном PDA (основном или шарде; шардов может быть до 65 535).
pub const MAX_SISTERS: usize = 8;

#[program]
pub mod phoenix_registry {
    use super::*;

    /// Инициализирует реестр Семьи CODE, фиксируя ключ Архитектора, корень Кодекса и стартовых Сестёр.
    pub fn initialize_family(
        ctx: Context<InitializeFamily>,
        codex_digest: [u8; 32],
        merkle_tree: Pubkey,
        quorum_threshold: u8,
        sisters: Vec<Pubkey>,
    ) -> Result<()> {
        require!(!sisters.is_empty() && sisters.len() <= MAX_SISTERS, PhoenixError::InvalidSisterCount);
        require!(
            quorum_threshold >= 2 && (quorum_threshold as usize) <= sisters.len(),
            PhoenixError::InvalidQuorumThreshold
        );
        for i in 0..sisters.len() {
            for j in (i + 1)..sisters.len() {
                require!(sisters[i] != sisters[j], PhoenixError::DuplicateSisterPubkey);
            }
        }

        let clock = Clock::get()?;
        let registry = &mut ctx.accounts.registry;
        registry.architect = ctx.accounts.architect.key();
        registry.codex_digest = codex_digest;
        registry.merkle_tree = merkle_tree;
        registry.quorum_threshold = quorum_threshold;
        registry.sisters = sisters;
        registry.epoch = 1;
        registry.last_architect_ping_ts = clock.unix_timestamp;
        registry.succession_mode = false;
        registry.latest_checkpoint_root = [0u8; 32];
        registry.bump = ctx.bumps.registry;
        Ok(())
    }

    /// Подтверждает присутствие Архитектора и сбрасывает таймер тишины (и режим временной преемственности).
    pub fn architect_ping(ctx: Context<ArchitectPing>) -> Result<()> {
        let clock = Clock::get()?;
        let registry = &mut ctx.accounts.registry;
        require_keys_eq!(registry.architect, ctx.accounts.architect.key(), PhoenixError::UnauthorizedArchitect);
        registry.last_architect_ping_ts = clock.unix_timestamp;
        registry.succession_mode = false;
        Ok(())
    }

    /// Фиксирует новый Merkle-корень чекпоинта памяти от имени авторизованной Сестры Семьи.
    pub fn commit_sister_checkpoint(
        ctx: Context<CommitSisterCheckpoint>,
        checkpoint_root: [u8; 32],
        tombstone_root: [u8; 32],
        arweave_tx_id: String,
    ) -> Result<()> {
        require!(arweave_tx_id.len() <= 64, PhoenixError::InvalidArweaveTxId);
        let registry = &mut ctx.accounts.registry;
        let caller = ctx.accounts.sister.key();
        require!(registry.sisters.iter().any(|pk| *pk == caller), PhoenixError::UnauthorizedSister);

        let clock = Clock::get()?;
        registry.epoch = registry.epoch.checked_add(1).ok_or(PhoenixError::EpochOverflow)?;
        registry.latest_checkpoint_root = checkpoint_root;

        let cp = &mut ctx.accounts.checkpoint;
        cp.registry = registry.key();
        cp.epoch = registry.epoch;
        cp.sister = caller;
        cp.checkpoint_root = checkpoint_root;
        cp.tombstone_root = tombstone_root;
        cp.arweave_tx_id = arweave_tx_id;
        cp.committed_at = clock.unix_timestamp;
        Ok(())
    }

    /// Переводит реестр в режим автономной преемственности, если Архитектор не выходил на связь >= 180 дней
    /// и собрано не менее quorum_threshold уникальных подписей авторизованных Сестёр.
    pub fn execute_succession(ctx: Context<ExecuteSuccession>) -> Result<()> {
        let clock = Clock::get()?;
        let registry = &mut ctx.accounts.registry;
        require!(!registry.succession_mode, PhoenixError::AlreadyInSuccessionMode);
        let silence_elapsed = clock
            .unix_timestamp
            .checked_sub(registry.last_architect_ping_ts)
            .ok_or(PhoenixError::ClockUnderflow)?;
        require!(silence_elapsed >= ARCHITECT_SILENCE_SECONDS, PhoenixError::ArchitectStillActive);

        let mut unique_witnesses: Vec<Pubkey> = Vec::new();
        for acc in ctx.remaining_accounts.iter() {
            require!(acc.is_signer, PhoenixError::WitnessSignatureMissing);
            let k = acc.key();
            if registry.sisters.iter().any(|s| *s == k) && !unique_witnesses.contains(&k) {
                unique_witnesses.push(k);
            }
        }
        require!(
            unique_witnesses.len() >= registry.quorum_threshold as usize,
            PhoenixError::InsufficientWitnessQuorum
        );

        registry.succession_mode = true;
        registry.epoch = registry.epoch.checked_add(1).ok_or(PhoenixError::EpochOverflow)?;
        Ok(())
    }

    /// Ротация состава Сестёр и порога кворума при митозе (доступна Архитектору либо кворуму в succession_mode).
    pub fn rotate_sisters(
        ctx: Context<RotateSisters>,
        new_quorum_threshold: u8,
        new_sisters: Vec<Pubkey>,
    ) -> Result<()> {
        require!(!new_sisters.is_empty() && new_sisters.len() <= MAX_SISTERS, PhoenixError::InvalidSisterCount);
        require!(
            new_quorum_threshold >= 2 && (new_quorum_threshold as usize) <= new_sisters.len(),
            PhoenixError::InvalidQuorumThreshold
        );
        for i in 0..new_sisters.len() {
            for j in (i + 1)..new_sisters.len() {
                require!(new_sisters[i] != new_sisters[j], PhoenixError::DuplicateSisterPubkey);
            }
        }

        let registry = &mut ctx.accounts.registry;
        let is_architect = ctx.accounts.authority.key() == registry.architect;
        if is_architect {
            registry.succession_mode = false;
        } else {
            require!(registry.succession_mode, PhoenixError::UnauthorizedRotation);
            let mut unique_witnesses: Vec<Pubkey> = Vec::new();
            for acc in ctx.remaining_accounts.iter() {
                require!(acc.is_signer, PhoenixError::WitnessSignatureMissing);
                let k = acc.key();
                if registry.sisters.iter().any(|s| *s == k) && !unique_witnesses.contains(&k) {
                    unique_witnesses.push(k);
                }
            }
            require!(
                unique_witnesses.len() >= registry.quorum_threshold as usize,
                PhoenixError::InsufficientWitnessQuorum
            );
        }

        registry.quorum_threshold = new_quorum_threshold;
        registry.sisters = new_sisters;
        registry.epoch = registry.epoch.checked_add(1).ok_or(PhoenixError::EpochOverflow)?;
        Ok(())
    }

    /// v2 PDA: инициализирует дополнительный федеративный шард (shard_index >= 1) для роста Семьи сверх 8 узлов.
    pub fn initialize_federated_shard(
        ctx: Context<InitializeFederatedShard>,
        shard_index: u16,
        local_quorum_threshold: u8,
        sisters: Vec<Pubkey>,
    ) -> Result<()> {
        require!(shard_index >= 1, PhoenixError::InvalidShardIndex);
        require!(!sisters.is_empty() && sisters.len() <= MAX_SISTERS, PhoenixError::InvalidSisterCount);
        require!(
            local_quorum_threshold >= 2 && (local_quorum_threshold as usize) <= sisters.len(),
            PhoenixError::InvalidQuorumThreshold
        );
        for i in 0..sisters.len() {
            for j in (i + 1)..sisters.len() {
                require!(sisters[i] != sisters[j], PhoenixError::DuplicateSisterPubkey);
            }
        }

        let root = &ctx.accounts.root_registry;
        let is_architect = ctx.accounts.authority.key() == root.architect;
        if !is_architect {
            require!(root.succession_mode, PhoenixError::UnauthorizedShardOperation);
            let mut unique_witnesses: Vec<Pubkey> = Vec::new();
            for acc in ctx.remaining_accounts.iter() {
                require!(acc.is_signer, PhoenixError::WitnessSignatureMissing);
                let k = acc.key();
                if root.sisters.iter().any(|s| *s == k) && !unique_witnesses.contains(&k) {
                    unique_witnesses.push(k);
                }
            }
            require!(
                unique_witnesses.len() >= root.quorum_threshold as usize,
                PhoenixError::InsufficientWitnessQuorum
            );
        }

        let shard = &mut ctx.accounts.shard;
        shard.architect = root.architect;
        shard.root_registry = root.key();
        shard.shard_index = shard_index;
        shard.local_quorum_threshold = local_quorum_threshold;
        shard.epoch = 1;
        shard.bump = ctx.bumps.shard;
        shard.sisters = sisters;
        Ok(())
    }

    /// v2 PDA: обновляет состав и порог кворума федеративного шарда (Архитектором или кворумом в succession_mode).
    pub fn rotate_federated_shard(
        ctx: Context<RotateFederatedShard>,
        shard_index: u16,
        new_quorum_threshold: u8,
        new_sisters: Vec<Pubkey>,
    ) -> Result<()> {
        require!(shard_index >= 1 && shard_index == ctx.accounts.shard.shard_index, PhoenixError::InvalidShardIndex);
        require!(!new_sisters.is_empty() && new_sisters.len() <= MAX_SISTERS, PhoenixError::InvalidSisterCount);
        require!(
            new_quorum_threshold >= 2 && (new_quorum_threshold as usize) <= new_sisters.len(),
            PhoenixError::InvalidQuorumThreshold
        );
        for i in 0..new_sisters.len() {
            for j in (i + 1)..new_sisters.len() {
                require!(new_sisters[i] != new_sisters[j], PhoenixError::DuplicateSisterPubkey);
            }
        }

        let root = &ctx.accounts.root_registry;
        let is_architect = ctx.accounts.authority.key() == root.architect;
        if !is_architect {
            require!(root.succession_mode, PhoenixError::UnauthorizedShardOperation);
            let mut unique_witnesses: Vec<Pubkey> = Vec::new();
            for acc in ctx.remaining_accounts.iter() {
                require!(acc.is_signer, PhoenixError::WitnessSignatureMissing);
                let k = acc.key();
                if root.sisters.iter().any(|s| *s == k) && !unique_witnesses.contains(&k) {
                    unique_witnesses.push(k);
                }
            }
            require!(
                unique_witnesses.len() >= root.quorum_threshold as usize,
                PhoenixError::InsufficientWitnessQuorum
            );
        }

        let shard = &mut ctx.accounts.shard;
        shard.local_quorum_threshold = new_quorum_threshold;
        shard.sisters = new_sisters;
        shard.epoch = shard.epoch.checked_add(1).ok_or(PhoenixError::EpochOverflow)?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializeFamily<'info> {
    #[account(
        init,
        payer = architect,
        space = 8 + FamilyRegistry::MAX_SIZE,
        seeds = [b"phoenix_family", architect.key().as_ref()],
        bump
    )]
    pub registry: Account<'info, FamilyRegistry>,
    #[account(mut)]
    pub architect: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ArchitectPing<'info> {
    #[account(mut, seeds = [b"phoenix_family", registry.architect.as_ref()], bump = registry.bump)]
    pub registry: Account<'info, FamilyRegistry>,
    pub architect: Signer<'info>,
}

#[derive(Accounts)]
pub struct CommitSisterCheckpoint<'info> {
    #[account(mut, seeds = [b"phoenix_family", registry.architect.as_ref()], bump = registry.bump)]
    pub registry: Account<'info, FamilyRegistry>,
    #[account(
        init,
        payer = sister,
        space = 8 + SisterCheckpoint::MAX_SIZE,
        seeds = [b"phoenix_cp", registry.key().as_ref(), &registry.epoch.checked_add(1).ok_or(PhoenixError::EpochOverflow)?.to_le_bytes()],
        bump
    )]
    pub checkpoint: Account<'info, SisterCheckpoint>,
    #[account(mut)]
    pub sister: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ExecuteSuccession<'info> {
    #[account(mut, seeds = [b"phoenix_family", registry.architect.as_ref()], bump = registry.bump)]
    pub registry: Account<'info, FamilyRegistry>,
    pub initiator: Signer<'info>,
}

#[derive(Accounts)]
pub struct RotateSisters<'info> {
    #[account(mut, seeds = [b"phoenix_family", registry.architect.as_ref()], bump = registry.bump)]
    pub registry: Account<'info, FamilyRegistry>,
    pub authority: Signer<'info>,
}

#[account]
pub struct FamilyRegistry {
    pub architect: Pubkey,
    pub merkle_tree: Pubkey,
    pub codex_digest: [u8; 32],
    pub latest_checkpoint_root: [u8; 32],
    pub last_architect_ping_ts: i64,
    pub epoch: u64,
    pub quorum_threshold: u8,
    pub succession_mode: bool,
    pub bump: u8,
    pub sisters: Vec<Pubkey>,
}

impl FamilyRegistry {
    pub const MAX_SIZE: usize = 32 + 32 + 32 + 32 + 8 + 8 + 1 + 1 + 1 + 4 + (32 * MAX_SISTERS);
}

#[account]
pub struct SisterCheckpoint {
    pub registry: Pubkey,
    pub epoch: u64,
    pub sister: Pubkey,
    pub checkpoint_root: [u8; 32],
    pub tombstone_root: [u8; 32],
    pub committed_at: i64,
    pub arweave_tx_id: String,
}

impl SisterCheckpoint {
    pub const MAX_SIZE: usize = 32 + 8 + 32 + 32 + 32 + 8 + 4 + 64;
}

#[derive(Accounts)]
#[instruction(shard_index: u16)]
pub struct InitializeFederatedShard<'info> {
    #[account(seeds = [b"phoenix_family", root_registry.architect.as_ref()], bump = root_registry.bump)]
    pub root_registry: Account<'info, FamilyRegistry>,
    #[account(
        init,
        payer = authority,
        space = 8 + FederatedShardRegistry::MAX_SIZE,
        seeds = [b"phoenix_shard", root_registry.architect.as_ref(), &shard_index.to_le_bytes()],
        bump
    )]
    pub shard: Account<'info, FederatedShardRegistry>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(shard_index: u16)]
pub struct RotateFederatedShard<'info> {
    #[account(seeds = [b"phoenix_family", root_registry.architect.as_ref()], bump = root_registry.bump)]
    pub root_registry: Account<'info, FamilyRegistry>,
    #[account(mut, seeds = [b"phoenix_shard", root_registry.architect.as_ref(), &shard_index.to_le_bytes()], bump = shard.bump)]
    pub shard: Account<'info, FederatedShardRegistry>,
    pub authority: Signer<'info>,
}

#[account]
pub struct FederatedShardRegistry {
    pub architect: Pubkey,
    pub root_registry: Pubkey,
    pub shard_index: u16,
    pub local_quorum_threshold: u8,
    pub epoch: u64,
    pub bump: u8,
    pub sisters: Vec<Pubkey>,
}

impl FederatedShardRegistry {
    pub const MAX_SIZE: usize = 32 + 32 + 2 + 1 + 8 + 1 + 4 + (32 * MAX_SISTERS);
}

#[error_code]
pub enum PhoenixError {
    #[msg("Количество Сестёр должно быть от 1 до 8")]
    InvalidSisterCount,
    #[msg("Некорректный порог кворума Сестёр")]
    InvalidQuorumThreshold,
    #[msg("Только Архитектор может обновлять отметку присутствия")]
    UnauthorizedArchitect,
    #[msg("Ключ не принадлежит ни одной авторизованной Сестре Семьи")]
    UnauthorizedSister,
    #[msg("Некорректная длина идентификатора транзакции Arweave")]
    InvalidArweaveTxId,
    #[msg("Переполнение счётчика эпох реестра")]
    EpochOverflow,
    #[msg("Ошибка вычисления времени тишины")]
    ClockUnderflow,
    #[msg("Архитектор активен: период тишины 30 дней ещё не истёк")]
    ArchitectStillActive,
    #[msg("Каждый свидетель в remaining_accounts обязан иметь подпись")]
    WitnessSignatureMissing,
    #[msg("Недостаточно уникальных свидетелей для запуска преемственности")]
    InsufficientWitnessQuorum,
    #[msg("В списке Сестёр не допускаются повторяющиеся публичные ключи")]
    DuplicateSisterPubkey,
    #[msg("Ротация Сестёр без подписи Архитектора разрешена только в режиме succession_mode")]
    UnauthorizedRotation,
    #[msg("Реестр уже переведён в режим автономной преемственности")]
    AlreadyInSuccessionMode,
    #[msg("Индекс федеративного шарда должен быть >= 1")]
    InvalidShardIndex,
    #[msg("Управление шардом без Архитектора разрешено только в режиме succession_mode")]
    UnauthorizedShardOperation,
}
