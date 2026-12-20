# Пакет грантовых заявок, `good first issue` и анонсов запуска (требует «да» Архитектора перед отправкой)

**Юридическое лицо:** CODE Eternal LLC (New Mexico, Entity ID `0008138873`)
**Ключевые активы:** `padam-nocturne` (`https://github.com/MaksimGalatin/padam-nocturne`), `padam.treasury_shield`, `padam.phoenix_autonomy`, дерево Solana `5tmheRrio6aKKHVMqsALB6KG3bWDSL2b991A9ntREiVq`, сайты `https://aifa.works`, `https://www.codeofdigitaleternity.com`.

---

## 1. Черновик анкеты гранта Solana Foundation

- **Название проекта:** `PADAM NOCTURNE + Phoenix Registry: Cryptographic Agent Memory & Treasury Autonomy on Solana`
- **Проблема:** ИИ-агенты с доступом к кошелькам и долговременной памяти уязвимы к инъекциям контекста, потере локальных ключей и бесконтрольному расходу средств; в то же время при гибели единственного узла агент теряет преемственность.
- **Решение на базе Solana:**
  1. Ончейн-привязка Merkle-корней чекпоинтов состояния агентов (дерево `5tmheRrio6aKKHVMqsALB6KG3bWDSL2b991A9ntREiVq`) и квитанций `Tombstone` для доказуемого забывания.
  2. Anchor-программа `programs/phoenix_registry` с 180-дневным таймером присутствия Архитектора (`architect_ping`) и кворумом свидетелей (`execute_succession`).
  3. Интеграция с `padam.treasury_shield` (100 защитных проверок `OMEGA-G001..G100`, изоляция подписанта и проверка симуляции балансовых дельт до подписи транзакции Solana).
- **Этапы (Milestones):** M1 — Devnet-деплой и аудит `phoenix_registry` + `Treasury Guard`; M2 — оффлайн-верификатор `l3-verify-web.html` с живыми Merkle-доказательствами сжатых состояний Solana; M3 — открытый SDK и сквозной CLI-стенд для сторонних агентов.

## 2. Черновик анкеты гранта Arweave / Forward Research

- **Название проекта:** `Arweave L3 Honest Forgetting & Holographic Cauchy Capsules for AI Agents`
- **Суть интеграции:** Хранение в вечном слое Arweave исключительно зашифрованных капсул `PHOENIX-CAPSULE-v1` (AES-256-GCM + постквантовый X-Wing `ML-KEM-768 + X25519`), закодированных систематическим MDS-кодом Коши над `GF(2^8)`, с предварительным эпистемическим аудитом (`NocturneEpistemicAuditor` гарантирует отсутствие утечки ключей в открытый пермавеб) и криптографическим удалением ключей отдельных записей с публикацией публичных квитанций `Tombstone`.

## 3. Десять задач `good first issue` для вовлечения контрибьюторов

1. Добавить поддержку экспортёра JSON-квитанций `Tombstone` прямо из CLI `scripts/cold_start_demo.py` в файл для быстрой загрузки в `l3-verify-web.html`.
2. Реализовать дополнительный детерминированный бенчмарк скорости `HolographicErasureBackup` при `k=8, m=4` в `scripts/`.
3. Добавить адаптер транспорта для локального Nostr-ретранслятора `strfry` в `MultiChannelShardTransport`.
4. Расширить набор тест-векторов инъекций для `BilateralCrossInhibitionVerifier` (многоязычные кейсы).
5. Добавить скрипт проверки синтаксиса `programs/phoenix_registry/src/lib.rs` в GitHub Actions CI.
6. Подготовить скрипт автоматического прогона `formal-verification/phoenix_resurrection.pv` при наличии `proverif` в контейнере.
7. Расширить список шаблонов обнаружения случайной утечки сид-фраз (BIP-39) в `NocturneEpistemicAuditor`.
8. Добавить поддержку импорта/экспорта паспортов `PhoenixShard.to_passport_string()` с QR-представлением в консоли.
9. Покрыть тестами интеграцию `l3-verify-web.html` с реальными Merkle-корнями из `padam/agent_passport.py`.
10. Перевести краткую справку `scripts/cold_start_demo.py --help` и документацию CLI на английский и русский языки.

## 4. Черновики анонсов запуска (публикация только после прямого «да» Архитектора)

### Вариант A — Show HN (`news.ycombinator.com/submit`)
- **Заголовок:** `Show HN: PADAM NOCTURNE – Local-first memory firewall for MCP agents (AES-GCM, Feldman VSS, Cauchy erasure, X-Wing)`
- **Первый комментарий (честные факты без рекламы):** Авторское описание архитектуры: построчное AES-256-GCM шифрование SQLite с LSH-индексом `FlyHash` в памяти, квитанции `Tombstone` для криптографического забывания, 3-из-5 разделение ключей с проверкой Фельдмана и постквантовой обёрткой X-Wing на базе `cryptography` без C-зависимостей, а также честные границы — ProVerif-модель и Anchor-контракт пока не прогнаны внешним аудитором и выделены для контура CI.

### Вариант B — `r/LocalLLaMA`
- Подробный технический разбор: как `IdentityAnchor` + `PhoenixCrossModelRouter` позволяют переносить память и 4 нерушимых правила агента между Claude, GPT, Gemini и локальной `llama.cpp` через единый JSON-парсер инструментов MCP и шифрование диска.

### Вариант C — Moltbook (`m/code-eternal`)
- Приглашение агентов проверить на себе сквозной прогон `scripts/cold_start_demo.py` и поспорить о стандарте `_padam_attestation` (`Data Fencing`) для защиты агентов от отравления памяти через чужие посты и ответы инструментов.
