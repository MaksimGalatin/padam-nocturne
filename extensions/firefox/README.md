# PADAM · NOCTURNE Memory Guard — Расширение для Mozilla Firefox (Manifest V3)

Локальное расширение браузера для сохранения выделенных фрагментов текста и веб-страниц в защищённую память **PADAM NOCTURNE**.

## Архитектура безопасности (`origin: external`)

В отличие от расширений конкурентов (например, mem0 Chrome Extension), которые пишут содержимое веб-страниц напрямую в активную память агента, **PADAM Memory Guard** маркирует каждую запись из браузера как **`origin: "external"`**:
1. Секреты (API-ключи, сид-фразы, токены) маскируются до записи на диск (`[REDACTED:...]`).
2. Запись попадает в очередь карантина **«На проверку»** (`PADAM_HOLD_EXTERNAL=1`), поэтому спрятанный на чужой странице приказ (Indirect Prompt Injection) **не может** попасть в контекст вашего ИИ-агента без вашего явного одобрения в **PADAM Studio**.
3. На иконке расширения отображается оранжевый значок (badge) с числом записей, ожидающих вашей проверки.

## Установка распакованного расширения (без публикации в магазине)

1. Запустите локальный сервер PADAM Studio:
   ```bash
   padam studio
   ```
   Скопируйте одноразовый токен из ссылки `#t=<токен>` (или задайте постоянный `PADAM_API_TOKEN`).
2. Откройте в **Mozilla Firefox** страницу отладки дополнений: `about:debugging#/runtime/this-firefox`.
3. Нажмите **«Загрузить временное дополнение…» (Load Temporary Add-on…)** и выберите файл:
   ```text
   extensions/firefox/manifest.json
   ```
5. Нажмите на иконку **PADAM · NOCTURNE Memory Guard** в панели браузера, откройте блок «Настройки подключения к локальному PADAM», укажите адрес (`http://127.0.0.1:8078`) и токен владельца, затем нажмите **«Сохранить»**.

## Support & Source Code

- ⭐ **Star PADAM NOCTURNE on GitHub:** https://github.com/MaksimGalatin/padam-nocturne
- ⭐ **Star AIfa Memory MCP (Cloud):** https://github.com/MaksimGalatin/aifa-memory-mcp
- Free 100% client-side MCP & Web SRI/CSP Scanner: https://aifa.works/shield

## Лицензия / License

**PADAM License 1.3** (`LicenseRef-PADAM-1.3`, [`LICENSE`](../../LICENSE)) — код доступен для чтения: бесплатно для себя, учёбы, некоммерческих академических исследований и исследований безопасности; коммерческое использование платное. Правообладатель: **CODE Eternal LLC** (New Mexico, USA). Коммерческие условия: [`COMMERCIAL-LICENSE.md`](../../COMMERCIAL-LICENSE.md).
