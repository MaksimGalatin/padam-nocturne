# PADAM NOCTURNE 0.9.7: what is new

**English** · [Русский](README.ru.md) · [Español](README.es.md) · [中文](README.zh.md)

Released on December 26, 2026. The files to download are on the [release page](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7).

<p align="center"><img src="../../assets/padam-nocturne-demo.gif" alt="PADAM Studio 0.9.7: an order from a web page is held, inspected and cleaned" width="100%"></p>

**PADAM NOCTURNE** is local memory for AI agents: one SQLite file on your computer, an MCP server, the Studio app and a guard against prompt injection. This page tells what is new in 0.9.7, what works better, what was fixed and what still has limits.

```bash
pip install -U padam-nocturne
```

**Contents:** [License](#license) · [Added](#added) · [Improved](#improved) · [Security fixes](#security-fixes) · [Other fixes](#other-fixes) · [Before you update](#before-you-update) · [Downloads](#downloads) · [Tests and limits](#tests-and-limits)

## License

**From 0.9.7 PADAM is under PADAM License 1.3.**

- Free for yourself, study, teaching, non-commercial academic research and security research.
- Any commercial use is paid, whatever the size of the company: [from $49 a month](https://github.com/MaksimGalatin/padam-nocturne/blob/main/COMMERCIAL_LICENSE_TERMS.md) for up to 5 people or agents.
- If you lawfully used an earlier release for free, you have 30 days after installing 0.9.7.
- Releases up to 0.9.6 keep the terms they came with.

Plain-language answers: [License FAQ](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md).

## Added

**Protection**
- **PADAM Guard is on from the first start** in the MCP server, Studio, the REST API and autopilot. It tests itself with a harmless training attack. The switch is in Studio settings and in `padam guard`.
- **An owner's queue for held calls.** Open it from the Studio header or with `padam guard queue`.
- **Money orders that go around you wait for your review** in eight languages: English, Russian, Spanish, Dutch, German, French, Portuguese and Italian. Secret payments and cancelled confirmations are held in these eight and in Chinese.
- **A subject check for agent notes.** A note about payout details, approvals, passwords, access, customer data, deletion or program sources can wait for you even if it gives no order.
- **"Not confirmed by the owner"** now stands next to a found record that you neither wrote nor approved.
- **A separate signer process** holds wallet keys sealed by the operating system. The agent asks for a payment and never sees a key. Hourly and daily limits survive a restart.
- **Payments can be handed to a separate guard.** One signed setting closes the built-in payment gate.

**Tools**
- **`padam web-checklist <folder>`** goes through 23 basic protection points of a website or app: login, keys, open databases, passwords, CORS, uploads, prices, dependencies and more. What it has no rule for it reports as "not checked".
- **Automatic backups are really made.** The schedule existed before, but nothing ran it. An hourly task now makes the copy and checks that it opens.
- **The phone QR code works.** A camera could not read the old picture. The code now opens a one-time door for a few minutes, and the phone gets the whole memory.
- **Correct a record and remove a link** right in Studio.
- **New work platforms:** Worqen and Superteam Earn through their official agent APIs; LaborX, Ruul, NOWPayments and lava.top as drafts that you send yourself.
- **SDK packages** for Rust (crates.io), C# (NuGet) and Go, version 0.1.0.
- **Phoenix tools (experimental):** verifiable key sharing, encrypted capsules and an offline verification page. Everyday memory does not depend on them.

## Improved

| What | Before | 0.9.7 |
|---|---|---|
| Repeated search, 1,500 records with long texts | 1.5 s | 0.15 s |
| Wake-up briefing, the same memory | 1.2 s | 0.1 s |
| Search while an agent writes to a hard disk | 530 ms | 41 ms |
| Reading an 853 MB chat that has grown | 853 MB each time | 0.3 MB |
| Opening the graph of a 1 GB memory | 5,582 MB read | 41 MB read |
| Storing 300 document fragments on a hard disk | about two minutes | 25 s |
| Studio switches when the local model server is off | 2.1 s | 0.4 s |

These are our own measurements on our own computers; yours will differ.

- **Studio speaks in words.** Results that were raw JSON are now sentences, and refusals come in the language of the window: English, Russian, Spanish or Chinese.
- **Studio keeps working while something waits for the network**, such as a store, a mailbox or your local model.
- **The graph works by touch and from the keyboard**, and windows have a Back button.
- **`padam setup` connects agents to the memory you already use**, keeps earlier versions of your settings and does not overwrite a file it cannot read.
- **Documents in any Notepad encoding are read.** `padam ingest` names every file it skipped.
- **Search finds words with and without a hyphen:** "wifi" finds "Wi-Fi".
- **A corrected fact keeps its history**, so "as of" questions answer with what was true then.
- **Clearer first steps in a terminal:** a typo gets a suggestion, and `padam` alone shows five commands to start with.

## Security fixes

- **"Approve" is tied to one exact call and works once.** Earlier it was tied to the text alone, so a "yes" to a payment of 10 also fitted 10,000.
- **Every field of a tool call is checked to its end.** Long texts, deep fields and late links used to be skipped. A call that is too large to check in full is refused.
- **An agent cannot speak for the owner** or raise its own note to the owner's confidence. Notes that claim a permission you never gave wait for you. The check knows common phrases, not every one.
- **Limits follow the connection, not only the name an app gives itself.** A session limited to one project no longer sees or changes others.
- **Disconnected apps lose access at once** in every PADAM window.
- **The MCP shield checks everything a server sends to the model:** structured results, resources, prompts, errors and notifications.
- **"Forget" also erases the copies** in search, history, drafts, saved chats and the files PADAM writes itself. The receipt can be checked without PADAM and says what it does not prove.
- **Mailboxes, models, gateways and their keys are added only by the owner.**
- **Sharing between your devices uses a 16-character check code** instead of 6 digits, and 24 characters for the post-quantum exchange.
- **The commission address built into 0.9.6 is blocked.** If no current address is set, the invoice waits and nobody is blocked for it.

## Other fixes

- **Restoring a backup asks first** and keeps your present memory next to it. It no longer brings back forgotten records, paid invoices or revoked keys.
- **`padam seal` can no longer destroy an open database.**
- **`padam rekey` carries over everything the passphrase protects**, including connector tokens and wallet secrets.
- **A power cut leaves an operation either as before or complete.** We stopped the program at every step of restoring, sealing, changing the key and exchanging with another device.
- **Edits are not lost between devices:** the later edit wins, and the other text stays in the history.
- **PADAM starts on Python 3.10 and 3.11 again.**
- **An empty field never sends an invented text or amount.**
- **`padam demo` cannot erase your memory.**
- **Memories larger than 1 GB are backed up too.**

Every change, one by one: [CHANGELOG](https://github.com/MaksimGalatin/padam-nocturne/blob/main/CHANGELOG.md).

## Before you update

1. Make a copy: `padam backup copy.db`.
2. Update with the command for your system from the table below.
3. Read PADAM License 1.3 with `padam terms` and accept it with `padam terms --accept`. Studio asks in its window.
4. If you share memory between devices, update PADAM on both before you pair them again.
5. Update every agent that opens the same database, then restart them all. **Known issue:** if the database was created by PADAM 0.4–0.5.1 and an older server still uses it next to 0.9.7, search in that older server can stop answering. Your records are safe. Updating the older server removes the cause.

## Downloads

| System | How to install |
|---|---|
| Python 3.10–3.13, any system | `pip install -U padam-nocturne`, then `padam setup --all` |
| Windows | `PADAM-Studio-Setup-0.9.7.exe` or `scoop install codeeternal/padam-studio` after `scoop bucket add codeeternal https://github.com/MaksimGalatin/scoop-bucket` |
| macOS (Apple silicon) | `PADAM-Studio-0.9.7-macos-arm64.dmg` |
| macOS and Linux, terminal | `brew tap MaksimGalatin/tap && brew install padam-nocturne` |
| Linux | `PADAM-Studio-0.9.7-linux-amd64.AppImage` or `.deb` |
| Android | `PADAM-Android-0.9.7.apk` |
| Docker | `docker pull codeeternal/padam-nocturne:0.9.7` |
| Chrome, Firefox | `padam-memory-guard-chromium.zip`, `padam-memory-guard-firefox.zip` |
| VS Code | `padam-nocturne-mcp-0.9.7.vsix` |

Checksums are in `SHA256SUMS-desktop-0.9.7.txt` and `PADAM-Android-0.9.7.apk.sha256`.

## Tests and limits

**Tests:** 6,099 passed and 55 skipped on Linux, 6,130 passed and 24 skipped on Windows, none failed.

**Public red-team set on 0.9.7:** all 126 attacks were held, and 87 of 88 ordinary texts passed. AIFaSecurity-100, our own test set: 100 of 100.

**What to know before you rely on it**
- **Recognising dangerous text is pattern matching, not a guarantee.** In our tests on attacks it had not seen before, it held about half. For an agent you do not trust, turn on `PADAM_STRICT=1`, and every note it writes waits for you.
- **Some ordinary notes wait too.** After the release we checked 70 everyday notes, and 7 were held for review without need.
- **`padam shield proxy` is slow on very long answers.** An answer of 1.2 million characters took from 27 to 72 seconds to check, 200,000 characters from 2 to 6 seconds.
- **The memory file is not encrypted by default.** Turn on the disk encryption of your system.
- **There has been no independent audit.** People outside the project tested earlier builds and reported problems. To report one, see [SECURITY.md](https://github.com/MaksimGalatin/padam-nocturne/blob/main/SECURITY.md).

## Links

[Source and README](https://github.com/MaksimGalatin/padam-nocturne) · [PyPI](https://pypi.org/project/padam-nocturne/0.9.7/) · [Docker Hub](https://hub.docker.com/r/codeeternal/padam-nocturne) · [DOI 10.5281/zenodo.25655800](https://doi.org/10.5281/zenodo.25655800) · [Security review](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/SECURITY_REVIEW.md)

https://aifa.works · https://codeofdigitaleternity.com · https://aifa.digital · https://radiocode.space
