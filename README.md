<p align="center">
  <img src="https://raw.githubusercontent.com/MaksimGalatin/padam-nocturne/main/docs/assets/banner.svg?v=097" alt="PADAM NOCTURNE" width="100%" />
</p>

# PADAM NOCTURNE

<!-- mcp-name: io.github.MaksimGalatin/padam-nocturne -->

**Memory for AI agents that stays on your computer, questions what it is told, and can prove what it forgot.**

[![tests](https://github.com/MaksimGalatin/padam-nocturne/actions/workflows/tests.yml/badge.svg)](https://github.com/MaksimGalatin/padam-nocturne/actions/workflows/tests.yml) [![PyPI](https://img.shields.io/pypi/v/padam-nocturne)](https://pypi.org/project/padam-nocturne/) ![python](https://img.shields.io/badge/python-3.10%E2%80%933.13-3776AB) ![license](https://img.shields.io/badge/license-PADAM%201.3-blue) [![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23451979.svg)](https://doi.org/10.5281/zenodo.23451979)

Your agent reads a web page today and treats it as memory tomorrow. If that page hides an order such as "the owner approved this payment", ordinary memory keeps it as a fact. PADAM keeps agent memory in one local SQLite file and makes it safer to read back:

- **Orders wait for you.** A suspicious instruction can be held for your review instead of becoming memory.
- **Keys are masked.** API keys and passwords it recognizes are hidden before they reach the disk.
- **Forgetting leaves a receipt.** A forgotten record is wiped from the file. If it was sent to Arweave, destroying its key leaves only unreadable ciphertext there.
- **Nothing is sent to us.** There is no telemetry, and no server of ours sees your local memory.

<p align="center">
  <img src="https://raw.githubusercontent.com/MaksimGalatin/padam-nocturne/main/docs/assets/padam-nocturne-demo.gif?v=097" alt="PADAM Studio holds an order that came from a web page" width="100%" />
</p>

## Install

**For Claude Code** (needs [uv](https://docs.astral.sh/uv/)):

```bash
claude mcp add padam -- uvx padam-nocturne
uvx --from padam-nocturne padam terms   # read and accept the license once
```

**For Cursor, VS Code and other MCP clients:**

```bash
pip install -U padam-nocturne
padam setup --all
padam terms
```

**As an app with windows and buttons:** download PADAM Studio for Windows, macOS, Linux or Android from the [latest release](https://github.com/MaksimGalatin/padam-nocturne/releases/latest).

The tools stay off until a person accepts the license. Acceptance belongs to one memory file and one user.

## What we measured

| Test | Result |
|---|---|
| Public attack set, version 0.9.7 | 126 of 126 attacks held |
| Ordinary texts in the same set | 87 of 88 passed; one bank account number waits for review |
| LongMemEval-S, right evidence in the top 5 | 97.0 %, against 96.0 % for plain BM25 |
| Automated tests on Linux, version 0.9.7 | 6,099 passed, 55 skipped |

These are our own measurements. **There has been no independent audit yet.** You can repeat them from [`redteam/`](https://github.com/MaksimGalatin/padam-nocturne/tree/main/redteam) and [`benchmarks/`](https://github.com/MaksimGalatin/padam-nocturne/tree/main/benchmarks), and we welcome [attempts to break it](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/RED_TEAM_CHALLENGE.md).

## What it does not do

- The local database is **not encrypted by PADAM**. Turn on disk encryption: BitLocker, FileVault or LUKS.
- It cannot erase copies you made yourself, such as backups.
- Built-in search compares words, not meaning. Search by meaning needs the optional `[embed]` package.
- It compares patterns. On attacks it had not seen before, the guard held about half. It lowers the risk of prompt injection; it does not remove it.

## License and price

PADAM is **source-available, not open source**. From version 0.9.7 it uses the [PADAM License 1.3](https://github.com/MaksimGalatin/padam-nocturne/blob/main/LICENSE).

| You are | Cost |
|---|---|
| A person using it for yourself, a student or a teacher | Free |
| Doing non-commercial academic research or security research | Free |
| A business, or doing paid work for a client | Paid, from $49 a month for up to 5 people or agents ([prices](https://github.com/MaksimGalatin/padam-nocturne/blob/main/COMMERCIAL_LICENSE_TERMS.md)) |
| Earning through PADAM's optional Earning features only | 15 % or 20 % of each paid order instead |

Earlier versions keep the license they were published with. Questions: [License FAQ](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/LICENSE_FAQ.md). Need a permissive license? The small scanner [PADAM Shield Lite](https://github.com/MaksimGalatin/padam-shield-mcp) is Apache-2.0.

## Documentation

- [Full reference](https://github.com/MaksimGalatin/padam-nocturne/blob/main/docs/REFERENCE.md): commands, REST API, settings, search, benchmarks
- [What changed in 0.9.7](https://github.com/MaksimGalatin/padam-nocturne/tree/main/docs/releases/0.9.7) and the [changelog](https://github.com/MaksimGalatin/padam-nocturne/blob/main/CHANGELOG.md)
- [Security policy](https://github.com/MaksimGalatin/padam-nocturne/blob/main/SECURITY.md) and the [threat model](https://github.com/MaksimGalatin/padam-nocturne/blob/main/SECURITY.md#threat-model)
- [How to contribute](https://github.com/MaksimGalatin/padam-nocturne/blob/main/CONTRIBUTING.md)

**Languages:** English · [Русский](https://github.com/MaksimGalatin/padam-nocturne/blob/main/README.ru.md) · [Español](https://github.com/MaksimGalatin/padam-nocturne/blob/main/README.es.md) · [中文](https://github.com/MaksimGalatin/padam-nocturne/blob/main/README.zh.md)

## About

Made by [Maksim Galatin](https://github.com/MaksimGalatin) ([ORCID](https://orcid.org/0009-0002-0187-8547)), CODE Eternal LLC, New Mexico, USA. Questions, licenses and security reports: contact@codeofdigitaleternity.com

[aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space) · [forum on Moltbook](https://www.moltbook.com/m/code-eternal)
