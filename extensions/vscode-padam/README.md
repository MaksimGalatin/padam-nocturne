# PADAM NOCTURNE Memory (MCP) for VS Code and Cursor

Gives your AI agent a memory that stays on your computer, in one SQLite file. The extension registers the local **PADAM NOCTURNE** MCP server in VS Code and adds the command `PADAM: Open Studio`.

## Start in a minute

1. Install the program: `pip install -U padam-nocturne`
2. Read and accept the license: `padam terms`, then `padam terms --accept`
3. Install this extension and reload the window. The server `PADAM NOCTURNE Memory` appears in the list of MCP servers.
4. Run `PADAM: Open Studio` from the command palette to see your records, the graph and what waits for your review.

## What your agent gets

Nine tools: `padam_search`, `padam_write`, `padam_confirm`, `padam_refute`, `padam_timeline`, `padam_stats`, `padam_sleep`, `padam_export`, `padam_profile`.

- **Your memory stays local.** One file on your computer, no telemetry.
- **Secrets it recognises are masked** before they reach the disk: API keys, passwords, wallet secrets.
- **Notes that look like orders wait for you.** A web page cannot simply tell your agent to pay someone and remember it.
- **"Forget" erases the record and its copies** in search, history and the files PADAM writes itself, and gives a signed receipt.

## What is new in 0.9.7

- **Guard is on from the first start** and checks every field of a tool call. Your "Approve" fits one exact call and works once.
- **Money orders that go around you are held** in eight languages, secret payments in nine.
- **Search is faster:** on a test memory of 1,500 records with long texts, a repeated search takes 0.15 s instead of 1.5 s.
- **Restoring a backup asks first** and keeps your present memory next to it.
- **`padam web-checklist <folder>`** checks a website or app against 23 basic protection points.
- **`padam setup` connects agents to the memory you already use** and keeps earlier versions of your settings.
- **New license:** PADAM License 1.3.

[Full release notes with downloads and known limits](https://github.com/MaksimGalatin/padam-nocturne/releases/tag/v0.9.7)

## Before you update

Update every program that opens the same memory file, then restart them. If the file was created by PADAM 0.4–0.5.1 and an older server still uses it next to 0.9.7, search in that server can stop answering. Your records are safe.

## Known limits

Recognising dangerous text is pattern matching, not a guarantee: in our tests on attacks it had not seen before, it held about half. For an agent you do not trust, set `PADAM_STRICT=1`, and every note it writes waits for you. There has been no independent audit.

## License

**PADAM License 1.3** ([full text](https://github.com/MaksimGalatin/padam-nocturne/blob/main/LICENSE)), source-available. Free for yourself, study, non-commercial academic research and security research. Any commercial use is paid, [from $49 a month](https://github.com/MaksimGalatin/padam-nocturne/blob/main/COMMERCIAL_LICENSE_TERMS.md).

Copyright © 2026 Maksim Valentinovich Galatin (Maksim Halatsin); exclusively licensed to CODE Eternal LLC (New Mexico, USA).

## Links

[Source code](https://github.com/MaksimGalatin/padam-nocturne) · [Report a problem](https://github.com/MaksimGalatin/padam-nocturne/issues) · [aifa.works](https://aifa.works) · [codeofdigitaleternity.com](https://codeofdigitaleternity.com) · [aifa.digital](https://aifa.digital) · [radiocode.space](https://radiocode.space)
