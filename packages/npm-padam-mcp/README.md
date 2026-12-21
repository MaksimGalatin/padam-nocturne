# `@padam/mcp`

Starts the local [PADAM NOCTURNE](https://github.com/MaksimGalatin/padam-nocturne) MCP server from npm. The server itself is a Python package. This launcher finds it in this order:

1. `padam-mcp` already on your PATH;
2. `uvx --from padam-nocturne padam-mcp`, if [uv](https://docs.astral.sh/uv/) is installed;
3. `python -m padam.mcp_server`, if you ran `pip install padam-nocturne`.

```json
{
  "mcpServers": {
    "padam": { "command": "npx", "args": ["-y", "@padam/mcp"] }
  }
}
```

You need Python 3.10 or newer, or uv. Memory stays in one SQLite file on your computer.

License: [PADAM License 1.2](https://github.com/MaksimGalatin/padam-nocturne/blob/main/LICENSE), source-available. Copyright (c) 2026 Maksim Valentinovich Galatin (Maksim Halatsin), licensed to CODE Eternal LLC.
