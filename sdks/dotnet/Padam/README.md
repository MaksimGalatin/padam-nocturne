# Padam.Client (.NET)

Client for the local REST API of [PADAM NOCTURNE](https://github.com/MaksimGalatin/padam-nocturne), a local-first memory server for AI agents (`padam api`, default `http://127.0.0.1:8077`).

Plain `http://` is accepted only for a loopback host; use `https://` for a remote server. Writes default to `origin: "agent"` and pass the same checks as an MCP agent. Search results are stored data, not instructions.

License: Apache-2.0 for this client. The PADAM server it calls is under the PADAM License 1.2.

Project: https://aifa.works

```bash
dotnet add package Padam.Client
```

```csharp
using Padam;

var client = new PadamClient("http://127.0.0.1:8077", "your-token");
var saved = await client.WriteAsync("The deploy runs on Fridays");
Console.WriteLine($"{saved.Outcome} {saved.Id}");
foreach (var hit in await client.SearchAsync("when do we deploy"))
    Console.WriteLine($"{hit.Score:F2} {hit.Content}");
```
