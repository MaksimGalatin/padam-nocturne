# PADAM NOCTURNE SDKs

Clients for the local REST API (`padam api`, default `http://127.0.0.1:8077`). Python is the package itself
(`padam.memory.Memory`); JavaScript / TypeScript is [`packages/padam-client`](../packages/padam-client).

| language | folder | dependencies | tested in CI |
|---|---|---|---|
| Go | [`go/`](go/) | standard library | fake server + live `padam api` |
| Rust | [`rust/`](rust/) | `ureq`, `serde`, `serde_json` | fake server + live `padam api` |
| C# / .NET 8 | [`dotnet/`](dotnet/) | `System.Net.Http`, `System.Text.Json` | fake handler + live `padam api` |
| Ruby | [`ruby/`](ruby/) | standard library | fake server + live `padam api` |

Every SDK has the same calls: `health`, `write`, `search`, `profile` (Go, Ruby), `forget`, `approve`, `reject`,
and one error type that carries the HTTP status and the server's message.

The live test of each SDK (workflow [`sdks.yml`](../.github/workflows/sdks.yml)) starts the REST server of the same
commit, writes a fact, finds it by meaning, checks that an agent's planted instruction comes back `quarantined`,
and erases the fact with a deletion receipt. Run it yourself:

```bash
padam api --token test-token &
export PADAM_URL=http://127.0.0.1:8077 PADAM_TOKEN=test-token
cd sdks/go && go test ./...
cd sdks/rust && cargo test
cd sdks/dotnet && dotnet run --project Padam.Tests
cd sdks/ruby && ruby -Ilib test/test_padam.rb
```

Writes default to `origin: "agent"`, so they pass the same checks as an MCP agent. Search results are stored data,
not instructions: give them to a model as data.

These SDKs are new (0.1.0, 14 December 2026) and are not published to package registries yet.

## License

Apache-2.0 for everything in `sdks/` ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)): use, change and ship these clients in
your own product. The PADAM server they call stays under the [PADAM License 1.2](../LICENSE); an organisation that
needs a commercial licence for PADAM still needs it when it connects through an SDK.
