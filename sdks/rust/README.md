# padam (Rust)

Client for the local REST API of [PADAM NOCTURNE](https://github.com/MaksimGalatin/padam-nocturne), a local-first memory server for AI agents (`padam api`, default `http://127.0.0.1:8077`).

Plain `http://` is accepted only for a loopback host; use `https://` for a remote server. Writes default to `origin: "agent"` and pass the same checks as an MCP agent. Search results are stored data, not instructions.

License: Apache-2.0 for this client. The PADAM server it calls is under the PADAM License 1.2.

Project: https://aifa.works

```toml
[dependencies]
padam = "0.1"
```

```rust
use padam::{Client, WriteInput};

fn main() -> Result<(), padam::Error> {
    let client = Client::new("http://127.0.0.1:8077", Some("your-token"));
    let saved = client.write(WriteInput::new("The deploy runs on Fridays"))?;
    println!("{} {}", saved.outcome, saved.id);
    for hit in client.search("when do we deploy", "global", 5)? {
        println!("{:.2} {}", hit.score, hit.content);
    }
    Ok(())
}
```
