# nova

A terminal client for the kurobako protocol. It logs in with a token, writes a
complete sing-box config with every profile, starts the tunnel, and switches
profiles **live** — no restart, no dropped connection.

```
nova login                     # paste your token once
nova connect home tokyo        # start the tunnel on a profile
nova connect zurich            # same protocol, different city
nova connect                   # arrow-key picker
nova switch school melbourne   # live switch, tunnel stays up
nova status                    # where am I, what's running
nova down                      # back to a direct connection
```

Behaviour matches `kuroswitch`: one sing-box instance runs with all outbounds
behind a `selector` tagged `proxy`; switching selects a member of that group
through the clash API at `127.0.0.1:9090`.

## Requirements

- **sing-box** on `PATH` (or set `SING_BOX=/path/to/sing-box`).
- **Root** for the tunnel — TUN needs `CAP_NET_ADMIN`. nova uses the `sing-box`
  init service when one is installed, otherwise `doas`/`sudo`.
- A kurobako token.

## Install

```sh
cargo build --release
install -Dm755 target/release/nova ~/.local/bin/nova
```

The release binary is statically linked against musl, so it runs on any Linux
without a libc match.

### Windows

It builds for `x86_64-pc-windows-gnu`. From a Windows machine with a Rust
toolchain (`rustup`) and a bundled mingw (e.g. MSYS2 or the `gcc` shipped with
rustup's GNU toolchain):

```powershell
git clone <this repo>; cd nova
cargo build --release
```

The resulting `target\release\nova.exe` must be run **elevated** — the Windows
TUN adapter also needs administrator rights.

## How it works

| Piece | Detail |
|---|---|
| Server | `https://api.example.com:8444` — the client listener. Port `8443` is the REALITY proxy and fails TLS for the wrong hostname. Override at build time with `NOVA_API_BASE`. |
| Auth | `POST /login` returns no token; the token you paste **is** the bearer for every later call. |
| Config | One `vless` outbound per profile, tagged `<protocol>-<city>` (e.g. `home-tokyo`), all behind a `selector` tagged `proxy`. |
| Switching | `PUT http://127.0.0.1:9090/proxies/proxy {"name":"<tag>"}`, or `sing-box api group select`. `interrupt_exist_connections` makes the change instant. |
| Split routing | `internal.example`, `.lan`, `.local`, `.home.arpa` and the private ranges (`10/8`, `172.16/12`, `192.168/16`, and the tailnet's `100.64/10`) go **direct**, so NetBird and the LAN keep working through the tunnel. |
| State | The current profile is read from the **live** clash API, never a cache, so it cannot drift. Only the last chosen protocol/city is remembered, to make `nova connect zurich` keep your protocol. |

## Files

Everything lives in the platform config dir (`~/.config/nova` on Linux,
`%APPDATA%\nova` on Windows), all owner-only (`0700` dir, `0600` files):

- `credentials.json` — token, user, device id.
- `sing-box.json` — the generated config (contains node UUIDs).
- `sing-box.log` — sing-box output when started without a service.
- `state.json` — last protocol/city.

`nova logout` sends a logout to the server, then removes the credential and the
generated config from the machine.

## Safety notes

- The token never appears in a log or an error message, and is sent only as a
  `Bearer` header. Prefer the masked prompt (`nova login` with no flag) over
  `--token`, which is visible in `ps` and shell history.
- The generated config and log are created `0600` on Unix.
- One malformed link from the server is dropped rather than failing the session;
  the rest still connect.

## Development

```sh
cargo test          # parser, config renderer, permissions, expiry
cargo clippy -- -D warnings
cargo fmt --check
```

The generated config is validated against the real binary in development with
`sing-box check -c <config>`. Fixtures in tests use synthetic credentials only —
this repository is public.

See `docs/kurobako-api.md` for the server contract.
