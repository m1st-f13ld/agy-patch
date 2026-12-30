# agy-patcher

Antigravity CLI eligibility patcher (macOS arm64), written in pure Rust with
zero external dependencies.

It removes the client-side region / plan eligibility refusal from the
Antigravity CLI (`agy`, Homebrew cask `antigravity-cli`) and keeps the patch
applied automatically after `brew upgrade` and across reboots.

Everything is derived from the binary itself through the Go `pclntab` symbol
table -- there are no hard-coded file addresses, so the same logic
re-discovers the gates on new builds.

## Build & install

```sh
cargo build --release
install -m 755 target/release/agpatch ~/.local/bin/agpatch
agpatch install-agent      # registers ~/Library/LaunchAgents/local.agpatch.plist
```

## Commands

| command | what it does |
| --- | --- |
| `agpatch status` | binary sha256, gate state, LaunchAgent state |
| `agpatch dry` | analyze + verify the patch in memory (writes nothing) |
| `agpatch health` | kill orphan `agy server run` and restart the shared server when the default egress interface/address changes |
| `agpatch apply` | backup -> patch staged copy -> ad-hoc codesign -> `agy models` smoke test -> atomic install |
| `agpatch restore [--pause]` | put the vendor-signed stock binary back (from the backup) |
| `agpatch ensure` | patch only if the binary changed / is not patched (run by the LaunchAgent) |
| `agpatch pause` / `resume` | temporarily disable / re-enable the background agent |
| `agpatch install-agent` / `uninstall-agent` | manage the LaunchAgent |
| `agpatch version` / `help` | |

Options: `--bin <path>`, `--backup-dir <dir>` (default
`~/Library/Application Support/agpatch/backups`), `--no-test`, `-v/--verbose`.

## Always-on behaviour

The LaunchAgent `local.agpatch` runs `agpatch ensure`:

- on login (`RunAtLoad`);
- every 300 seconds (`StartInterval`);
- whenever `/opt/homebrew/Caskroom/antigravity-cli` changes (`WatchPaths`).

`ensure` is a fast no-op when the binary's size/mtime match the saved state and
the state is `patched`. Output goes to `~/Library/Logs/agpatch.log`, state to
`~/Library/Application Support/agpatch/state.json`.

## Daemon health-check

`ensure` also runs a lightweight `health` check on every tick. It guards against
a stale shared `agy` server that keeps sockets opened before a VPN/route change
(which makes the CLI report `LOCATION_NOT_ELIGIBLE`):

- kills orphaned `agy ... server run` processes whose pid is not the one recorded
  in `~/.gemini/antigravity-cli/daemon/cli-server.json`;
- tracks the default egress interface/address via `route -n get 1.1.1.1` in
  `~/Library/Application Support/agpatch/health.json` and restarts the shared
  server with `server restart --force` when it changes.

Run it manually with `agpatch health`.

## Gate set

| gate | function | patch |
| --- | --- | --- |
| `region-login` | `backend.(*ServerBackend).handleAuthResult.func1` | `ldrb w2,[x0,#8]` -> `mov w2,#1` |
| `region-consumer` | `backend.(*ServerBackend).checkConsumerPlanEligibility` | `ldrb w3,[x0,#8]` -> `mov w3,#1` |
| `free-tier` | `authclient.checkFreeTierEligibility` | `b.ne` -> unconditional `b` |
| `unified-login` | `authclient.unifiedLoginEnabled` | entry -> `mov w0,#0; ret` |
| `unified-cli` | inline `env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true)` sites | default value -> `false` |

## Caveats

- The patch only removes the **client-side** refusal. If Google rejects model
  requests server-side by region, a relay / different region / VPN is still
  needed.
- The patched binary is ad-hoc signed (`TeamIdentifier=not set`); macOS may ask
  for keychain access again -- allow it.
- `brew upgrade --cask antigravity-cli` overwrites the binary; the LaunchAgent
  reapplies the patch automatically, or run `agpatch apply` manually.
- Backups live in `~/Library/Application Support/agpatch/backups`.

## License

MIT - see [LICENSE](LICENSE).
