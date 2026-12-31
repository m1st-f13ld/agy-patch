# agy-patch

Patches the Antigravity CLI (`agy`, Homebrew cask `antigravity-cli`) so it stops
refusing the account by region / plan. Pure Rust, zero dependencies, macOS arm64.

## Install

```sh
cargo build --release
install -m 755 target/release/agpatch ~/.local/bin/agpatch
agpatch install-agent
```

`install-agent` sets up a LaunchAgent so the patch stays applied after
`brew upgrade` and reboots, and restarts the daemon when the VPN/route changes.

## Commands

- `agpatch apply`  back up, patch, re-sign, install
- `agpatch status`  show current state
- `agpatch restore`  put the original binary back
- `agpatch health`  clean up a stale `agy` server after a VPN change
- `agpatch ensure`  patch only if the binary changed (run by the LaunchAgent)

Run `agpatch help` for the full list and options.

## Notes

- The patched binary is ad-hoc signed; macOS may ask for keychain access again.
- `brew upgrade --cask antigravity-cli` overwrites the binary  the LaunchAgent
  re-patches automatically.
- Only the client-side check is removed; server-side region rejection still
  needs a VPN.

## License

MIT - see [LICENSE](LICENSE).
