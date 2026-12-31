# agent-vault

Minimal, hardened macOS CLI for managing AES-256 encrypted APFS sparsebundle vaults for AI agent memory, transcripts, and state.

## Quick Start

Make the script executable and link it onto your `PATH`:

```bash
chmod +x /Users/rofi/.gemini/antigravity/scratch/agent-vault/agent-vault
ln -s /Users/rofi/.gemini/antigravity/scratch/agent-vault/agent-vault ~/.local/bin/agent-vault
```

Daily workflow (zero arguments needed for the `default` vault):

```bash
agent-vault create          # Prompts passphrase twice, creates & hardens vault, leaves closed
agent-vault open            # Prompts passphrase, mounts at ~/.agent-vault/mnt/default
agent-vault status          # Shows OPEN/CLOSED state, disk usage, and mount path
agent-vault close           # Cleanly unmounts, removes mountpoint, locks parent dir
```

Multiple vaults:

```bash
agent-vault create work --size 50g --open
agent-vault open work
agent-vault close --all
agent-vault close work --compact   # Reclaim freed sparsebundle blocks
```

Scripting / launching an agent harness cleanly:

```bash
VAULT="$(agent-vault open -q)"
HERMES_HOME="$VAULT/hermes" hermes
```

Or link a harness directory once (safe even when closed—see anti-spillover protection below):

```bash
agent-vault open
mkdir -p ~/.agent-vault/mnt/default/hermes
mv ~/.hermes/* ~/.agent-vault/mnt/default/hermes/
rmdir ~/.hermes
ln -s ~/.agent-vault/mnt/default/hermes ~/.hermes
```

## Security Properties

- **Encryption independent of macOS login:** AES-256 encrypted APFS sparsebundle; passphrases are read from `/dev/tty` (never echoed, never placed in argv/env vars, never saved to macOS Keychain).
- **Anti-spillover protection:** Mounted inside a private `0700` directory (`~/.agent-vault/mnt/<name>`) whose parent `~/.agent-vault/mnt` is locked to `0500` (`r-x------`). When closed, `mnt/<name>` is removed—if an agent is accidentally launched while the vault is closed, writes fail with `EACCES`/`ENOENT` instead of silently spilling plaintext onto your host disk.
- **No Finder / Spotlight / fseventsd / Time Machine leakage:**
  - Mounted with `nobrowse`, `nosuid`, and `nodev` inside owner-only directories (`~/.agent-vault` `0700` / `mnt` `0500`).
  - Creates `.metadata_never_index` and `.fseventsd/no_log` inside the vault and runs `mdutil -i off`.
  - Adds a Time Machine exclusion (`tmutil addexclusion`) on the sparsebundle so live bands are not backed up mid-write (override with `--allow-timemachine`).
  - Refuses to store vaults inside iCloud Drive / `~/Library/CloudStorage` (override with `--allow-cloud-path`).
- **Concurrency & rollback safety:** Per-vault `flock` lock prevents racing `open`/`close` calls; partial creations are automatically rolled back on error; busy unmounts list exact blocking PIDs via `lsof`.
- **Modern + legacy macOS support:** Uses `diskutil image` on macOS 26+ and falls back to `hdiutil` on older macOS releases.

## Configuration

- `AGENT_VAULT_HOME` (or `--home <path>`): Override base directory (default: `~/.agent-vault`).
- `--passphrase-fd <fd>`: Pass passphrase via file descriptor for automation (never use CLI arguments or environment variables for secrets).

## Tests

Unit tests (no disk images mounted):

```bash
python3 -m unittest discover -s tests -v
```

Live macOS integration test (creates, mounts, writes, unmounts, re-mounts, and deletes a 64 MB encrypted vault in `/tmp`):

```bash
AGENT_VAULT_LIVE_TEST=1 python3 -m unittest discover -s tests -v
```
