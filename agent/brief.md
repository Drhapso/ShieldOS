# ShieldOS CLI (`shieldos`)

ShieldOS is a lightweight, low-footprint Windows malware scanner and real-time file monitor built in Rust. It outputs structured JSON by default for automation and agents, and supports `--human` for readable terminal output. Destructive actions (`--quarantine`, `restore` overwrite, `purge`, `cache clear`) require `--yes` and support `--dry-run`.
