---
name: shieldos-workflow
description: Safe workflow for invoking ShieldOS CLI scans, quarantine, and monitoring.
---

# ShieldOS Workflow

1. Inspect workspace or target with `shieldos scan --path <target>` (non-destructive by default, JSON output).
2. Preview quarantine actions with `--dry-run` before passing `--quarantine --yes`.
3. Use `shieldos watch --path <dir>` for 0%-CPU standby kernel-event monitoring (`ReadDirectoryChangesW`).
4. Manage isolated encrypted artifacts via `shieldos quarantine list`, `restore --id <id> --yes`, or `purge --id <id> --yes`.
