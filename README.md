<img src="crates/gui/ui/icons/fortress.svg" alt="FORTRESS shield" width="64">

# FORTRESS

File monitoring, encrypted versioned backups, and verified recovery for selected directories. FORTRESS is a diploma project with a native Windows service, a desktop interface, and a command-line client.

[![v0.9.0 release](https://img.shields.io/badge/release-v0.9.0-2f66b3)](https://github.com/Sergo379/Fortress/releases/tag/v0.9.0)
[![Windows x64](https://img.shields.io/badge/Windows-x64-34516e)](docs/test-results/windows-final-acceptance.md)

**English** · [Русский](README.ru.md)

## Install on Windows

1. Download the [offline Windows x64 installer](https://github.com/Sergo379/Fortress/releases/download/v0.9.0/FORTRESS_Setup_v0.9.0.exe) and its [SHA-256 checksum](https://github.com/Sergo379/Fortress/releases/download/v0.9.0/SHA256SUMS.txt).
2. Compare the checksum with the result of `Get-FileHash .\FORTRESS_Setup_v0.9.0.exe -Algorithm SHA256`.
3. Run the installer with administrator rights to register the Windows service. Open FORTRESS from the Start menu and check that the service is connected. Use the first-run setup to enroll a FORTRESS administrator and select the directories to protect.

The installer requires Windows x64 build 17763 or later, as configured in the package. The published acceptance results cover Windows 11 x64 on NTFS. The package includes its application-local Visual C++ runtime and works offline. See the [installation guide](docs/test-results/stage-9.6.1-install.md) for the package signature and upgrade details.

## What it does

- Monitors selected directories with native file notifications and reconciles the index after notification gaps.
- Creates restore points in an encrypted local vault with full-file deduplication, compression, and integrity verification.
- Previews recovery plans, restores files from saved versions, and applies supported NTFS access permissions.
- Supports one-shot automatic policies for a selected missing file or for creating a separate verified copy after supported damage. Observation is the default mode. Replacing an existing original requires administrator confirmation.
- Replicates encrypted backups over SFTP with server-key verification. The service can retrieve a published point and its portable key through a separate console workflow.
- Provides English and Russian interfaces, job progress, incident records, and an administrative audit trail.

## Windows interface

<img src="docs/evidence/recovery-progress.jpg" alt="Installed Windows interface showing file recovery at 50 percent" width="860">

[English overview](docs/evidence/windows-overview-en.jpg) · [Russian settings](docs/evidence/windows-settings-ru.jpg) · [Screenshot provenance](docs/evidence/README.md)

## Architecture

```mermaid
flowchart LR
    User["Slint desktop GUI and CLI"] -->|"Local IPC v8"| Service["Windows service · LocalService"]
    Watch["ReadDirectoryChangesExW and disk reconciliation"] --> Service
    Service --> Vault["SQLite catalog and encrypted vault"]
    Service -->|"Encrypted replication"| Remote["SFTP server"]
```

The Rust service owns monitoring, policies, and recovery. The GUI and CLI request operations through versioned local IPC. SQLite stores the catalog and disk-backed work indexes. The vault uses AES-256-GCM and Zstandard, while administrative passphrases use Argon2id.

## Release evidence

| Windows v0.9.0 check | Recorded result |
| --- | --- |
| Workspace regression | 121 passed, 46 ignored, zero failures |
| Installed recovery | Four files totaling 4 MiB restored with zero errors or skips. All four SHA-256 digests matched |
| Installer upgrade | All five installed payload hashes matched the build manifest. Settings, key, and the earlier restore point remained available |
| Installed idle working set | Service 14.43 MiB, GUI 30.09 MiB in an 8.017 s sample with two monitored roots and no jobs |

The idle sample is a historical measurement for an installed v0.9.0 build. It does not establish peak or sustained resource use. The former 16,384-entry inventory limit was replaced by disk-backed budgets. The current logical ceiling is one million file and directory entries, subject to path and temporary-storage budgets. The recorded Windows scale test processed 100,000 files. [Release evidence](docs/evidence/README.md) · [Scaling report](docs/test-results/storage-scalability.md)

## Platform support and limits

| Platform | Status |
| --- | --- |
| Windows x64 | v0.9.0 released and verified through the installed Windows service |
| Linux | In development. The inotify adapter and systemd configuration are present. Native acceptance and a release package are pending |

The shipped Windows watcher reports file changes without reliable process attribution and does not block writes. The optional Minifilter is experimental and outside the release package. Security decisions may require administrator review when evidence is incomplete.

## Documentation

[User guide](docs/user-guide.md) · [Architecture](docs/architecture.md) · [Recovery](docs/recovery.md) · [Security model](docs/security.md) · [Platform capabilities](docs/platform-capabilities.md) · [Windows acceptance](docs/test-results/windows-final-acceptance.md) · [Changelog](CHANGELOG.md) · [Roadmap](docs/roadmap.md)
