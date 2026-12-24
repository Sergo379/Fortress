# Windows v0.9.0 validation

## Release checks

| Check | Recorded result |
| --- | --- |
| Workspace tests | 121 passed, 0 failed, 46 ignored |
| Additional build checks | Formatting, workspace check, Clippy with `-D warnings`, Debug, and Release passed |
| Installed update | Installer exit code 0. All five installed files matched their declared SHA-256 values |
| Continuity | Directory settings and master-key hashes matched before and after update. The earlier restore point remained available. A synthetic file increased the watcher index from 11 to 12 |
| Installed recovery | 4 of 4 synthetic files, 4,194,304 bytes total, complete with 0 errors and 0 skips |
| SFTP loopback | One targeted test passed, including incremental transfer, independent retrieval, and SHA-256 comparison |

The workspace count is drawn from the saved completion regression log. The targeted SFTP run is separate from that count. The native acceptance also covers Windows SCM startup and service recovery, update, uninstall and reinstall, access checks using an ordinary Windows token, and RU/EN display. [Acceptance matrix](../test-results/windows-final-acceptance.md) · [Final polishing verification](../test-results/stage-9.6.1.md)

## Recovery integrity

The expected digests were recorded before recovery from four synthetic inputs. The digests of the recovered copies matched all four originals when read with an ordinary Windows token. The values below are unchanged.

| Synthetic input | Matching SHA-256 |
| --- | --- |
| `sample-1.bin` | `DC026FE3EFE61B5FC88744D8DDC6AB7C716EC65136DB04561ABD3528ED86E4FC` |
| `sample-2.bin` | `5032110755A283E195B52CB9B00A85CB1BC4E1951238F793DFC8A1590031CADE` |
| `sample-3.bin` | `313C6FB29708869D6DFD7876310E028F1349E122577617F151E96E390018E58E` |
| `sample-4.bin` | `9783EB86BB2B50D06C16F5418840A1FA2D196C74205EA63A4C7E8FF6F57D7084` |

The [progress screenshot](recovery-progress.jpg) shows the corresponding active job after the second file, at 2,097,152 of 4,194,304 bytes.

## Installed idle profile

The installed v0.9.0 polishing candidate was measured on Windows x64 with two active monitored roots and no running jobs. A single sample of 8.017 seconds was recorded. The process CPU delta was below the sampling resolution for both processes in that window.

| Component | Working set | Private memory | Measured CPU delta |
| --- | ---: | ---: | ---: |
| Windows service | 14.43 MiB | 5.61 MiB | 0 ms |
| GUI | 30.09 MiB | 8.82 MiB | 0 ms |

These figures describe an idle sample. Peak memory and sustained workload results depend on the workload and host. [Historical performance measurements](../test-results/performance.md)
