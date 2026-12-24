# Windows v0.9.0 evidence

This directory contains selected records from the completed Windows acceptance. The tables transcribe recorded results from synthetic fixtures. Screenshots and the build manifest are unchanged copies. This documentation update did not rerun the application tests.

| Record | Scope |
| --- | --- |
| [Windows validation](windows-validation.md) | Regression results, idle measurements, installed update, and recovery checksums |
| [Build manifest](windows-build.json) | Published installer and five shipped payload hashes |
| [Commit map](commit-map.csv) | Original and published commit identifiers after the approved history rewrite |
| [English overview](windows-overview-en.jpg) and [Russian settings](windows-settings-ru.jpg) | Installed v0.9.0 screenshots from the initial polishing build |
| [Recovery progress](recovery-progress.jpg) | Final installed build, two of four synthetic files processed |

## Build provenance

The package manifest records original source commit `a726e3f987b5b622807bb18e10de2940c0766138`. The equivalent published source is [`550450d61c12e3051f87fb348836f37d21aeb072`](https://github.com/Sergo379/Fortress/commit/550450d61c12e3051f87fb348836f37d21aeb072), also referenced by [the v0.9.0 release](https://github.com/Sergo379/Fortress/releases/tag/v0.9.0). Both reference tree `02ab514569c04ad6ea2240b6fc44c7c580c9c2f9`. The original manifest and payload hashes remain authoritative for the binary package.

The initial polishing build used original commit `f53c136eb2eda4e9f0881a2ec9884ff37b4e754a`, published as [`b5d8e2726ea97910c98892b10400b660587f6822`](https://github.com/Sergo379/Fortress/commit/b5d8e2726ea97910c98892b10400b660587f6822). Both localized screenshots and the idle sample came from that build. The recovery-progress screenshot came from the final package source.

## Local materials

Primary logs, original test folders, backup vaults, keys, VM files, and full environment manifests remain in the local test archive. Historical reports use «локально» for evidence available only in that archive. Published measurements omit workstation-specific paths and account details.

[Windows acceptance matrix](../test-results/windows-final-acceptance.md) · [Final polishing verification](../test-results/stage-9.6.1.md) · [Historical performance measurements](../test-results/performance.md)
