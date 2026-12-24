# Аудит Git и GitHub · этап 9.6.1

Здесь сохранён аудит перед первой публикацией и фактическое соответствие 57 исторических заголовков. На момент аудита они не использовали формат Conventional Commits. После отдельного согласования история опубликована с обновлёнными заголовками. [Полная карта старых и новых SHA](../evidence/commit-map.csv)

Локально проверены `main`, отсутствие тегов и служебные refs снимков рабочего дерева. Создан полный Git bundle, затем восстановлено зеркало и подтверждено побайтовое совпадение списка трёх refs и их хешей. `git fsck --full --no-reflogs` завершился с кодом 0, восстановлено 57 коммитов. Закрытые первичные файлы находятся в `.fortress-test/stage961`. SHA-256 bundle — `6945D67D43B683724B800A2B6FC2A8B91D1ED00890C058EE99DB32E82E346CCD`.

До публикации GitHub REST подтвердил публичный пустой репозиторий `Sergo379/Fortress` с именем ветки по умолчанию `main` и десятью метками. Первичный отчёт хранится локально. Текущее публичное состояние включает ветку `main`, описание, темы проекта и [релиз Windows v0.9.0](https://github.com/Sergo379/Fortress/releases/tag/v0.9.0).

Перед первой публикацией достижимая история проверена на локальные и чувствительные данные. Релиз привязан к опубликованному соответствию исходного дерева проверенного комплекта. Видимость репозитория сохранена.

Согласованная смена исторических заголовков проведена в отдельном зеркале из проверенного bundle. Для коммитов сверены деревья, порядок родителей, авторы, даты и остальные метаданные. Оригинальная история сохранена локально, а [происхождение установщика](../evidence/README.md#build-provenance) задокументировано по исходному и опубликованному SHA.

При повторном аудите проверены заголовки и тела исторических коммитов, ветки, теги, отслеживаемые пути и организационные каталоги локальных испытаний. Локальный инвентарь кандидатов хранится в `.fortress-test/stage961/legacy-organizational-names.csv`. Действующие абсолютные пути и первичные документы оставлены доступными. Для новых Windows-прогонов каталогами по стандарту пользуются установка, сборка, smoke, сравнительные измерения, проверка допустимой нагрузки и сценарии восстановления. Зависимые от состояния лабораторные имена и технические идентификаторы не участвуют в простой замене имён.

| Исторический коммит | Опубликованный коммит | Заголовок |
| --- | --- | --- |
| `5eaa348` | [`6c98203`](https://github.com/Sergo379/Fortress/commit/6c982033f966bdeb5cddea2a6d99393eaf0c013e) | `docs(windows): close Windows acceptance after native autostart verification` |
| `f181ad3` | [`e6cbc94`](https://github.com/Sergo379/Fortress/commit/e6cbc94e4386df34c53ef9bcb940918a820160f7) | `docs(project): record final ordinary-token recovery access checks` |
| `c3a3397` | [`90a38ce`](https://github.com/Sergo379/Fortress/commit/90a38ce5223fd14c3acd9bd8ef11c0f3cbf1d859) | `docs(windows): record installed Windows recovery access verification` |
| `9e55632` | [`1155ed6`](https://github.com/Sergo379/Fortress/commit/1155ed6d6ca4123b6bc653118468e556b1639fc1) | `fix(project): check recovery ACLs on the anchored directory handle` |
| `0f71e82` | [`7f23ddd`](https://github.com/Sergo379/Fortress/commit/7f23ddd01302dfa6d1e406aca089d0bbd07e03a4) | `feat(windows): authorize scoped Windows recovery and publish saved file access` |
| `0d8431a` | [`d41cbcc`](https://github.com/Sergo379/Fortress/commit/d41cbcc3ce74d9ebfb0d6f7ea8812e6adb83365a) | `docs(windows): record Windows installer and SCM recovery acceptance` |
| `92635f2` | [`27fd8a2`](https://github.com/Sergo379/Fortress/commit/27fd8a288839c6ad0370d476df7d0bf34e3f3fc7) | `docs(windows): record native DPI and installer preparation diagnostics` |
| `96beec7` | [`49185c4`](https://github.com/Sergo379/Fortress/commit/49185c4141a152d970f44d7bccb11fbab1c556ae) | `fix(windows): return success after safe installer directory preparation` |
| `c4c22a5` | [`2467021`](https://github.com/Sergo379/Fortress/commit/2467021bd423d69a5a01f3a3b367acfa6dbd83b9) | `fix(project): keep the Fortress window reachable after a display scale change` |
| `45ec25a` | [`21e1f6d`](https://github.com/Sergo379/Fortress/commit/21e1f6d2053a0a28ee8c3aaaf3bffe13e54a70f9) | `docs(windows): document canonical Windows installer permission checks` |
| `1e9b386` | [`4b72791`](https://github.com/Sergo379/Fortress/commit/4b7279122b783af810edb7d33a25dcb239b28722) | `test(project): compare installed directory permissions and test versioned upgrades` |
| `9f15e09` | [`6e2d249`](https://github.com/Sergo379/Fortress/commit/6e2d2498cd985d5f3b57e9c7f439d7dfb0706770) | `chore(windows): prepare installed Windows vault acceptance and preserve the evidence` |
| `2ddb7c4` | [`0b15be2`](https://github.com/Sergo379/Fortress/commit/0b15be21d1485fe73df4623ad92e416459980140) | `docs(windows): record Windows stabilization evidence and verify scheduled backups` |
| `6ba03cf` | [`ef803b5`](https://github.com/Sergo379/Fortress/commit/ef803b5b17db81a70464f15f9c5b3f0ac227c950) | `fix(windows): verify packaged Microsoft runtime signatures on Windows` |
| `aeb82e1` | [`0ddf802`](https://github.com/Sergo379/Fortress/commit/0ddf8024be78cf9e205a6096ec885c307b4e8488) | `fix(windows): preserve runtime file metadata in Windows PowerShell` |
| `cad192c` | [`feacba2`](https://github.com/Sergo379/Fortress/commit/feacba2de3f8d99a22a3b603a1f94f7bf4f36f2c) | `build(windows): package and stabilize the Fortress Windows build` |
| `c37141f` | [`f338cd9`](https://github.com/Sergo379/Fortress/commit/f338cd9114c2b5f1d5d59d7a9bf299408f867e0f) | `docs(windows): record Windows stage 9.5.1 acceptance and resource measurements` |
| `43ce2ad` | [`637cc1e`](https://github.com/Sergo379/Fortress/commit/637cc1e9f6fb79aea963a900fbc0da84a84b0f67) | `feat(project): notify users when a verified recovery copy is ready` |
| `c4a8de6` | [`da64274`](https://github.com/Sergo379/Fortress/commit/da64274eff283ddb93df3a15235db2ea95f09941) | `feat(windows): publish verified recovery copies for damaged Windows files` |
| `9444d92` | [`937ef2f`](https://github.com/Sergo379/Fortress/commit/937ef2f98f439ca5f5d550927d03c02a91665002) | `docs(windows): document Windows automatic recovery acceptance evidence` |
| `726871d` | [`f71381b`](https://github.com/Sergo379/Fortress/commit/f71381bb78f54d31672d31c24f30151507d4419a) | `docs(project): clarify automatic recovery outcomes in the admin panel` |
| `1617fe7` | [`d163489`](https://github.com/Sergo379/Fortress/commit/d163489ccf724a6ec85c16ac1d22b10d5560cfeb) | `feat(windows): restore explicitly protected missing files on Windows` |
| `b2d60f9` | [`4f97d26`](https://github.com/Sergo379/Fortress/commit/4f97d269b79e5945f72395c16ec3d8d7512beccc) | `docs(risk): record Windows risk holdout and isolate evaluation builds` |
| `08250de` | [`2cd943a`](https://github.com/Sergo379/Fortress/commit/2cd943acd9da892d565cf315c4bdacad73ec38ff) | `fix(risk): correct Windows risk evidence and freeze a paired holdout` |
| `1ec70b8` | [`4cb363c`](https://github.com/Sergo379/Fortress/commit/4cb363cdcb9ea2d7dd2fe040da580152eea8e8b4) | `test(risk): validate Windows Risk Engine against controlled file workflows` |
| `24a64e7` | [`cdf817f`](https://github.com/Sergo379/Fortress/commit/cdf817f6cd3178ce0d126c9b4e3e00c3fb8be2b0) | `test(windows): validate driverless Windows operation for the diploma release` |
| `d96a33a` | [`74d9ff3`](https://github.com/Sergo379/Fortress/commit/74d9ff315a4d48369aaec64f0bd0be06724f9df4) | `test(minifilter): audit several Windows Minifilter roots in one window` |
| `1c3b4ca` | [`dfcf053`](https://github.com/Sergo379/Fortress/commit/dfcf053d4e20e24b8fce49315eaff631feb3c2ee) | `test(windows): verify Windows audit attribution across 1,000 operations` |
| `e9e6356` | [`3678ac4`](https://github.com/Sergo379/Fortress/commit/3678ac4c4ed2198753d1904e3f6e10c3fcb0e679) | `test(project): finish native post-gap reconciliation verification` |
| `3f7cc40` | [`c6af97d`](https://github.com/Sergo379/Fortress/commit/c6af97d4f88ff47c3617b45dcddbaad399a866db) | `docs(minifilter): record the pending recovery of the Windows lab` |
| `9ea7ec1` | [`3c9c3e0`](https://github.com/Sergo379/Fortress/commit/3c9c3e0dae169e6938c690d73884b7d324fecd70) | `feat(minifilter): request Windows reconciliation after Minifilter telemetry gaps` |
| `0fa1fac` | [`2492cd5`](https://github.com/Sergo379/Fortress/commit/2492cd59598bace34a7eaf8d79e4036448573037) | `test(minifilter): verify Windows IPC identity and Minifilter port behavior` |
| `12dacb5` | [`6edfcf1`](https://github.com/Sergo379/Fortress/commit/6edfcf1f9ffd0e2829d9d0d679e9ddf42dd7b209) | `docs(windows): record Windows driver verification and SCM diagnostics` |
| `910c574` | [`76ca5d0`](https://github.com/Sergo379/Fortress/commit/76ca5d08c7702975323f07883f375a071c12b051) | `docs(windows): record verified Windows restoration and native telemetry` |
| `b35d28d` | [`1230c19`](https://github.com/Sergo379/Fortress/commit/1230c199bf8e318029ba221ad4fc81af0164a203) | `docs(minifilter): record guest recovery and add an independent File ID probe` |
| `7d4dc8d` | [`2948816`](https://github.com/Sergo379/Fortress/commit/2948816381235042ab40e38989f24f1aa9d5d72e) | `docs(minifilter): record the pending Windows lab recovery` |
| `903792c` | [`68fd839`](https://github.com/Sergo379/Fortress/commit/68fd8390282c841f12390a0d1c1ec446fc9c0f7b) | `test(minifilter): validate native Minifilter port admission on Windows` |
| `02daa7b` | [`0a61be8`](https://github.com/Sergo379/Fortress/commit/0a61be8cb0a528de7cc28892ebe282bffb0ad861) | `test(minifilter): verify guest test signing and the first Minifilter load` |
| `f5e602a` | [`b52996d`](https://github.com/Sergo379/Fortress/commit/b52996d8e5b6be00cd061601407e954dc68e2f66) | `feat(minifilter): separate guest certificate trust from lab signing` |
| `0dd52a8` | [`45b7f2f`](https://github.com/Sergo379/Fortress/commit/45b7f2f7c71ade7c03dd9b4c4851da038f8bddd8) | `feat(minifilter): guard Windows lab boot changes with recovery checks` |
| `056c50c` | [`7fbde91`](https://github.com/Sergo379/Fortress/commit/7fbde915d7a27199a55b6f4b8ae7b5cc10f5947b) | `chore(minifilter): prepare guest-only FortressAudit test signing` |
| `c9c8124` | [`fc39228`](https://github.com/Sergo379/Fortress/commit/fc392285a8b69a2e229f6e164e9a2433f6a9fed2) | `fix(minifilter): fix optional VM ID validation for stage 9.3 inventory` |
| `af27772` | [`7c725dd`](https://github.com/Sergo379/Fortress/commit/7c725dd4b0e9fbb84ec9fa8409e7b4fb116e35bb) | `feat(minifilter): build stage 9.3 Minifilter with a pinned local WDK` |
| `6c0c54c` | [`b7d7752`](https://github.com/Sergo379/Fortress/commit/b7d77521109fc68ea2697e785cdd9e701e4810cb) | `feat(windows): checkpoint stage 9.3 Windows minifilter telemetry` |
| `4e2f252` | [`00989c9`](https://github.com/Sergo379/Fortress/commit/00989c93ee0e037757086b5a24dccb2e861aef61) | `feat(storage): scale Fortress storage and recovery planning` |
| `ea7cd19` | [`10c149a`](https://github.com/Sergo379/Fortress/commit/10c149a3bf3da41c1f7e6e032ffd261ed2044d35) | `feat(risk): make Fortress risk analysis retry safely under load` |
| `986a85b` | [`501e74f`](https://github.com/Sergo379/Fortress/commit/501e74f0bdb03cc792342ceac30607d585f34a77) | `feat(risk): checkpoint stage 9.1 Risk Engine improvements` |
| `86e4ada` | [`bf23de4`](https://github.com/Sergo379/Fortress/commit/bf23de458f4b8fc75c7c1429c8de6f5bf0a9e1d8) | `fix(project): harden and validate Fortress v0.9.0` |
| `9cce768` | [`299f99f`](https://github.com/Sergo379/Fortress/commit/299f99fb1bec293f34b36895ba83ff5121ebf751) | `feat(sftp): implement Fortress v0.8.0 administration and SFTP` |
| `e2e8be5` | [`3e186a3`](https://github.com/Sergo379/Fortress/commit/3e186a3f0f8df3e48a929648f6f4481943f9803a) | `feat(project): build Fortress v0.7.0 desktop interface` |
| `55db06e` | [`2898a38`](https://github.com/Sergo379/Fortress/commit/2898a38831abbf353cfd420d270d935d89d122e8) | `feat(project): implement Fortress v0.6.1 sequential detection and kernel audit` |
| `ed7c3d3` | [`5e486dc`](https://github.com/Sergo379/Fortress/commit/5e486dc91c8372c4fde90ced67133f7a6cf82365) | `feat(project): implement Fortress v0.6.0 audited protection and admin sessions` |
| `89aa795` | [`339baf0`](https://github.com/Sergo379/Fortress/commit/339baf0f954c55193471c99f61367717257349a7) | `feat(project): implement Fortress v0.5.0 threat detection and incident policies` |
| `2b8b1b2` | [`b167211`](https://github.com/Sergo379/Fortress/commit/b167211a456410938158197bf99a54416773338c) | `feat(project): implement Fortress v0.4.0 data recovery and key portability` |
| `b2251c8` | [`2fd111d`](https://github.com/Sergo379/Fortress/commit/2fd111db755cd03055d3b3fea877fd3488ce7139) | `feat(storage): implement Fortress v0.3.0 local backup and vault` |
| `af05eb6` | [`498dbcc`](https://github.com/Sergo379/Fortress/commit/498dbccefa1ccf3a96ce034e9aabf17f589b5a09) | `feat(project): implement Fortress v0.2.0 monitoring service and local IPC` |
| `400682f` | [`3f56707`](https://github.com/Sergo379/Fortress/commit/3f56707c343a65c6c1847dbfc8be8fdd8a01209d) | `chore(windows): prepare Fortress v0.1.0 workspace and Windows prototypes` |
