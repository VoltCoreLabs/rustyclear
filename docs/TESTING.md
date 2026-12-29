# Проверки

Рабочий компьютер не используется для разрушительных проверок. Тестовые uninstall/MSIX, запись в системные объекты, UAC, сбои и перезагрузка выполняются только позже на изолированной VM с контролируемыми фикстурами, как требует [ТЗ](../TECHNICAL_SPEC.md).

## Локальный порядок

После генерации и проверки lock-файла:

```powershell
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo build --locked --offline --workspace
cargo test --locked --offline --workspace
cargo run
```

`--offline` на проверках использует локальный кэш Cargo; если в нём нет зависимости, это незавершённая проверка, а не успешный результат. Для холодной GPUI-сборки учитывай [настройку FXC для текущей консоли](../README.md#запуск); наличие SDK само по себе не означает, что FXC в PATH. Не запускать один и тот же полный набор многократно без изменения исходников. Проверки должны оставаться компактными; негативные случаи для границ доступа, удаления и восстановления обязательны в своих этапах.

## F01: локальные результаты

Среда: Windows build 26300, x64, Rust 1.101.0, GPUI 0.2.2, MSVC и FXC из установленного Windows SDK 10.0.28000.0.

| Проверка | Фактический результат |
| --- | --- |
| `fmt`, строгий Clippy, сборка | Локально успешно, включая повторную проверку после правки длинной подписи навигации. |
| `cargo test` | Скомпилирован тестовый harness; содержательных unit-тестов на этом этапе 0. Не считать покрытием. |
| Обычный `cargo run` | Нативное окно создано, запуск повторно проверен после последней правки, завершение процесса с кодом 0. |
| Реальное содержимое и оформление | На первоначальном нативном окне визуально подтверждены клиентская область 1280×800, 100% DPI, x64 и обычные права текущего процесса, шрифт Golos Text и локальные Phosphor SVG. |
| Темы и клавиатура | На первом запуске открыты настройки, светлая тема выбрана мышью, тёмная — с фокусом Tab/Enter. |
| Длинные названия в навигации | В первой визуальной проверке обнаружено обрезание; исправлены геометрия и полная текстовая подсказка. Статическое ревью, форматирование, строгий Clippy и запуск с завершением кодом 0 после исправления успешны; повторный визуальный осмотр не выполнен. |
| 960×640, дополнительные DPI, UIA/screen reader, Windows 10 и ARM64 | Не подтверждены. UIA не показала доступные элементы управления приложения. |

Проверка манифеста исполняемого файла подтверждает asInvoker, Common Controls 6 и PerMonitorV2. Это не заменяет проверку других DPI. [Windows CI](../.github/workflows/check.yml) описан как ручной workflow для будущего GitHub-запуска; не запускался. Работа и проверка были только локальными.

Разрушительные операции не выполнялись, измерений бюджетов CPU/RAM, FPS и времени cold start не проводилось. Локальный фундамент F01 завершён, матрица совместимости и дизайн-приёмки остаётся открытой.

## F02: локальные результаты

Та же Windows x64, Rust 1.101.0, GPUI 0.2.2; rusqlite 0.44.0 со встроенной SQLite. Проверки выполнены на конечной версии F02 после исправления компиляции и замечаний ревью.

| Проверка | Фактический результат |
| --- | --- |
| `cargo fmt --all -- --check` | PASS. |
| `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` | PASS. |
| `cargo test --locked --offline --workspace` | 12 успешных тестов, 0 ошибок: desktop 1, domain 5, storage 4 (настоящая SQLite в отдельных фикстурах), windows 2; UI и doctest 0. |
| SQLite-фикстуры | Инициализация и открытие v1, сохранение темы при повторном открытии, неприкосновенность остатка прерванной инициализации, отказ от чужой/новой/пустой базы и hardlink, стабильный ID и неизменяемый план, durable intent/outcome, сохранённый незавершённый шаг при повторном открытии, запрет дублирования, ложного reboot и мутационных dry-run фаз. |
| Обычный `cargo run` | PASS, сборка/запуск Cargo сообщил 3,92 с; создано отвечающее нативное окно RustyClear. В изолированном профиле создан SQLite-файл 65 536 байт, `application_id=0x52535443`, `user_version=1`. Штатное закрытие собственного QA-процесса и exit 0. Значение 3,92 с не является измерением cold start. |
| SQLite после штатного закрытия | Независимая read-only immutable проверка только изолированной базы: applications 0, operations/история 0, незавершённых шагов 0, theme 0 (System); WAL, SHM и journal отсутствуют, SHA-256 базы до/после чтения одинаковый. |
| Визуальная приёмка F02 | Не проводилась: экран пользователя не перехватывался. Страница истории, нажатие смены темы и визуальная проверка сохранения темы после перезапуска не подтверждены; логика записи/повторного открытия проверена настоящей SQLite-фикстурой. |

Все тестовые каталоги находились в собственном `target` проекта. Для изолированного запуска QA использовался только process-local `RUSTYCLEAR_QA_PROFILE=qa-rustyclear-<canonical-lowercase-uuid>`; соответствующий обычный каталог внутри `target` должен быть заранее создан и пройти проверки. Это не feature flag и не общий способ задать путь БД; при невалидном токене приложение отказывает, не переключаясь на штатный профиль. Реальный LocalAppData пользователя в QA не открывали. Не проверены реальные сбои питания, torn pages, все типы reparse points/ACL, VM-сценарии, полноценный recovery F06 и новые визуальные критерии. Не заявляется hosted CI или безопасность/поддержка вне указанной Windows.

## F03: локальные результаты

Та же Windows x64, Rust 1.101.0, GPUI 0.2.2, rusqlite 0.44.0. Offline lock обновлён для workspace/F03 и локально кешированного unicode-segmentation 1.14.0: +20/-0 строк, без дрейфа старых версий.

| Проверка | Фактический результат конечной версии |
| --- | --- |
| `cargo fmt --all -- --check` | PASS, exit 0. |
| `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` | PASS, exit 0; только известное предупреждение о будущей несовместимости upstream. |
| `cargo test --locked --offline --workspace` | 28 успешных, 0 ошибок, 0 ignored: desktop 5, domain 5, engine 2, storage 6, UI 1, windows 9; doctest 0. |
| SQLite и идентичности | Реальная непустая v1→v2 с сохранением темы/ID/плана/журнала, отказ от неизвестной схемы, стабильный primary и ordinal aliases, неслияние distinct MSI contexts, конфликт исторического владельца, неполное покрытие без удаления старых строк. Синтетические записи точно проверяются отдельно от реестра ПК. |
| Discovery/UI logic | Синтетические native DTO, UTF-16, точные scopes/views, ограничения/cancel, отличающиеся managed/unmanaged, metadata provenance, логика Unicode-редактирования и границ ввода, сортировка неизвестных размеров, выбор и устаревшие завершения, malformed/oversize text. Clipboard-фикстуры не читают реальное содержимое Windows clipboard. |
| Обычный `cargo run` | PASS, сборка Cargo 5,14 с (не cold-start метрика), отвечающее нативное окно. Свежая изолированная база 98 304 байта, `application_id=0x52535443`, `user_version=2`. Штатное закрытие собственного QA-процесса и Cargo exit 0 без stderr. |
| SQLite после idle-запуска | Только независимое read-only immutable чтение QA-базы: scans 0, sources 0, identity_aliases 0, applications 0, operations 0, unresolved_steps 0, theme 0 (System); WAL/SHM/journal отсутствуют. SHA-256 до/после одинаков: `0F3EEE20443E85A00AD1E3F7951DDAC3D7892B095B498919D9B4F0377F52DEE8`. |

В первоначальной F03 проверке QA не нажимал «Обновить список», не считывал живой Win32/MSI-инвентарь, реальный clipboard или настоящую пользовательскую БД. Получено доказательство idle-start и работы схемы/синтетических сценариев, но не квалификация реальных регистраций и интерактивного UI. Визуальная приёмка, реальный скролл 10k, drag-resize/сохранение колонок, другие SID/DPI/Win10/ARM64/UIA, производительность, hosted CI и разрушительные VM-тесты остаются открытыми.

### F03: отдельно разрешённый live read-only smoke

Пользователь позднее разрешил один реальный scan старого точного F03-бинарника на текущем Windows x64; в свежем изолированном QA-профиле вручную обновлена таблица. Агрегаты независимой read-only проверки после штатного закрытия: 1 committed scan, 169 приложений, 279 связей источников, 110 alias, 0 конфликтов и 0 операций. Видна реальная таблица и честное предупреждение о 30 нормализованных пропусках. Приватные названия, пути, SID и снимки экрана не публикуются.

| Источник | Наблюдалось/выдано | Статус |
| --- | --- | --- |
| HKLM32 | 113 / 113 | Complete |
| HKLM64 | 78 / 78 | Complete |
| Текущий пользователь | 8 / 8 | Complete |
| Loaded-current-user alias | не дублирует строки | AliasSatisfied |
| MSI machine | 111 / 110 (1 skipped) | Complete |
| MSI user managed/unmanaged | 0 / 0 каждый | Complete |

Итого 310 observed, 309 emitted, 30 omitted при нормализации, 279 связей и 169 уникальных групп. Штатный exit 0, никаких journal/WAL/SHM, read-only агрегатный запрос не изменил БД, собственный изолированный профиль очищен. Не считать это контрольным полным набором: после скана поиск/фильтры/колонки не проверялись, другие SID не читались, 10k/DPI и бюджеты не измерялись. 10,276 с до записи scan от старта процесса включают ожидание ручного действия, не время сканирования.

## F04: локальные результаты

Та же Windows x64, Rust 1.101.0, GPUI 0.2.2, rusqlite 0.44.0. Offline lock +8/-0 строк, только новый локальный пакет rustyclear-helper, внешние версии не менялись (SHA-256 `6F350FFA6FF611908D0476A750B9DCB04F4CB113984BDF0BD097FAB4C2D60F9D`).

| Проверка | Фактический результат конечной версии |
| --- | --- |
| `cargo fmt --all -- --check` | PASS, exit 0. |
| `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` | PASS, exit 0 (0,83 с); только известное предупреждение о будущей несовместимости upstream. |
| `cargo test --locked --offline --workspace` | 39 обычных успешных, 0 failed, 3 намеренно ignored: desktop 6, domain 6, engine 4, storage 8, UI 1, windows 14; helper 0, doc tests 0. |
| Workspace build | PASS, 35,58 с после подключения новых Windows features; не измерение cold start. |
| SQLite/engine | Реальная непустая v2→v3 и exact observed alias binding, latest committed scan, scope/source↔identity, текущая immutable ревизия, UTC rollback/expiry и process-local monotonic projection, запрет generic promoted plan/operation всего preview-family, policy protected/unknown/registry deny и coverage NotEvaluated. Нет созданной операции или выдачи разрешения. |
| UI/протокол (синтетика) | ReviewState stale/expiry, привязка срока к исходному скану, строгие capability frame/version/phase/nonce/flags; реальный пользовательский каталог/preview не считывался. |
| IPC, 2 отдельно разрешённых exact ignored теста | PASS обоих (по 1/1, TokenElevation=False): реальный локальный ordinary-user same-process capability exchange и завершение одноразового listener; отказ на wrong phase/nonce/oversize, idle timeout и cancellation. Отрицательная фикстура 0,18 с (не benchmark обещанного hard timeout). |
| Physical metadata, 1 отдельно разрешённый exact ignored тест | PASS (1/1, TokenElevation=False): в специально созданном fixture под target фактически проверены file ID/metadata/owner/ACL и отказ на mismatched ID/hardlink (0,01 с). Optional symlink/reparse subcheck недоступен без дополнительной привилегии: не подтверждён, не повышали права/не повторяли. Private cfg(test) test root отсутствует в production UI/flags. Точное число fixture children до/после — 0. |
| Обычный `cargo run` | PASS, сборка Cargo 4,71 с (не cold start), отвечающее собственное нативное окно. Свежая изолированная SQLite 106 496 байт, `application_id=0x52535443`, `user_version=3`, форматы чтения/записи 1/1. Штатное закрытие точного QA-процесса и Cargo exit 0. |
| SQLite после idle-запуска | Только независимое read-only immutable чтение QA-базы: scans/sources/aliases/apps/plans/dry_run_reviews/operations/steps/audit — все 0, theme 0 (System); WAL/SHM/journal отсутствуют. SHA-256 до/после одинаков: `A432B9B7F0A68FE9484AFE985842A6EF3B0BB9349DD2E0F05101421DEF13D7A2`. |

Все три native ignored теста запущены только по отдельному разрешению и exact scope; никаких других ignored тестов, внешнего helper процесса, elevation/UAC, защищённой установки, live file/clipboard/catalog на F04 или изменения системы. Визуальный click/реальный preview пользователя не проверен. Не квалифицированы machine/registry/native physical targets, чужие user/session/VM, реальный reparse/race, protected install/authorized privileged helper и фактическое исполнение. Fixture PASS не означает право удаления. Остатки DoD указаны в [ROADMAP.md](ROADMAP.md).


## F03-completion: восстановленная cloud-реализация, проверки и незакрытая квалификация

После отключения Windows ПК до коммита пользователь указал продолжить в облаке. В отдельном checkout на основе точного fc995a7 восстановлены исходники текущего WIP: восемь из восьми известных UI-файлов и lock совпали по хэшам; часть Core восстановлена точно, часть source/последних исправлений Core и изменения Main/Product реконструированы. Не считаем всё побайтной копией локального WIP. Оригинальные TECHNICAL_SPEC/DESIGN_SPEC не менялись. В облаке установлен проверенный официальный Rust 1.101.0/rustfmt; Windows MSVC/SDK и нативный GPUI запуск отсутствуют.

- Точный исходный lock восстановлен; cargo metadata --locked --offline --no-deps прошёл. Scoped pinned rustfmt/check и diff-check прошли для Main. Позднее на exact PR #5 head 5e213750 после исправления первого CI (отсутствие импорта PathBuf) Windows CI 52526603954 прошёл глобальный fmt, строгий Clippy, build и тесты. См. точные итоги ниже; это не визуальный запуск.
- В текущем коде добавлены компактные сценарии: настоящая миграция v3→v4 с прежним ID/alias/scan/review/legacy journal/незавершённым intent; typed layout defaults/reopen/invalid widths/visibility/sort/inspector; safe metadata body без raw строк и с отказом при ложном происхождении; exact MSI/ARP flags, unavailable vs missing, причины omissions и bounded native evidence. Обычные тесты этого PR подтверждены фактическим Windows CI (54 PASS); отдельно ignored native сценарии и визуальная проверка не выполнялись.
- Тестовый синтетический UI-каталог 10k строк — только тестовый код; обычный cargo run остаётся реальным продуктом без флагов/данных-образцов. Тестовые действия не читают/пишут пользовательский clipboard, каталоги приложений и чужие SID. В этой cloud-сессии не запускались реальный native scan/PE/icon/Explorer, UAC, actual file mutation или live-инвентарь.
- Hosted Windows workflow добавляет запуск для недрафтовых PR в main на opened/reopened/synchronize/ready_for_review, ручной запуск сохранён, разрешение только contents:read; не добавлены повторные push/main прогоны. Проверить реальные Windows build/test/Clippy и исправить диагностику, а не выводить PASS из конфигурации.
- Для полноценной приёмки нужны Windows запуск обычного cargo run, визуально и интерактивно обе темы, real drag resize/visibility/sort/density/inspector, сохранение/повторное открытие и реакция на ошибку, контекстное меню/Shift+F10/Esc, проверка иконок/PE/подписи на разрешённых fixtures, 10k scroll/performance, min/DPI/Win10/ARM64/UIA и контрольные MSI/ARP наборы. Отдельный read-only loaded-other-SID с точным scope и согласиями написан в отдельном срезе ниже; не читать живые чужие профили для QA.

Предыдущие 28 F03 и 39+3 F04 PASS относятся только к их проверенным Windows версиям. Отдельно разрешённый старый F03 live smoke (169 приложений/279 связей/110 alias/30 пропусков/0 операций) не переносится как проверка нового кода.


### PR #5 — проверенные результаты Windows CI

Первый run остановился в Clippy на отсутствующем импорте PathBuf; исправление только импорта. На точном head 5e213750 [Windows run 52526603954, job 162509162904](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52526603954) успешно выполнены Rust 1.101.0/MSVC, FXC, fmt, strict Clippy, build и workspace tests. 54 обычных теста PASS, 0 failed, 4 intentionally ignored: desktop 9 (+1 ignored native 10k UI), domain 6, engine 5, storage 10, UI 4, Windows 20 (+3 ignored native IPC/physical), helper/doc 0. PR #5 слит в main 475ea6d3. Не запускались нативный GUI пользователя, ignored тесты, 10k visual, новая реальная metadata scan или physical проверка на пользовательских файлах. Точный прежний live F03 smoke остаётся отдельной исторической проверкой.

## F03: отдельная область loaded SID — Windows CI выполнен, нативная приёмка открыта

Срез подготовлен отдельно поверх PR #5. На точном head PR #6 841cff5a [Windows run 52527955974, job 162513739025](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52527955974) прошёл Rust 1.101.0/MSVC, fmt, strict Clippy, build и workspace tests. 60 normal PASS /0 failed /4 intentionally ignored (desktop10, domain6, engine6, storage11, UI4, Windows23, helper/doc0; native10k и три IPC/physical ignored). PR #6 слит в main 1fa03303. Никакого native запуска чужой области и реального перечисления/скана чужих SID в облаке или на рабочем ПК не было.

- Scope source/Main/Core/UI/Product прошли scoped форматирование и статическую проверку по мере реализации; окончательные workspace проверки фиксировать по фактическому CI. Compile/test выполнены реальным hosted Windows CI PR #6; visual/native scope не проверяли.
- Написаны минимальные чистые fixtures: канонические формы SID/исключения/срок выбора/смена owner; отменённый explicit scan с ровно одним отдельным source; exact выбранный SID/фиксированный key, отсев location/command и стабильный ordinal session ID только внутри одного профиля и сессии; запрет foreign source в default Store (даже пустой); cancelled generation не наполняет UI после возврата/повторного открытия. Эти синтетические сценарии выполнены CI; они не читают реальный HKEY_USERS или чужие значения. Нет v5/SQLite writes, foreign display projection без observation token.
- Остаток Windows/VM DoD: настоящий runtime обычного cargo run; проверить, что вход на экран ничего не читает, первый click читает только допустимый список SID и второй выбранный click читает ровно один профиль; listing cap/TTL/deny/unload, отказ own/.DEFAULT/ACL, partial/truncated/cancel; отмена и возврат сразу убирают UI и отбрасывают запоздавшие ответы, same-session refresh сохраняет view ID, новая сессия не сохраняет его; обычный каталог/SQLite hash/counters/preview остаются неизменными. В чужой проекции отсутствуют preview/MSI/PE/icon/clipboard/path/удаление. Для живых чужих данных требуется отдельное явное разрешение и подходящая VM. Без этого F03 не полностью принят.

Предыдущие F03/F04 Windows PASS и разрешённые агрегаты старого F03 остаются строго историческими, не относятся к данному срезу.


## F01-completion: оболочка, v5 и нативная галерея — текущий cloud срез

База текущей доработки — точный PR #6 head 841cff5a, родитель слит после 60 обычных Windows PASS. В новом срезе добавлены WindowGeometry, атомарное сохранение shell_preferences v5, native restore/capture только собственного окна, Auto/Wide/Compact и независимые sidebar groups, synthetic component gallery. TECHNICAL_SPEC/DESIGN_SPEC не изменены.

- Cargo.lock изменён только direct-edge raw-window-handle 0.6.2 уже закреплённой версии, SHA-256 484ffce6e715d465a2d11a45422c1df14313625a028b9a9654dc018e89f12cd9. QA Cargo metadata --locked --offline --no-deps для 7 пакетов прошёл; scoped pinned Rust 1.101.0 fmt/check и статическое ревью пройдены, финальная глобальная проверка отдельно. Новые Windows CI/build/test/Clippy пока не заявлены успешными.
- Написаны компактные обычные tests: signed origin, logical min/max, DPI bounds; реальная изолированная v4→5 миграция с прежними theme/layout, None placement, enum/group mask и отказ частичной/невалидной геометрии, повторное открытие; прежняя v3 fixture теперь проходит v5 и сохраняет старые identity/review/journal. Pure monitor geometry с отрицательными координатами, изменением DPI, offscreen/invalid и tiny work area; Auto <1120 против ручных Wide/Compact; generation ack и late snapshot merge без сохранения startup default. Они ещё не объявлены PASS новой версии до фактического CI.
- Native_component_gallery — один специально ignored test в UI crate, без production route/feature flags. Реальные переиспользуемые компоненты в синтетических Light/Dark, длинные значения, строки/таблица/выбор/меню/инспектор/статусы/клавиатура. Нет catalogue, clipboard, файлов пользователя, SQLite или операций. Не запускалась в этой среде, не заявлены скриншоты или 150% DPI. Отдельно запустить на согласованной Windows среде и проверить.
- Полный DoD F01: обычный cargo run, геометрия после move/resize/reopen и отключения монитора, left/top negative coords, mixed DPI 100/125/150/200%, tiny work area и возврат нормального окна, invalid/missing preference, быстрые изменения/timeout/retry/close, sidebar groups/manual rail/Auto и focus order, галерея обе темы при min/default/4K, длинные RU строки, keyboard-only/UIA/high contrast, Win10 22H2/ARM64 и реальные бюджеты startup/RAM/CPU. В cloud не было нового нативного запуска, визуального действия, реальных monitor reads или сохранения геометрии пользователя; исходный локальный F01 smoke и более поздние PR5/PR6 CI — отдельные доказательства.


## F02-completion: журнал v6 и подробная история — текущий cloud срез

База текущего среза — b9dad3e из PR #7. Domain typed audit, additive legacy watermark/name/phase payload, read-only HistoryPage/Detail и UI реализованы в отдельном checkout. Scoped pinned Rust 1.101.0 fmt/check, diff-check и независимое статическое ревью прошли; собственный Windows CI ещё не заявлен успешным. Оригинальные ТЗ и DESIGN_SPEC не менялись.

- Компактные tests написаны: типизированный PhaseTransition/AuditSequence/operation-level failure/stage/native error, запрет считать 1641/3010/3011 ошибками, legacy outcome missing; настоящая изолированная v5→6 миграция с прежними shell prefs, старым event4/intent/unknown outcome, точным watermark, новым неизменяемым именем и фазой+failure; pagination/cursor + equal timestamp changed audit highwater, reopen, отказ при new missing payload и forged success/wrong phase. Synthetic reboot/partial/uncertain записи без исполнения, v1–5 старые миграции по-прежнему проверяют сохранение прежних ID/alias/settings/планов/журнала. Обычные tests нового среза пока не объявлены PASS до Windows CI.
- Product generation/page state и навигация: old completion не принимается, список и детали page 50, bounded cursor trail 128, detail stamp по updated_at/audit highwater, stale first page остаётся видимой только пассивно при refresh/error, старые записи не становятся вновь активными. Никаких fake operation/preview, raw target/path/SID/commands или replay. Native code copy только явный точный active/focused control, числовое значение, QA не использует реальный clipboard.
- Отдельный ignored native_synthetic_history_fixture: direct typed Store writes только в изолированный свежий QA-профиль, несколько синтетических операций с actual journal payload, без реального scan/исполнения/clipboard; открывает обычный History в test build. Не production route и не обязательный cargo run flag. Не запускался/не объявлен visual PASS в облаке. Native component gallery и 10k/IPC/physical ignored также не считаются выполненными только по зелёному CI.
- Для приёмки нужны Windows собственный CI, обычный cargo run в изолированном разрешённом профиле, реальная checked pagination list/detail/step/audit и keyboard/scroll/focus/refresh/error/version, проверка записанных legacy unknown и op/step failure codes, reopen и сохранение прежних shell/layout/theme. В настоящий пользовательский SQLite не пишем. F06 reconciliation/crash recovery/карантин и F12 отчёт/export не достигнуты.

Предыдущие F02 local 12 PASS/idle v1, F03/F04 Windows smoke, PR5/PR6 CI — доказательства своих версий; не заменяют текущую нативную квалификацию.

## F04-completion: локальное сравнение v7 и диагностика protected helper — текущий cloud срез

Отдельный checkout поверх опубликованного F02 среза aafb574; собственный Windows CI F04 ещё не выполнен, точный результат родительского PR #8 также фиксируется только после его CI. Pinned Rust 1.101.0 scoped fmt/diff-check, независимое статическое ревью v7 и locked cargo metadata --offline --no-deps для 7 пакетов прошли. Cargo.lock добавляет только два прямых ребра к уже зафиксированному sha2 0.10.9 (storage/windows), без изменения registry versions/checksums; SHA-256 D355D2804044B7BDDDC412966B1775778980771AEBF29B02BC2FA5647536E311. Не считать metadata/formatting Windows build/test.

- Новая компактная настоящая SQLite fixture v6→7 проверяет непустую прежнюю review, explicit unsealed marker без восстановления digest, сохранение прежних settings, новую версию с actual comparison, повторную read-only проверку и legacy refusal для replan прежнего семейства. Проверяет точные payload bytes (включая иначе валидную сериализацию), observed identity, application material, source/coverage changes, stale revision, wrong digest, expiry/latest scan, reopen/historical read, удалённый обязательный sidecar и отсутствие операций. Migration v1–6 и прежние journal/alias/settings fixtures по-прежнему должны выполняться, не заявлять PASS до Windows CI.
- Engine Matched только после read-only compare; pure policy fixture не выдаёт выдуманный seal, Comparison NotAvailable. Новый RCH2 закрытый frame/несовместимость с RCH1, linked token role и source guards, HelperDiagnostics cancellation/generation и stale results проверяются компактными чистыми тестами. Корректность исходников не подтверждает настоящий high IPC/подписанный файл/UAC. Не запускались нативные ignored fixtures в текущем срезе.
- Native Settings check не выполняется при обычном входе или старте, проверка только после явной команды, off UI, cooperative cancel/drain, поздний результат не возвращается после отмены/перехода. Никаких фактических чтений установленного helper, пользовательского catalogue/preview, нового Windows GUI, IPC elevated, запуска процесса, установки, изменения прав или UAC в cloud-разработке.
- Для дальнейшей нативной приёмки: обычный cargo run/isolated schema7 reopen и parent migrations, видимые Review comparison/stale/expired/legacy states, отдельный Settings idle/click/loading/result/cancel/focus/route, отсутствие запуска, записи/повышения, проверка безопасных разрешённых synthetic installation fixtures (missing/wrong owner/DACL/reparse/link/PE/identity), не читать настоящие установленные файлы без согласия. Физические проверки не снимают release blocker.
- Protected signed release и high build ещё не утверждены (artifact SHA256 None, HIGH_CAPABILITY_BUILD_REVIEWED=false, CROSS_LOGON_LAUNCH_QUALIFIED=false). Отдельно нужны exact signed release pipeline, secure install/loader/dependency and cross-logon resolution, controlled VM paired actual medium/high token/peer/image/ACL, cancellation/replay/wrong frame, UAC acceptance/decline and explicit launch qualification. High endpoint сейчас всегда fail-closed до native read, никакой VM/активной high квалификации не было. Локальный SHA-256 match не доказывает авторизацию per-action, backup/confirmation/replay и physical ownership будущих удалений; выполнение отсутствует.

Исторические результаты первоначального F04 (39 обычных PASS и 3 отдельных native PASS, ordinary idle v3) относятся только к старому проверенному коду. Full F04 DoD остаётся открытым, см. ROADMAP и SECURITY.

## F05 A+B: selected-app metadata graph v8 — текущий cloud срез

Отдельный worktree на frozen F04 local 8b15db0 (та же опубликованная source tree); PR #8 уже слит main6e38a909 (head81981614, run52535825645, 71 normal/0 failed/6 intentionally ignored), собственный F04/F05 Windows CI ещё фиксируется по факту, не предполагается зелёным. Main scoped pinned Rust 1.101.0 fmt/diff-check прошли, source/Controller review по мере разработки. Новых прямых registry зависимостей Main не добавлял. Оригинальные ТЗ и DESIGN_SPEC сохранены.

- Компактная реальная SQLite fixture расширяет прежнюю проверку v7: exact isolated branded v7 schema с прежними sealed/legacy reviews и settings, миграция v7→8, свежая read-only anchor привязка, записанный synthetic graph (key + default value/неизвестный type metadata, без raw bytes), wrong registry view/cancel refusal, atomic commit/duplicate, bounded page cursor, latest scan stale rejected, reopen historical graph и отсутствие operation/history. Old exact v7 seal не переписывается. Только disposable QA fixture, никаких реальных registry/data reads.
- Pure graph fixture: exact root and nested competing declared root, inferred owner edge, metadata-only hardlink and logical/allocated size, root boundary rejection и no automatic selection/unknown ownership. Native directory record parser fixtures, product generation/cancellation/explicit consent/state and dedup file totals — только написанные синтетические сценарии; не объявлять PASS до Windows CI. No native scan/runtime/clipboard/UAC/actual destructive test в cloud.
- Actual A+B UI acceptance: обычный isolated cargo run, fresh current catalogue/preview, явный экран scope and local metadata persistence, отдельный Start, read-only actual progress/status/partial/empty/error, cancel/Back/stale generation, no automatic read if not Start. Verify row details/graph/static evidence/unknown protection/ownership and logical/allocated known totals/unknown paths/hardlink dedup, 5000 virtual rows/keyboard/both themes/DPI. Ready только после exact metadata commit ack; DB reopen page/source coverage and no inventory/operation modifications. Actual native tests only on approved synthetic test app/controlled VM, never arbitrary user paths/other SIDs; live real catalog needs separate consent.
- Controlled native A+B qualification: actual exact ARP key/current MSI context and changed/disappeared registry, correct wow64/shared/default/named/unknown type lengths without raw content, registry-only no raw locator, selected primary before related aliases, contradictory/ambiguous scope/drive roots blocked, child subkeys partial, permission refusal; bounded independent safe root test tree, reparse/junction escape rejected, symlink/locked/ACL/Unicode/long paths/hardlink metadata/physical ID/changed child/rename/time/cancel/competing roots, false-positive/omission counts. Final root/source invalidation and effective deadline must discard all, cancellation before BEGIN/COMMIT and late UI result reject; don't claim successful partial when exact scope proof failed. Не подтверждать filesystem/registry coverage только по pure parser tests.
- C/D still required: расширенные source coverage и bounded raw registry types only RAM, direct links/Quick/Deep approved roots, MSI component/shared owners/service/task actual evidence and safe versioned rules. Их unit/integration/VM fixtures и actual false positive/omission qualification указаны в ROADMAP. Byte-exact restore F06, mutation F07, full volume F09, AppX F08, installation monitoring F11 не покрываются текущим milestone.

F05 A+B — рабочая узкая интеграция исходников, не полный F05 DoD и не результат проверки реального ПК. Ни один metadata record, score/edge или локально сохранённый graph не доказывает возможность удаления.

## F05 C1: exact App Paths / v9 origin provenance — текущий cloud срез

Отдельный worktree от frozen A+B f329aae, parent F04/own C1 Windows CI не предполагается успешным только по исходникам; точный результат записывается по факту. Pinned Rust 1.101.0 scoped fmt/diff-check, static review, actual fixtures written; no Main dependency update, ТЗ и DESIGN_SPEC сохранены.

- Existing compact real SQLite fixture extended: exact v8 graph with prior real sealed review, migration v8→9 assigns explicit legacy broad-only mode marker, no fabricated origin rows/proof; previous settings/graph/plan unchanged. New Quick exact origins and synthetic current F03 safe-summary + RAM executable hint, Expanded paired App Paths key/default proof metadata, false broad Complete/empty pair/insufficient successful raw proof count and wrong registry view refusal, actual exact historical pair/rollup, current recheck/cancel/stale/reopen and no operation. Historical actual v8 mode None, future new row must have actual provenance; no raw path locator bytes persisted. No real registry/file read.
- Native private raw container/reader fixtures preserve exact types/default/named/zero/unknown bytes under bounds; literal exact DOS UTF-16 with case mismatch/quote/args/%/short alias rejection, attempted raw budget vs successful counters and scope/native proof logic source review, no claim of actual live key/file identity/payload checks in cloud. Core reads raw only if needed exact InstallLocation/App Paths Default proof, not arbitrary selected value payloads. Product compact mode/generation consent fixtures, origin/proof/counters actual typed display written; not Windows PASS until CI.
- Native qualification after CI: normal isolated cargo run, fresh current catalogue/preview, Quick default no extra AppPaths read, explicit Expanded consent exact scope/executable hint, provider missing/unmatched file/locator/FileID/type/path/view/SID/unsafe link/ambiguous competitor/source change/deadline/cancel all refuse or typed partial/invalidated, no display or persistence of stale scope; key+default atomic paired proof only. Verify actual scoped synthetic AppPaths default fixture, necessary raw type/length/counter exact, no siblings/Path/env/commands/selected bulk raw, re-read proof fail discards whole result. DB mode/legacy/row origin/proof/absence of operation and no raw payload, native UI counts/status/filters/keyboard/both themes/DPI. No real user registry/files without consent, no destructive tests.
- C1 actual additional AppPaths only. Other origins NoExactAnchor unavailable, Environment NotRequested; no false complete/empty claim. C2/D future exact anchors and remaining registry/API coverage, VM/UI qualification still open. Full F05 DoD not closed. Byte-exact backup/restore F06 and operation F07 separate.

## F05 C2: independent file scope and v10 exact prior shortcut proof — текущий cloud срез

Отдельный worktree на frozen C1 fd7ebab, parent A+B PR10 Windows CI пока ожидается; prior exact PR9 F04 уже слит после 78 ordinary PASS/0 failed/6 ignored, не live native test. C2 own source pinned fmt/diff-check and fixtures written, separate current Windows CI/GUI/native tests still pending, original ТЗ и DESIGN_SPEC сохранены.

- Existing real isolated SQLite fixture extended v9→v10 with prior actual graph/yet broad-only file row, explicit file legacy marker/no invented suborigin/proof, prior registry v9 modes and origins preserved. New selected standard root Directory and exact synthetic current F03 safe shortcut source counts + RAM hint, direct shortcut metadata outside install root, exact path/FileID/size/stamp/source/target ID guard, wrong root/hint and insufficient successful link read count refusal, incompatible scope/source and false group completion rejection, emitted transient invalidated progress accepted but final persist denied, historical first-root/direct proof and reopen, no operations. No actual user files, MSI, shortcuts/registry read.
- Core strict .lnk parser and proof-budget synthetic tests, exact old source retention/physical path checks and LocalLow/ProgramData policy source reviewed; not native VM acceptance. Product independent file/registry consent generation, exact complete renderable shortcut list vs overflow/unavailable, no-scope/no-read and actual proof counters typed. Tests written not claimed PASS before own Windows CI. No native linked executable contents, shortcut execution, COM resolve or real UAC.
- Windows/VM acceptance: ordinary isolated cargo run, actual authorized selected F03 refresh over own synthetic shortcut set, preserve exact prior matching hint path/FileID/stamp/source in RAM only; no new unrelated traversal on C2. Show exact scope/paths, separate mode+Start; ordinary default no additional root/shortcut read. Exact selected nonredirected LocalLow/ProgramData strict child, blocked shared/protected/personal/redirect/alias/root/competing paths, denied/symlink/junction/Unicode/locked/changed FileID/time. Controlled .lnk valid literal same selected PE and rejects arguments/ambiguous alternatives/relative/foreign/redirection/overflow/mismatch, actual initial/final 2 reads per emitted link; private attempted budget and successful counters, root Directory proof required, final link scope lost => all discarded, no stale persistence. Compare isolated graph metadata, raw payload absent, old v9 legacy read and no operation. UI actual source reasons/coverage/foldup/scroll/keyboard/DPI/themes and source-specific partial/unknown, not fake full scan.
- Remaining D and exact C1/C2 additional registered source dependencies: supported selected-context ID-only MSI component/client API (not cached database), exact current locator, local inert versioned known-folder rules, no broad sweep. Need real Windows compile/tests then controlled synthetic exact MSI/component/client, shared frameworks/false positives/negative rules/registry links/data root refs; not covered by C2. F06 backup and F07 execution separate.


## F05 D1: selected MSI registration graph v11 — текущий cloud срез

Отдельный worktree от frozen C2 3c202178. A+B PR #10 exact 6d47fbb [Windows CI run52543570205](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52543570205) job162567355778, fmt/strict Clippy/build, 81 normal PASS/0 failed/6 intentionally ignored, merge mainfbc1dbe2; не live evidence scan. D1 scoped pinned Rust 1.101.0 fmt/diff-check and fixtures written; own Windows CI/native/GUI/VM pending and parent C1/C2 exact results separately required. ТЗ и DESIGN_SPEC сохранены.

- Existing real SQLite graph fixture extends exact v10→v11 migration with pre-v11 actual shortcut/file-origin/registry graph preserved and explicit legacy mode None (no component proof); new NotRequested graph actual explicit mode. Separate compact synthetic current MSI primary + peer typed exact current identities and complete source fixture, sealed review, independent consent, wrong selected identity rejected; actual accepted root Directory + ordinary File row, exact recorded component membership and per-context known/unknown client counts, matching ObjectId/FileIdentity; no root/wrong physical ID/unrelated object/unmapped peer/missing selected relation/insufficient actual index+two-pass attempts rejected. Reopen exact component graph, candidate Ownership Unknown and no operation. No actual MSI/registry/file read.
- Native Windows source uses supported APIs only, not LocalPackage database. Scoped exact SID/context and bounded enumeration/counters, separate index and positively selected component peer collection, typed path status, exact before/final and cancellation/expiry. Pure synthetic API parsing/map/budget fixtures written (not an actual installation/repair or native execution). Product/UI independent MSI consent/default-off/generation and component list, no action and no raw unknown identity or locator.
- Controlled Windows/VM acceptance after own CI: normal isolated cargo run, fresh approved synthetic MSI install test catalogue (installation only isolated VM, prepared separately), actual selected MSI primary exact context, explicit MSI mode and clear ID-only scope disclosure; default no index. Same-context ID-only bounded enumeration and transient same-context client-ID membership lookup per indexed GUID, unrelated discarded, positive selected membership and exact known/unknown peers across machine/own contexts, shared component GUID different per-user physical paths must remain association not physical sharing; no Everyone/foreign SID, peer paths, source resolve, cache database, repair/custom actions. Actual safe LOCAL key path only within accepted selected root and existing ordinary FileID, registry-encoded/outside/unobserved/nonlocal/mismatch denied, no path reads for registry-only/no root; changed selected state/root invalidates graph, partial/cap/time/cancel truthful. VM false-positive/omission, no extra system reads/writes. Native UI component table/selection/client and counts/keyboard/themes/DPI and actual historical typed metadata/reopen, raw locator/unknown peer IDs absent, no operations. F05 D2 remaining safe rules/SCM/task/additional precise registry/deeper roots open before full DoD, F06/F07 separate.
