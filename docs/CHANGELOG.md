# Изменения

## 2026-12-29 — F04-completion, локальное сравнение v7 и protected helper readiness (приёмка ожидается)

- SQLite v7: exact per-revision legacy unsealed marker и versioned SHA-256 seal фактических immutable plan bytes и bound observed identity/app/scope/scan/revision/timestamps + fingerprints actual application/observation material. Атомарная запись и read-only проверка актуальности/сравнения, нет forged legacy digest, MAC/подписи/полномочия. UI показывает статус сравнения, не hash; preview не operation.
- Настройки: отдельная явная отменяемая read-only диагностика единственного fixed installed helper, физическая цепь, защищённые owner/ACL, retained bounded x64 PE/identity/stamp, раздельные installation/release/launch states и отсутствие автоматического запуска. Нет записи readiness в SQLite.
- Отдельный RCH2 capability-only source с paired medium/high tokens и actual peer/image checks, прежний RCH1 сохранён. Approved artifact digest отсутствует, high build/cross-logon launch qualification false, high internal endpoint закрыт до native checks. Нет launcher, фактического UAC/отказа, доверенной установки или per-action executor.
- Scoped fmt/статическое ревью, locked metadata; два direct lock edge к существующему sha2 0.10.9. Synthetic v6→7/material/expiry/legacy/absence-operation tests и чистые protocol/cancellation tests написаны. Собственный Windows CI/нативная/VM приёмка текущего среза ожидаются. Реальные файлы/установленный helper/данные пользователя не проверялись.

## 2026-12-29 — F02-completion, журнал v6 и подробная история (PR #8 слит по CI, native приёмка открыта)

- Аддитивная SQLite v6 сохраняет v1–5. Legacy watermark по реальной audit.sequence, старые события не переписываются и не реконструируются. Новые operation name snapshot, actual from/to/recorded_at/optional typed failure сохраняются атомарно с header/event; отсутствующее старое значение явно unknown, отсутствующее новое — повреждение записи. Native Win32/HRESULT code и scope/phase валидируются, MSI успешная перезагрузка не маскируется как ошибка.
- Настоящая read-only история: имя на момент операции или помеченное текущее имя старой записи, фактический mode/revision/status, execution-independent step intent/outcomes/unknown/partial/reboot/audit и типизированный error. Keyset paging (UI 50, API ≤100), version stamp effective updated_at + audit highwater, bounded cursor trail, stale данные не активируются. Явное копирование только записанного числового native code. F04 preview не является operation, нет replay/удаления/export.
- Typed fixtures v5→6 nonempty, rename/phase/legacy/limits/reopen и отдельный ignored native_synthetic_history_fixture в fresh isolated QA profile. [Windows CI PR #8](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52535825645) head81981614, fmt/strict Clippy/build, 71 normal PASS/0 failed/6 intentionally ignored, merge main6e38a909. Первый synthetic InvalidPlan исправлен только недостающими обязательными typed Preconditions. Визуальная приёмка/ignored fixture не выполнялись. Никаких реальных операций/чтения/изменения пользовательского журнала.

## 2026-12-29 — F01-completion, оболочка и настройки (PR #7 принят по CI, native приёмка открыта)

- SQLite v5 shell_preferences: сохранённая нормальная геометрия или её точное отсутствие, signed physical origin, logical client size/DPI bounds; отдельные Auto/Wide/Compact и три группы sidebar, additive migration сохраняет v1–4. Обычный cargo run, без feature flag.
- Startup ожидание прежнего Store actor до 2 с, собственный HWND синхронно при старте в рабочей области доступного монитора, actual DPI/frame/client revalidation и limited fallback; никогда поздний скачок после загрузки. Generation/coalescing, 400 мс debounce, сохранение последней записи, явные error/pending, без записи выдуманного startup default.
- Sidebar 216/56 и Auto <1120, ручная настройка Wide/Compact, группы, keyboard/focus. Внутренняя Light/Dark native component gallery, synthetic-only ignored test, не экран релизного продукта.
- [Windows CI PR #7](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52532511942) head ae847b49: fmt/strict Clippy/build/66 ordinary PASS, 0 failed/5 ignored, main87300a9e. После переноса gallery в desktop ignored harness pure UI tests прошли, ранее loader 0xc0000139 (конкретный символ неизвестен). Нативный visual/monitor/DPI/UIA/VM остаются непроверенными. Direct lock edge raw-window-handle 0.6.2. F01 полный DoD ещё открыт.

## 2026-12-29 — F03, отдельная loaded-SID область (PR #6 принят по CI, native приёмка открыта)

- Независимый экран «Другой загруженный профиль»: два явных действия (разрешить ограниченный list SID, выбрать и подтвердить чтение одного SID), отдельный typed foreign source/status/coverage, owner check, срок выбора 10 минут, bounded list 128 вариантов/4096 ключей/5 секунд. Default семь источников прежние; нет загрузки hive, повышения прав или автоматического чужого скана.
- Читаются только восемь разрешённых регистрационных полей, без путей/uninstall/modify/URL/иконок и без MSI/PE/App Paths. В RAM сессии стабильный ordinal view ID, только внутри точного выбранного SID; нет миграции для чужой области или записи её данных в SQLite (v5 только настройки оболочки), alias в обычный каталог или observation token. Нет preview/clipboard/path/удаления; UI немедленно очищает область при возврате/отмене, работник кооперативно отменяется, stale результаты отбрасываются.
- Scoped fmt/static и компактные fixtures: [Windows CI PR #6](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52527955974) на 841cff5a прошёл fmt/Clippy/build/60 ordinary PASS/0 failed/4 ignored; merge main1fa03303. Реальный экран/VM и чужой live scan не подтверждены. Реальных чужих профилей никто не читал, полный F03 DoD не закрыт.

## 2026-12-29 — F03-completion, рабочий каталог (текущая cloud-реализация, приёмка ожидается)

- SQLite v4: аддитивная миграция, typed layout defaults 340px inspector, сохранение ширин/видимости/сортировки/плотности/инспектора через текущий actor с подтверждением последней записи. Drag/keyboard/context actions в обычном UI; без новых продуктовых feature flags.
- Поля реестра/MSI с distinct Missing/Unavailable/Invalid и независимыми SystemComponent/NoRemove; безопасная typed source summary без raw commands/URLs/файловых путей. MSI Summary Template, constrained supplemental App Paths/Start Menu/Desktop, уникальный связанный PE, cache-only Authenticode, lazy физически квалифицированные иконки, unknown/fallback при неподтверждённом evidence. Не добавляют apps/aliases по имени и не доказывают право удаления.
- После отсоединения ПК по просьбе пользователя текущая разработка перенесена в облако; lock/известные 8 UI-файлов восстановлены точно, часть остальных исходников реконструирована. Pinned rustfmt, точная lock metadata; [Windows CI PR #5](https://github.com/VoltCoreLabs/rustyclear/actions/runs/52526603954) на head 5e213750 прошёл fmt/strict Clippy/build и 54 обычных теста (0 failed, 4 intentionally ignored). PR #5 слит 475ea6d3; нативный запуск и интерактивное/10k/DPI/реальные metadata подтверждение остаются открытыми. Hosted Windows CI на недрафтовых PR, не на каждом push/main.
- До F03 DoD отдельная приёмка написанного среза loaded-other-SID области и оставшаяся квалификация; не считать исходники завершённой задачей. F05/удаление не начаты.

## 2026-12-29 — F04, предварительная проверка и безопасность

- Явный preview только актуальной стабильной строки, неизменяемые Review/Verify DryRun plan+v3 точная scan/alias/time binding, защита от stale/revision/clock, family lock от generic operation; никаких выполненных шагов или подтверждения изменения.
- Typed security policy (protected roots, candidate/record confidence не authority), ограниченный reusable read-only physical user-file validator по actual handle/FileId/owner/ACL/size без чтения содержимого или изменений. Machine/registry/native/digest и полная физическая ownership verification не подключены.
- Реальный ограниченный local same-owner/logon/session capability IPC и отдельный ordinary-user helper binary. Protected installation/UAC/VM/per-action protocol для будущих изменений не приняты. Desktop не запускает helper автоматически.
- На конечной версии fmt и строгий Clippy прошли; 39 обычных тестов и 3 отдельных разрешённых нативных фикстуры PASS (2 IPC и own synthetic physical metadata/ACL/ID; symlink subcheck без дополнительной привилегии недоступен). Обычный изолированный startup F04 создал отвечающее окно и SQLite v3; idle-база без сканов/планов/reviews/операций, выход 0. Реальный preview/визуальный click, пользовательские файлы и UAC не тестировались. До F05 отдельно завершаются применимые открытые F01–F03 требования; полная матрица DoD остаётся открытой.

## 2026-12-29 — F03, Win32/MSI каталог

- Реальный ограниченный read-only discovery HKLM 32/64 и точный текущий пользователь, MSI installed-only. Преобразование метаданных, точные identity keys и осторожное сопоставление проверенных MSI-регистраций; неоднозначные/частичные источники не считаются доказательством отсутствия.
- Аддитивная SQLite v1→v2 с сохранением прежних записей: scans, aliases и sources; стабильные ID и явные RAM-only конфликты при старом alias, отличающемся MSI-контексте и конкурирующих владельцах. Не сохраняются сырые uninstall-команды или файловые пути установки в базе.
- Страница «Программы»: явное обновление, прогресс и отмена, реальный виртуализированный список, поиск/фильтры/сортировка, выбор и read-only детали. Вставка Unicode-текста только по явной команде в поиск, вне UI-потока и с ограничением.
- Финальные локальные fmt, строгий Clippy и 28 тестов прошли; обычный QA-запуск создал отвечающее окно и SQLite v2, idle-проверка подтвердила 0 сканов/источников/приложений/операций, выход 0. Первоначальный QA не читал живой инвентарь ПК или пользовательский clipboard; позднее один отдельно разрешённый F03 read-only smoke на текущем ПК показал реальные 169 приложений, 279 связей/110 aliases, 30 пропусков и 0 конфликтов/операций. Post-scan интерактивные сценарии и полная визуальная/контрольная приёмка не тестировались. Drag-resize/сохранение колонок и полная матрица 10k/DPI/ОС остаются открытыми. Системные изменения и удаление не подключены.

## 2026-12-29 — F02, домен и SQLite

- Независимый домен: типизированные приложения/идентичности, объекты, свидетельства, кандидаты, неизменяемые планы, операции, ошибки и модель карантина без исполнителя.
- Реальная SQLite v1 (rusqlite 0.44.0), атомарная инициализация через временный соседний файл, отказ от неизвестной схемы и небезопасных путей. Последовательный фоновый worker, фактическое сохранение темы и страница истории без образцов.
- Транзакционный журнал намерений, исходов и аудита; точные ограничения ревизий, переходов и dry-run; незавершённые записи требуют сверки, не повторяются автоматически.
- Локально прошли 12 тестов workspace, fmt, строгий Clippy, обычный запуск с реально созданной SQLite v1 в изолированном QA-профиле и exit 0. Независимое ревью завершено. Визуальная проверка новых экранов и матрица ОС остаются открытыми.
- Инвентаризация установленного ПО, изменение системы и восстановление ещё не реализованы. Следующий этап F03 (Win32/MSI только на чтение). [Проверки](TESTING.md).

## 2026-12-29 — F01, локальный фундамент

- Рабочий workspace и точные версии GPUI/windows-rs; стандартное нативное Windows-окно запускается через `cargo run`.
- Единые токены Light/Dark/System, локальные Golos Text/Phosphor, диагностика архитектуры и прав текущего процесса, клавиатурные действия. Исправлена длинная подпись навигации.
- Локальная сборка, форматирование, строгий Clippy, запуск и первичная визуальная проверка успешны. Подробные результаты и ограничения — [TESTING.md](TESTING.md).
- Сканирование и удаление ещё недоступны; не заявлены Win10 22H2/ARM64, полноценная доступность, дополнительные DPI и выполнение облачного CI.
