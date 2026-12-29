# RustyClear

RustyClear — нативный менеджер жизненного цикла приложений Windows. Проект начинается с GPUI и проверяемого фундамента, без удаления приложений на рабочем компьютере.

## Запуск

В PowerShell из корня проекта:

```powershell
cargo run
```

Нужны Rust stable (базовая версия 1.101), инструменты MSVC x64 и Windows SDK. Если Cargo нет в PATH текущей консоли, используй `& "$env:USERPROFILE\.cargo\bin\cargo.exe" run`. GPUI закреплён на 0.2.2. После создания локального lock-файла и загрузки зависимостей возможен запуск `cargo run --locked --offline`.

GPUI компилирует шейдеры через FXC из Windows SDK. Если холодная сборка сообщает `Failed to find fxc.exe`, найди установленный x64 FXC и задай путь только для текущей консоли:

```powershell
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$fxc = Get-ChildItem -LiteralPath $kits -Directory |
    Where-Object Name -Match '^\d+\.\d+\.\d+\.\d+$' |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName 'x64\fxc.exe' } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
    Select-Object -First 1
if (!$fxc) { throw 'Установленный x64 FXC не найден в Windows SDK' }
$env:GPUI_FXC_PATH = $fxc
cargo run
```

Эта настройка не меняет системный PATH и не записывается в исходники. На рабочей машине путь FXC можно задать один раз в игнорируемом локальном файле `.cargo/config.toml`; он не переносится на другие ПК.

## Текущая граница

Локальный фундамент F01 реализован и проверен на текущей Windows x64: обычный `cargo run` создал нативное окно; показаны реальные данные о текущем процессе, локальные Golos Text и Phosphor, переключение светлой/тёмной темы мышью и клавиатурой. После исправления длинной подписи навигации повторно прошли сборка, форматирование, строгий Clippy и запуск с завершением процесса кодом 0; внешний вид этой последней правки повторно не проверен. Диагностика не читает список установленного ПО и не меняет систему. Это ещё не деинсталлятор; Windows 10 22H2, ARM64, дополнительные DPI, минимальный размер окна, UIA и облачный CI не квалифицированы. Подробности — [TESTING.md](docs/TESTING.md).

Документы: [ТЗ](TECHNICAL_SPEC.md), [дизайн](DESIGN_SPEC.md), [архитектура](docs/ARCHITECTURE.md), [карта этапов](docs/ROADMAP.md), [Windows API](docs/WINDOWS_API.md), [проверки](docs/TESTING.md), [изменения](docs/CHANGELOG.md). Лицензия исходного кода — [MIT](LICENSE); локальные сторонние ассеты поставляются со своими лицензиями.
