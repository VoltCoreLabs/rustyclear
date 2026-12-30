use thiserror::Error;

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("Локальное хранилище недоступно ({stage}, код {code:?})")]
    Path {
        stage: &'static str,
        code: Option<i32>,
    },
    #[error("Небезопасный путь локального хранилища ({0})")]
    UnsafePath(&'static str),
    #[error("Файл не является поддерживаемой базой RustyClear")]
    ForeignDatabase,
    #[error("Версия локальной базы не поддерживается ({0})")]
    UnsupportedVersion(u32),
    #[error("Не удалось проверить структуру или содержимое локальной базы")]
    CorruptDatabase,
    #[error("Ошибка SQLite ({stage}, код {code:?})")]
    Sql {
        stage: &'static str,
        code: Option<i32>,
    },
    #[error("Некорректная запись ({0})")]
    InvalidRecord(&'static str),
    #[error("Запись не найдена ({0})")]
    NotFound(&'static str),
    #[error("Конфликт существующих записей ({0})")]
    Conflict(&'static str),
    #[error("Достигнут предел локального хранилища ({0})")]
    Limit(&'static str),
    #[error("Исходное наблюдение или область сканирования устарели")]
    EvidenceStale,
    #[error("Сохранение сканирования отменено")]
    EvidenceCancelled,
    #[error("Запрос локального правила отменён")]
    RuleCancelled,
    #[error("Проверка Portable устарела или запись изменилась")]
    PortableStale,
    #[error("Запрос Portable отменён")]
    PortableCancelled,
    #[error("Запрос карантина отменён")]
    QuarantineCancelled,
    #[error("Выбранная резервная копия или её область устарели")]
    QuarantineCopyStale,
    #[error("Запрос резервного копирования отменён")]
    QuarantineCopyCancelled,
    #[error("Не подтверждён текущий владелец резервной копии")]
    QuarantineCopyOwnerUnavailable,
    #[error("Выбранный объект не подходит для отдельной резервной копии")]
    QuarantineCopyIneligible,
    #[error("Область каталога пакетов недоступна")]
    PackageOwnerUnavailable,
    #[error("Наблюдение пакетов или каталог устарели")]
    PackageStale,
    #[error("Сохранение каталога пакетов отменено")]
    PackageCancelled,
    #[error("Выбранная регистрация не подходит для проверки данных семейства")]
    PackageDataIneligible,
    #[error("Выбранная регистрация не подходит для проверки удаления пакета")]
    PackageRemovalIneligible,
    #[error("Проверка деинсталлятора устарела")]
    UninstallPreflightStale,
    #[error("Проверка деинсталлятора отменена")]
    UninstallPreflightCancelled,
    #[error("Выбранная регистрация или текущий граф не подходят для проверки")]
    UninstallPreflightIneligible,
    #[error("Не подтверждён текущий владелец проверки")]
    UninstallPreflightOwnerUnavailable,
    #[error("Не подтверждён текущий владелец снимков")]
    SnapshotOwnerUnavailable,
    #[error("Сравнение доступно только для сохранённых снимков текущего пользователя")]
    SnapshotScopeUnavailable,
    #[error("Локальная история снимков изменилась")]
    SnapshotChanged,
    #[error("Снимки несовместимы ({0:?})")]
    SnapshotIncompatible(rustyclear_domain::SnapshotIncompatibility),
    #[error("Чтение снимков отменено")]
    SnapshotCancelled,
    #[error("Достигнут предел локального сравнения снимков")]
    SnapshotLimit,
}

pub(crate) fn io<T>(stage: &'static str, result: std::io::Result<T>) -> Result<T, StorageError> {
    result.map_err(|error| StorageError::Path {
        stage,
        code: error.raw_os_error(),
    })
}

pub(crate) fn sql<T>(stage: &'static str, result: rusqlite::Result<T>) -> Result<T, StorageError> {
    result.map_err(|error| {
        let code = error.sqlite_error().map(|error| error.extended_code.get());
        StorageError::Sql { stage, code }
    })
}
