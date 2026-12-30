//! Actual copy-only attempt sidecar shared by common History and Quarantine
//! detail. Journal and physical effects are distinct, never a retry command.
use super::super::{byte_label, fact, notice, section};
use super::{MAX_COPY_BYTES, QuarantineCopySettingsData};
use crate::theme::{ColorRole as C, Palette, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyVaultEffect {
    NotAttempted,
    ExistingQualified,
    CollisionNoWrite,
    CreationUnconfirmed,
    Created,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyPayloadEffect {
    NotAttempted,
    CollisionNoWrite,
    CreationUnconfirmed,
    Created,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyDisposition {
    NotAttempted,
    CollisionNoWrite,
    NoOutput,
    CreationUnconfirmed,
    CreatedUnverified,
    Verified,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyReason {
    Cancelled,
    Expired,
    Changed,
    UnsafeOrUnavailable,
    Io,
    Collision,
    Limit,
    GateUnavailable,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct QuarantineCopyIoData {
    pub source_requested: u64,
    pub source_read: u64,
    pub payload_write_requested: u64,
    pub payload_written: u64,
    pub payload_read_requested: u64,
    pub payload_read: u64,
}
#[derive(Clone)]
pub struct QuarantineCopyObservationData {
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub vault_effect: QuarantineCopyVaultEffect,
    pub payload_effect: QuarantineCopyPayloadEffect,
    pub disposition: QuarantineCopyDisposition,
    pub reason: Option<QuarantineCopyReason>,
    pub io: QuarantineCopyIoData,
}
#[derive(Clone)]
pub struct QuarantineCopyAttemptData {
    pub step: u32,
    pub attempt: u32,
    pub plan_revision: u32,
    pub proof_at: SharedString,
    pub confirmed_at: SharedString,
    pub settings: QuarantineCopySettingsData,
    pub reserved_before: u64,
    pub expected_bytes: u64,
    pub content_copy_consent: bool,
    pub observation: Option<QuarantineCopyObservationData>,
    pub reconciliation_required: bool,
}

/// The selected common record supplies its actual relation/manifest/operation.
/// No raw original location, identity, ACL, digest, content or native command.
pub fn quarantine_copy_attempt_panel(data: &QuarantineCopyAttemptData, palette: Palette) -> Div {
    let panel=section("Записанная попытка отдельного резервного копирования",palette)
        .child(notice("Режим BackupOnly · только создание копии","Это история одной попытки чтения исходного файла и отдельной записи содержимого. Исходный объект не предназначен для удаления, перемещения или изменения. Наблюдавшиеся эффекты хранилища и копии не являются подтверждением текущего состояния исходника или разрешением восстановления.",false,palette))
        .child(fact("Ревизия плана копирования",data.plan_revision.to_string(),palette))
        .child(fact("Индекс шага",data.step.to_string(),palette))
        .child(fact("Попытка",data.attempt.to_string(),palette))
        .child(fact("Время проверки метаданных по записи",data.proof_at.clone(),palette))
        .child(fact("Время отдельного подтверждения по записи",data.confirmed_at.clone(),palette))
        .child(fact("Согласие на чтение и сохранение содержимого",if data.content_copy_consent{"Подтверждено в записи"}else{"Не подтверждено в записи"},palette))
        .child(section("Условия по записанному намерению",palette)
            .child(fact("Ревизия настроек",data.settings.revision.to_string(),palette))
            .child(fact("Зафиксированный срок хранения новой записи",data.settings.retention.label(),palette))
            .child(fact("Зафиксированный лимит резервирования",data.settings.quota.label(),palette))
            .child(fact("Зарезервировано до попытки по учёту",byte_label(data.reserved_before),palette))
            .child(fact("Ожидаемый размер копии по записи",byte_label(data.expected_bytes),palette))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Это исторические сведения учёта, не текущий физический объём хранилища. Запись резервирования сохраняется даже при известном завершении без нового выходного файла; наступление срока не означает автоматическое освобождение резерва или удаление."))));
    let panel = if let Some(observation) = &data.observation {
        panel.child(observation_panel(observation, data.expected_bytes, palette))
    } else {
        panel.child(notice("Намерение записано, результат не записан","Неизвестно, предпринимались ли чтение содержимого или создание области/копии. Отсутствие результата не является подтверждением отсутствия выходного файла. Запись резервирования сохраняется; автоматический повтор и удаление не выполняются.",true,palette))
    };
    if data.reconciliation_required {
        panel.child(notice("Нужна сверка","Журнал отмечает необходимость сверки. Неизвестные сведения не достраиваются; история не запускает повтор, очистку, восстановление или удаление записей.",true,palette))
    } else if !data.content_copy_consent
        || requires_reconciliation(data.observation.as_ref(), data.expected_bytes)
    {
        panel.child(notice("Нужна сверка","Отметка журнала о сверке отсутствует, однако сведения согласия или наблюдения не подтверждают согласованный итог этой попытки. Автоматический повтор, исправление или освобождение резерва не выполняются.",true,palette))
    } else {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("В записи не отмечена необходимость отдельной сверки. Это не подтверждает текущее наличие или пригодность копии, состояние исходного файла или разрешение нового действия.")))
    }
}

/// Defensive projection consistency matching the typed observation shape.
/// Never replaces the actual journal result or creates a new outcome.
fn observation_valid(data: &QuarantineCopyObservationData, expected: u64) -> bool {
    use QuarantineCopyDisposition as D;
    use QuarantineCopyPayloadEffect as P;
    use QuarantineCopyVaultEffect as V;
    let io = data.io;
    if expected > MAX_COPY_BYTES
        || data.finished_at.is_some() && data.started_at.is_none()
        || (data.disposition == D::Verified) != data.reason.is_none()
        || io.source_requested > expected * 2 + 2
        || io.source_read > io.source_requested
        || io.payload_write_requested > expected
        || io.payload_written > io.payload_write_requested
        || io.payload_read_requested > expected + 1
        || io.payload_read > io.payload_read_requested
        || (data.vault_effect != V::NotAttempted
            || data.payload_effect != P::NotAttempted
            || io != QuarantineCopyIoData::default())
            && data.started_at.is_none()
        || data.payload_effect != P::NotAttempted
            && !matches!(data.vault_effect, V::ExistingQualified | V::Created)
        || data.payload_effect != P::Created
            && (io.source_requested != 0
                || io.payload_write_requested != 0
                || io.payload_read_requested != 0)
    {
        return false;
    }
    let created = data.vault_effect == V::Created || data.payload_effect == P::Created;
    let unconfirmed = data.vault_effect == V::CreationUnconfirmed
        || data.payload_effect == P::CreationUnconfirmed;
    let collision =
        data.vault_effect == V::CollisionNoWrite || data.payload_effect == P::CollisionNoWrite;
    match data.disposition {
        D::Verified => {
            data.payload_effect == P::Created
                && data.finished_at.is_some()
                && io.source_requested == expected * 2 + 2
                && io.source_read == expected * 2
                && io.payload_write_requested == expected
                && io.payload_written == expected
                && io.payload_read_requested == expected + 1
                && io.payload_read == expected
        }
        D::CreatedUnverified => created,
        D::CreationUnconfirmed => unconfirmed && !created,
        D::CollisionNoWrite => {
            collision
                && !created
                && !unconfirmed
                && data.reason == Some(QuarantineCopyReason::Collision)
        }
        D::NoOutput => !created && !unconfirmed && !collision,
        D::NotAttempted => {
            !created && !unconfirmed && !collision && data.payload_effect == P::NotAttempted
        }
    }
}
fn requires_reconciliation(data: Option<&QuarantineCopyObservationData>, expected: u64) -> bool {
    let Some(data) = data else {
        return true;
    };
    !observation_valid(data, expected)
        || matches!(
            data.disposition,
            QuarantineCopyDisposition::CreatedUnverified
                | QuarantineCopyDisposition::CreationUnconfirmed
        )
}
fn observation_panel(data: &QuarantineCopyObservationData, expected: u64, palette: Palette) -> Div {
    let panel = section("Фактические наблюдения попытки", palette)
        .child(fact(
            "Начало наблюдения",
            data.started_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ))
        .child(fact(
            "Окончание наблюдения",
            data.finished_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ));
    if !observation_valid(data, expected) {
        return panel.child(notice("Согласованный результат не предоставлен","Записанные сведения о создании, чтении и записи противоречивы. Нельзя подтвердить состояние выходного файла или его отсутствие; автоматический повтор и удаление не выполняются.",true,palette));
    }
    let (title, detail, warning) = disposition_notice(data.disposition);
    let panel=panel.child(notice(title,detail,warning,palette))
        .child(fact("Фактический эффект области хранилища",vault_label(data.vault_effect),palette))
        .child(fact("Фактический эффект выходной копии",payload_label(data.payload_effect),palette))
        .child(fact("Записанная причина",data.reason.map_or("Не записана (проверенное наблюдение)",reason_label),palette))
        .child(section("Фактические счётчики I/O",palette)
            .child(fact("Запрошено чтение исходника",byte_label(data.io.source_requested),palette))
            .child(fact("Подтверждено прочитанных байтов исходника",byte_label(data.io.source_read),palette))
            .child(fact("Запрошено записью новой копии",byte_label(data.io.payload_write_requested),palette))
            .child(fact("Подтверждено записанных байтов новой копии",byte_label(data.io.payload_written),palette))
            .child(fact("Запрошено проверочное чтение новой копии",byte_label(data.io.payload_read_requested),palette))
            .child(fact("Подтверждено прочитанных байтов новой копии",byte_label(data.io.payload_read),palette))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Запросы включают неуспешные попытки и проверки конца потока; подтверждённые байты считаются отдельно. Исходник может читаться повторно для проверки. Счётчики не являются дополнительными копиями, физическим размером хранилища или освобождаемым местом."))));
    let panel = if matches!(
        data.disposition,
        QuarantineCopyDisposition::NotAttempted
            | QuarantineCopyDisposition::NoOutput
            | QuarantineCopyDisposition::CollisionNoWrite
    ) {
        panel.child(notice("Известный итог без создания новой копии","По записанному результату новый выходной объект не создан. Квитанция проверенной копии из этого результата не выводится. Ранее сделанное резервирование сохраняется; это не подтверждает отсутствие иных объектов хранилища.",false,palette))
    } else {
        panel
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Только отдельное копирование основного потока, не полный архив дополнительных потоков, ACL, метаданных или всего приложения. Даже проверенная копия относится к моменту наблюдения; текущий исходник и наличие копии сейчас не подтверждены. Квитанция, если она записана в учёте, отображается отдельно. Не выполняются удаление, восстановление, очистка или повтор.")))
}
fn disposition_notice(status: QuarantineCopyDisposition) -> (&'static str, &'static str, bool) {
    match status {
        QuarantineCopyDisposition::NotAttempted => (
            "Создание копии не предпринималось",
            "Намерение записано, но по наблюдаемому результату новая копия не создавалась. Отсутствие изменений других объектов не устанавливается.",
            true,
        ),
        QuarantineCopyDisposition::CollisionNoWrite => (
            "Коллизия без записи",
            "Создание нового выходного объекта не выполнено из-за коллизии. Существующий объект не перезаписывался этим запросом.",
            true,
        ),
        QuarantineCopyDisposition::NoOutput => (
            "Новый выходной объект не создан",
            "Записан известный итог без подтверждённого создания новой области или копии. Существующие объекты не проверены как копии.",
            true,
        ),
        QuarantineCopyDisposition::CreationUnconfirmed => (
            "Создание не подтверждено",
            "Попытка создания могла оставить объект, но создание не подтверждено. Нельзя утверждать, что области или копии нет. Автоматические повтор или удаление запрещены.",
            true,
        ),
        QuarantineCopyDisposition::CreatedUnverified => (
            "Создание подтверждено, копия не проверена",
            "Подтверждено создание области или выходного объекта, но полное проверенное содержимое не подтверждено. Отдельные эффекты указаны ниже. Даже ноль записанных байтов не означает отсутствие созданного объекта; он оставлен без автоматического исправления или удаления.",
            true,
        ),
        QuarantineCopyDisposition::Verified => (
            "Отдельная копия проверена при наблюдении",
            "Зафиксировано создание нового выходного файла, полная запись основного потока и подтверждённая проверка байтов. Это не проверка наличия копии сейчас, не гарантия полного восстановления и не удаление исходника.",
            false,
        ),
    }
}
fn vault_label(effect: QuarantineCopyVaultEffect) -> &'static str {
    match effect {
        QuarantineCopyVaultEffect::NotAttempted => "Не предпринималось",
        QuarantineCopyVaultEffect::ExistingQualified => "Существующая область подтверждена",
        QuarantineCopyVaultEffect::CollisionNoWrite => "Коллизия без записи",
        QuarantineCopyVaultEffect::CreationUnconfirmed => "Создание не подтверждено",
        QuarantineCopyVaultEffect::Created => "Создана новая область",
    }
}
fn payload_label(effect: QuarantineCopyPayloadEffect) -> &'static str {
    match effect {
        QuarantineCopyPayloadEffect::NotAttempted => "Не предпринималось",
        QuarantineCopyPayloadEffect::CollisionNoWrite => "Коллизия без записи",
        QuarantineCopyPayloadEffect::CreationUnconfirmed => "Создание не подтверждено",
        QuarantineCopyPayloadEffect::Created => "Создан новый выходной объект",
    }
}
fn reason_label(reason: QuarantineCopyReason) -> &'static str {
    match reason {
        QuarantineCopyReason::Cancelled => "Отмена",
        QuarantineCopyReason::Expired => "Истекли предусловия",
        QuarantineCopyReason::Changed => "Сведения изменились",
        QuarantineCopyReason::UnsafeOrUnavailable => "Область не допущена или недоступна",
        QuarantineCopyReason::Io => "Ошибка чтения или записи",
        QuarantineCopyReason::Collision => "Коллизия",
        QuarantineCopyReason::Limit => "Достигнут предел",
        QuarantineCopyReason::GateUnavailable => "Отдельная квалификация выполнения недоступна",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_no_output_and_creation_effects_are_distinct() {
        let mut data = QuarantineCopyObservationData {
            started_at: Some("synthetic".into()),
            finished_at: Some("synthetic".into()),
            vault_effect: QuarantineCopyVaultEffect::ExistingQualified,
            payload_effect: QuarantineCopyPayloadEffect::NotAttempted,
            disposition: QuarantineCopyDisposition::NoOutput,
            reason: Some(QuarantineCopyReason::GateUnavailable),
            io: QuarantineCopyIoData::default(),
        };
        assert!(!requires_reconciliation(Some(&data), 0));
        data.vault_effect = QuarantineCopyVaultEffect::Created;
        data.disposition = QuarantineCopyDisposition::CreatedUnverified;
        assert!(requires_reconciliation(Some(&data), 0));
        data.disposition = QuarantineCopyDisposition::NoOutput;
        assert!(requires_reconciliation(Some(&data), 0));
        assert!(requires_reconciliation(None, 0));
    }
}
