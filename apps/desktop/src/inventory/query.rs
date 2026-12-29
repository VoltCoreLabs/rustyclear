//! Bounded in-memory search and sorting over actual, reconciled applications.
//! Index construction and filtering execute on background workers.
use rustyclear_domain::{
    Application, ApplicationScope, Architecture, InstallationType, Protection,
};
use rustyclear_storage::{
    InventoryDetails, InventoryItem, InventoryObservationToken, InventorySource, RegistrationFlag,
};
use rustyclear_ui::components::programs::{ProgramColumn, ProgramSort};
use std::cmp::Ordering;

pub(crate) struct IndexedApplication {
    pub application: Application,
    pub sources: Vec<InventorySource>,
    pub stable_id: bool,
    pub observation: Option<InventoryObservationToken>,
    pub details: InventoryDetails,
    name: String,
    publisher: String,
    location: String,
    version: String,
}

impl IndexedApplication {
    pub fn new(item: InventoryItem) -> Self {
        let InventoryItem {
            application,
            sources,
            stable_id,
            observation,
            details,
        } = item;
        let name = application.name.to_lowercase();
        let publisher = application
            .publisher
            .as_deref()
            .unwrap_or_default()
            .to_lowercase();
        let location = application
            .install_location
            .as_ref()
            .map_or_else(String::new, |path| path.display_lossy().to_lowercase());
        let version = application
            .version
            .as_deref()
            .unwrap_or_default()
            .to_lowercase();
        Self {
            application,
            sources,
            stable_id,
            observation,
            details,
            name,
            publisher,
            location,
            version,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Filter {
    Kind,
    Architecture,
    Scope,
    Size,
    Protection,
    SystemComponent,
}

impl Filter {
    pub const ALL: [Self; 6] = [
        Self::Kind,
        Self::Architecture,
        Self::Scope,
        Self::Size,
        Self::Protection,
        Self::SystemComponent,
    ];
    const fn index(self) -> usize {
        self as usize
    }
    fn labels(self) -> &'static [&'static str] {
        match self {
            Self::Kind => &["Тип: все", "Тип: Win32", "Тип: MSI", "Тип: другие"],
            Self::Architecture => &[
                "Арх.: все",
                "Арх.: x86",
                "Арх.: x64",
                "Арх.: ARM",
                "Арх.: ARM64",
                "Арх.: неизвестно/иная",
            ],
            Self::Scope => &[
                "Область: все",
                "Область: компьютер",
                "Область: пользователь",
                "Область: другая/неизвестно",
            ],
            Self::Size => &["Размер: все", "Размер: известен", "Размер: неизвестен"],
            Self::SystemComponent => &[
                "Системные: все",
                "Системные компоненты",
                "Не отмечен системным",
                "Системность: неизвестно/конфликт",
            ],
            Self::Protection => &[
                "Защита: все",
                "Защищённые",
                "Защита: неизвестно",
                "Без признака защиты",
            ],
        }
    }
}

#[derive(Clone)]
pub(crate) struct Query {
    pub text: String,
    pub sort: ProgramSort,
    filters: [usize; 6],
}

impl Default for Query {
    fn default() -> Self {
        Self {
            text: String::new(),
            sort: ProgramSort {
                column: ProgramColumn::Name,
                descending: false,
            },
            filters: [0; 6],
        }
    }
}

impl Query {
    pub fn cycle(&mut self, filter: Filter) {
        let value = &mut self.filters[filter.index()];
        *value = (*value + 1) % filter.labels().len();
    }

    pub fn filter_label(&self, filter: Filter) -> &'static str {
        filter.labels()[self.filters[filter.index()]]
    }

    pub fn sort(&mut self, column: ProgramColumn) {
        self.sort = ProgramSort {
            column,
            descending: self.sort.column == column && !self.sort.descending,
        };
    }

    pub fn evaluate(&self, catalog: &[IndexedApplication]) -> Vec<usize> {
        let text = self.text.trim().to_lowercase();
        let mut visible = catalog
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                (text.is_empty()
                    || row.name.contains(&text)
                    || row.publisher.contains(&text)
                    || row.location.contains(&text))
                    && self.matches(row)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        visible.sort_unstable_by(|&a, &b| self.compare(&catalog[a], &catalog[b]));
        visible
    }

    fn matches(&self, row: &IndexedApplication) -> bool {
        let application = &row.application;
        let kind = match self.filters[0] {
            1 => application.installation_type == InstallationType::Win32,
            2 => application.installation_type == InstallationType::Msi,
            3 => !matches!(
                application.installation_type,
                InstallationType::Win32 | InstallationType::Msi
            ),
            _ => true,
        };
        let architecture = match self.filters[1] {
            1 => application.architecture == Architecture::X86,
            2 => application.architecture == Architecture::X64,
            3 => application.architecture == Architecture::Arm,
            4 => application.architecture == Architecture::Arm64,
            5 => matches!(
                application.architecture,
                Architecture::Unknown | Architecture::Neutral
            ),
            _ => true,
        };
        let scope = match self.filters[2] {
            1 => matches!(application.scope, ApplicationScope::Machine),
            2 => matches!(application.scope, ApplicationScope::User(_)),
            3 => matches!(
                application.scope,
                ApplicationScope::Unknown | ApplicationScope::Provisioned
            ),
            _ => true,
        };
        let size = match self.filters[3] {
            1 => application.estimated_size.is_some(),
            2 => application.estimated_size.is_none(),
            _ => true,
        };
        let protection = match self.filters[4] {
            1 => application.protection == Protection::Protected,
            2 => application.protection == Protection::Unknown,
            3 => application.protection == Protection::NotProtected,
            _ => true,
        };
        let system = match self.filters[5] {
            1 => row.details.system_component() == RegistrationFlag::Set,
            2 => row.details.system_component() == RegistrationFlag::Clear,
            3 => matches!(
                row.details.system_component(),
                RegistrationFlag::Unknown | RegistrationFlag::Conflicting
            ),
            _ => true,
        };
        kind && architecture && scope && size && protection && system
    }

    fn compare(&self, a: &IndexedApplication, b: &IndexedApplication) -> Ordering {
        use ProgramColumn as C;
        let x = &a.application;
        let y = &b.application;
        let descending = self.sort.descending;
        let primary = match self.sort.column {
            C::Size => optional_cmp(
                x.estimated_size.as_ref().map(|size| size.bytes),
                y.estimated_size.as_ref().map(|size| size.bytes),
                descending,
            ),
            C::Date => optional_cmp(
                x.installation_date.as_ref().map(|date| date.timestamp),
                y.installation_date.as_ref().map(|date| date.timestamp),
                descending,
            ),
            C::Name => direction(a.name.cmp(&b.name), descending),
            C::Version => optional_cmp(
                (!a.version.is_empty()).then_some(&a.version),
                (!b.version.is_empty()).then_some(&b.version),
                descending,
            ),
            C::Kind => direction(
                kind_label(x.installation_type).cmp(kind_label(y.installation_type)),
                descending,
            ),
            C::Scope => direction(scope_label(&x.scope).cmp(scope_label(&y.scope)), descending),
        };
        primary
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| x.id.as_uuid().as_u128().cmp(&y.id.as_uuid().as_u128()))
    }
}

fn direction(order: Ordering, descending: bool) -> Ordering {
    if descending { order.reverse() } else { order }
}

fn optional_cmp<T: Ord>(x: Option<T>, y: Option<T>, descending: bool) -> Ordering {
    match (x, y) {
        (Some(a), Some(b)) => direction(a.cmp(&b), descending),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

pub(crate) fn scope_label(scope: &ApplicationScope) -> &'static str {
    match scope {
        ApplicationScope::Machine => "Компьютер",
        ApplicationScope::User(_) => "Пользователь",
        ApplicationScope::Provisioned => "Подготовлено",
        ApplicationScope::Unknown => "Неизвестно",
    }
}

pub(crate) fn kind_label(kind: InstallationType) -> &'static str {
    match kind {
        InstallationType::Win32 => "Win32",
        InstallationType::Msi => "MSI",
        InstallationType::Msix => "MSIX",
        InstallationType::Portable => "Portable",
        InstallationType::Pwa => "PWA",
        InstallationType::Unknown => "Неизвестно",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_sizes_remain_last_in_both_sort_directions() {
        assert_eq!(optional_cmp(Some(2), None, false), Ordering::Less);
        assert_eq!(optional_cmp(Some(2), None, true), Ordering::Less);
        assert_eq!(optional_cmp(Some(2), Some(4), true), Ordering::Greater);
    }
}
