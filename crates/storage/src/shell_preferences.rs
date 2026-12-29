//! Saved desktop shell preferences. Absent geometry means never saved, not an
//! invented monitor position. All geometry and UI preference fields update in
//! one atomic typed statement, independent of catalogue or operation records.
use crate::{
    Store,
    error::{StorageError, sql},
};
use rusqlite::{Connection, params};
pub use rustyclear_domain::WindowGeometry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum SidebarPreference {
    #[default]
    Auto = 0,
    Wide = 1,
    Compact = 2,
}
impl SidebarPreference {
    pub const fn from_code(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Auto),
            1 => Some(Self::Wide),
            2 => Some(Self::Compact),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellPreferences {
    pub window: Option<WindowGeometry>,
    pub sidebar: SidebarPreference,
    /// Applications, System, Tools; each independently expanded.
    pub groups_expanded: [bool; 3],
}
impl Default for ShellPreferences {
    fn default() -> Self {
        Self {
            window: None,
            sidebar: SidebarPreference::Auto,
            groups_expanded: [true; 3],
        }
    }
}
impl ShellPreferences {
    pub fn validate(&self) -> Result<(), StorageError> {
        if let Some(window) = self.window {
            window
                .validate()
                .map_err(|_| StorageError::InvalidRecord("window geometry"))?;
        }
        Ok(())
    }
    fn group_mask(&self) -> u8 {
        self.groups_expanded
            .iter()
            .enumerate()
            .fold(
                0,
                |mask, (index, expanded)| if *expanded { mask | (1 << index) } else { mask },
            )
    }
}
pub(crate) fn insert_default_shell_preferences(
    connection: &Connection,
) -> Result<(), StorageError> {
    // Exact absence of saved geometry, default Auto and all groups expanded.
    let default = ShellPreferences::default();
    let count=sql("shell_defaults",connection.execute("INSERT INTO shell_preferences(singleton,window_x,window_y,client_width,client_height,dpi,sidebar,group_mask) VALUES(1,NULL,NULL,NULL,NULL,NULL,?1,?2)",params![default.sidebar as u8,default.group_mask()]))?;
    if count != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
type ShellRow = (
    Option<i32>,
    Option<i32>,
    Option<u32>,
    Option<u32>,
    Option<u32>,
    u8,
    u8,
);
impl Store {
    pub fn load_shell_preferences(&self) -> Result<ShellPreferences, StorageError> {
        let (x,y,width,height,dpi,sidebar,mask):ShellRow=sql("shell_load",self.connection.query_row("SELECT window_x,window_y,client_width,client_height,dpi,sidebar,group_mask FROM shell_preferences WHERE singleton=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?,row.get(6)?))))?;
        let window = match (x, y, width, height, dpi) {
            (None, None, None, None, None) => None,
            (Some(x), Some(y), Some(w), Some(h), Some(dpi)) => Some(
                WindowGeometry::new(x, y, w, h, dpi).map_err(|_| StorageError::CorruptDatabase)?,
            ),
            _ => return Err(StorageError::CorruptDatabase),
        };
        if mask & !0b111 != 0 {
            return Err(StorageError::CorruptDatabase);
        }
        let prefs = ShellPreferences {
            window,
            sidebar: SidebarPreference::from_code(sidebar).ok_or(StorageError::CorruptDatabase)?,
            groups_expanded: std::array::from_fn(|i| mask & (1 << i) != 0),
        };
        prefs
            .validate()
            .map_err(|_| StorageError::CorruptDatabase)?;
        Ok(prefs)
    }
    pub fn save_shell_preferences(
        &mut self,
        preferences: &ShellPreferences,
    ) -> Result<(), StorageError> {
        preferences.validate()?;
        let (x, y, width, height, dpi) =
            preferences
                .window
                .map_or((None, None, None, None, None), |window| {
                    (
                        Some(window.x),
                        Some(window.y),
                        Some(window.client_width),
                        Some(window.client_height),
                        Some(window.dpi),
                    )
                });
        let count=sql("shell_save",self.connection.execute("UPDATE shell_preferences SET window_x=?1,window_y=?2,client_width=?3,client_height=?4,dpi=?5,sidebar=?6,group_mask=?7 WHERE singleton=1",params![x,y,width,height,dpi,preferences.sidebar as u8,preferences.group_mask()]))?;
        if count != 1 {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(())
    }
}
