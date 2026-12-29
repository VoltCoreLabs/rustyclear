//! Typed per-user table/inspector settings; never persist search text or paths.
use crate::{
    Store,
    error::{StorageError, sql},
};
use rusqlite::{Connection, params};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CatalogSortColumn {
    #[default]
    Name = 0,
    Version,
    Kind,
    Size,
    Date,
    Scope,
}
impl CatalogSortColumn {
    pub const ALL: [Self; 6] = [
        Self::Name,
        Self::Version,
        Self::Kind,
        Self::Size,
        Self::Date,
        Self::Scope,
    ];
    pub const fn index(self) -> usize {
        self as usize
    }
    pub const fn minimum_width(self) -> u16 {
        match self {
            Self::Name => 240,
            Self::Date => 120,
            _ => 100,
        }
    }
    pub const fn from_code(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Name),
            1 => Some(Self::Version),
            2 => Some(Self::Kind),
            3 => Some(Self::Size),
            4 => Some(Self::Date),
            5 => Some(Self::Scope),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CatalogDensity {
    #[default]
    Comfortable = 0,
    Compact = 1,
}
impl CatalogDensity {
    pub const fn from_code(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Comfortable),
            1 => Some(Self::Compact),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramTablePreferences {
    pub widths: [u16; 6],
    pub visible: [bool; 6],
    pub sort: CatalogSortColumn,
    pub descending: bool,
    pub density: CatalogDensity,
    pub inspector_width: u16,
}
impl Default for ProgramTablePreferences {
    fn default() -> Self {
        Self {
            widths: [240, 100, 100, 100, 120, 100],
            visible: [true; 6],
            sort: CatalogSortColumn::Name,
            descending: false,
            density: CatalogDensity::Comfortable,
            inspector_width: 340,
        }
    }
}
impl ProgramTablePreferences {
    pub const MAX_COLUMN_WIDTH: u16 = 640;
    pub const MIN_INSPECTOR_WIDTH: u16 = 300;
    pub const MAX_INSPECTOR_WIDTH: u16 = 480;
    pub fn validate(&self) -> Result<(), StorageError> {
        if !self.visible[0]
            || !self.visible[self.sort.index()]
            || !(300..=480).contains(&self.inspector_width)
            || CatalogSortColumn::ALL.into_iter().any(|c| {
                !(c.minimum_width()..=Self::MAX_COLUMN_WIDTH).contains(&self.widths[c.index()])
            })
        {
            return Err(StorageError::InvalidRecord("program table layout"));
        }
        Ok(())
    }
    fn visibility_mask(&self) -> u8 {
        self.visible
            .iter()
            .enumerate()
            .fold(0, |mask, (i, v)| if *v { mask | (1 << i) } else { mask })
    }
}
pub(crate) fn insert_default_preferences(connection: &Connection) -> Result<(), StorageError> {
    let p = ProgramTablePreferences::default();
    p.validate()?;
    let count=sql("layout_defaults",connection.execute("INSERT INTO program_table_preferences(singleton,name_width,version_width,kind_width,size_width,date_width,scope_width,visible_mask,sort_column,descending,density,inspector_width) VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![p.widths[0],p.widths[1],p.widths[2],p.widths[3],p.widths[4],p.widths[5],p.visibility_mask(),p.sort as u8,p.descending,p.density as u8,p.inspector_width]))?;
    if count != 1 {
        return Err(StorageError::CorruptDatabase);
    }
    Ok(())
}
impl Store {
    pub fn load_program_table_preferences(&self) -> Result<ProgramTablePreferences, StorageError> {
        let (widths,mask,sort,descending,density,inspector_width):([u16;6],u8,u8,u8,u8,u16)=sql("layout_load",self.connection.query_row("SELECT name_width,version_width,kind_width,size_width,date_width,scope_width,visible_mask,sort_column,descending,density,inspector_width FROM program_table_preferences WHERE singleton=1",[],|row|Ok(([row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?],row.get(6)?,row.get(7)?,row.get(8)?,row.get(9)?,row.get(10)?))))?;
        if mask & !0x3f != 0 || descending > 1 {
            return Err(StorageError::CorruptDatabase);
        }
        let mut visible = [false; 6];
        for (i, v) in visible.iter_mut().enumerate() {
            *v = mask & (1 << i) != 0;
        }
        let p = ProgramTablePreferences {
            widths,
            visible,
            sort: CatalogSortColumn::from_code(sort).ok_or(StorageError::CorruptDatabase)?,
            descending: descending == 1,
            density: CatalogDensity::from_code(density).ok_or(StorageError::CorruptDatabase)?,
            inspector_width,
        };
        p.validate().map_err(|_| StorageError::CorruptDatabase)?;
        Ok(p)
    }
    pub fn save_program_table_preferences(
        &mut self,
        p: &ProgramTablePreferences,
    ) -> Result<(), StorageError> {
        p.validate()?;
        let count=sql("layout_save",self.connection.execute("UPDATE program_table_preferences SET name_width=?1,version_width=?2,kind_width=?3,size_width=?4,date_width=?5,scope_width=?6,visible_mask=?7,sort_column=?8,descending=?9,density=?10,inspector_width=?11 WHERE singleton=1",params![p.widths[0],p.widths[1],p.widths[2],p.widths[3],p.widths[4],p.widths[5],p.visibility_mask(),p.sort as u8,p.descending,p.density as u8,p.inspector_width]))?;
        if count != 1 {
            return Err(StorageError::CorruptDatabase);
        }
        Ok(())
    }
}
