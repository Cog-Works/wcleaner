//! Portable presentation shared by the Programs grid and its export action.
use crate::{
    InventoryExportFormat as Format, InventoryExportRow, export_inventory, export_table,
    export_trace_list,
};
use wcleaner_core::inventory_view::{InventoryColumn, InventoryRow};
use wcleaner_trace_library::TraceLogSummary;

/// Owned export projection. None selects the regular tabular schema; Some
/// uses the requested columns in display order.
pub enum Snapshot {
    Programs(Vec<InventoryRow>, Option<Vec<InventoryColumn>>),
    Traces(Vec<TraceLogSummary>),
}

impl Snapshot {
    pub fn row_count(&self) -> usize {
        match self {
            Self::Programs(programs, _) => programs.len(),
            Self::Traces(logs) => logs.len(),
        }
    }

    pub fn render(&self, format: Format) -> String {
        match self {
            Self::Programs(programs, Some(columns)) => {
                let headers = columns
                    .iter()
                    .map(|column| column.label())
                    .collect::<Vec<_>>();
                let rows = programs
                    .iter()
                    .map(|program| {
                        columns
                            .iter()
                            .map(|column| column_value(*column, program))
                            .collect()
                    })
                    .collect::<Vec<_>>();
                export_table(&headers, &rows, format)
            }
            Self::Programs(programs, None) => {
                let rows = programs
                    .iter()
                    .map(|row| InventoryExportRow::from(row.entry.as_ref()))
                    .collect::<Vec<_>>();
                export_inventory(&rows, format)
            }
            Self::Traces(logs) => export_trace_list(logs, format),
        }
    }
}

pub fn format_size(size_bytes: Option<u64>) -> String {
    let Some(bytes) = size_bytes else {
        return String::new();
    };
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn column_value(column: InventoryColumn, row: &InventoryRow) -> String {
    match column {
        InventoryColumn::Name => row.entry.display_name.clone(),
        InventoryColumn::Size => format_size(row.entry.size_bytes),
        InventoryColumn::Version => row.entry.version.clone().unwrap_or_default(),
        InventoryColumn::Type => format!("{:?}", row.entry.kind),
        InventoryColumn::InstallationDate => row.install_date.clone().unwrap_or_default(),
        InventoryColumn::Company => row.entry.publisher.clone().unwrap_or_default(),
        InventoryColumn::Comment => row.comment.clone(),
        InventoryColumn::UninstallString => row.entry.uninstall_command.clone().unwrap_or_default(),
        InventoryColumn::RegistryKey => row.entry.registry_key.clone().unwrap_or_default(),
        InventoryColumn::Website => row.website.clone().unwrap_or_default(),
        InventoryColumn::AccountScope => format!("{:?}", row.entry.account_scope),
        InventoryColumn::ProductId => row.entry.product_id.clone().unwrap_or_default(),
    }
}
