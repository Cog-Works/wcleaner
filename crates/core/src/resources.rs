//! UI language resources: a small key-based string table with English as the
//! authoritative fallback. Overlays are keyed by BCP-47-ish tags validated in
//! the settings schema; any missing key in any language falls back to English
//! rather than failing or rendering blank. The resource layer is deliberately
//! static data - no executable content, no file loading, so an invalid or
//! partial translation can never break the shell.

/// English (authoritative) strings.
const EN: &[(&str, &str)] = &[
    ("nav.programs", "Programs"),
    ("nav.operation-history", "Operation history"),
    ("nav.hunter", "Hunter"),
    ("nav.windows-apps", "Windows apps"),
    ("nav.browser-extensions", "Browser extensions"),
    ("nav.browser-cleaner", "Browser cleaner"),
    ("nav.backups", "Backup Manager"),
    ("nav.junk-files", "Junk files"),
    ("nav.windows-tools", "Windows tools"),
    ("nav.autoruns", "Startup programs"),
    ("nav.trace-logs", "Tracing logs"),
    ("nav.settings", "Settings"),
    ("action.refresh", "Refresh inventory"),
    ("action.cancel-scan", "Cancel scan"),
    ("action.refresh-unavailable", "Refresh unavailable"),
    ("action.search", "Search"),
    ("programs.catalog", "Catalog"),
    ("programs.leftovers", "Leftovers"),
    ("programs.export-html", "Export HTML"),
    ("programs.select-visible", "Select visible"),
    ("programs.clear-selection", "Clear selection"),
    ("programs.assign-selected", "Assign selected"),
    ("programs.ungroup-selected", "Ungroup selected"),
    ("programs.set-comment", "Set comment"),
    ("programs.columns", "Columns"),
    ("programs.sort-ascending", "Ascending"),
    ("programs.sort-descending", "Descending"),
    ("action.uninstall-traced", "Uninstall traced program"),
    (
        "action.confirm-traced-uninstall",
        "Confirm traced uninstall",
    ),
    ("action.clean", "Clean"),
    ("action.restore", "Restore"),
    ("action.uninstall", "Uninstall"),
    ("autoruns.startup-entries", "Startup entries"),
    ("autoruns.services", "Services"),
    ("autoruns.scheduled-tasks", "Scheduled tasks"),
    ("settings.theme", "Theme"),
    ("settings.font-scale", "Font scale"),
    ("settings.language", "Language"),
    ("settings.import-export", "Import / export"),
    ("settings.start-module", "Start module"),
    ("settings.visibility", "Module visibility"),
    ("settings.export", "Export settings"),
    ("settings.import", "Import settings"),
    (
        "settings.note",
        "Settings are validated before saving and never carry cleanup consent. Theme applies live; font scale, language, start module, and visibility apply on next launch.",
    ),
];

/// German overlay demonstrating the multi-language mechanism; partial by
/// design - anything missing falls back to English.
const DE: &[(&str, &str)] = &[
    ("nav.programs", "Programme"),
    ("nav.operation-history", "Operationsverlauf"),
    ("nav.hunter", "Jäger"),
    ("nav.windows-apps", "Windows-Apps"),
    ("nav.browser-extensions", "Browser-Erweiterungen"),
    ("nav.browser-cleaner", "Browser-Bereinigung"),
    ("nav.backups", "Sicherungs-Manager"),
    ("nav.junk-files", "Junk-Dateien"),
    ("nav.windows-tools", "Windows-Tools"),
    ("nav.autoruns", "Autostart-Programme"),
    ("nav.trace-logs", "Aufzeichnungsprotokolle"),
    ("nav.settings", "Einstellungen"),
    ("action.refresh", "Inventar aktualisieren"),
    ("action.cancel-scan", "Scan abbrechen"),
    (
        "action.refresh-unavailable",
        "Aktualisierung nicht verfügbar",
    ),
    ("action.search", "Suchen"),
    ("programs.catalog", "Katalog"),
    ("programs.leftovers", "Reste"),
    ("programs.export-html", "HTML exportieren"),
    ("programs.select-visible", "Sichtbare auswählen"),
    ("programs.clear-selection", "Auswahl aufheben"),
    ("programs.assign-selected", "Ausgewählte zuweisen"),
    ("programs.ungroup-selected", "Gruppierung aufheben"),
    ("programs.set-comment", "Kommentar setzen"),
    ("programs.columns", "Spalten"),
    ("programs.sort-ascending", "Aufsteigend"),
    ("programs.sort-descending", "Absteigend"),
    (
        "action.uninstall-traced",
        "Aufgezeichnetes Programm deinstallieren",
    ),
    (
        "action.confirm-traced-uninstall",
        "Aufgezeichnete Deinstallation bestätigen",
    ),
    ("action.clean", "Bereinigen"),
    ("action.restore", "Wiederherstellen"),
    ("action.uninstall", "Deinstallieren"),
    ("autoruns.startup-entries", "Autostart-Einträge"),
    ("autoruns.services", "Dienste"),
    ("autoruns.scheduled-tasks", "Geplante Aufgaben"),
    ("settings.theme", "Design"),
    ("settings.font-scale", "Schriftgrad"),
    ("settings.language", "Sprache"),
    ("settings.import-export", "Import / Export"),
    ("settings.start-module", "Startmodul"),
    ("settings.visibility", "Modulsichtbarkeit"),
    ("settings.export", "Einstellungen exportieren"),
    ("settings.import", "Einstellungen importieren"),
    (
        "settings.note",
        "Einstellungen werden vor dem Speichern geprüft und enthalten niemals eine Bereinigungszustimmung. Das Design gilt sofort; Schriftgrad, Sprache, Startmodul und Sichtbarkeit gelten ab dem nächsten Start.",
    ),
];

/// Look up `key` for `language`, falling back to English for unknown
/// languages and missing keys, and finally to the key itself so a missing
/// English entry is visible rather than blank.
pub fn tr(language: &str, key: &str) -> String {
    let overlay: &[(&str, &str)] = match language.split('-').next().unwrap_or("") {
        "de" => DE,
        _ => &[],
    };
    overlay
        .iter()
        .find(|(candidate, _)| *candidate == key)
        .or_else(|| EN.iter().find(|(candidate, _)| *candidate == key))
        .map(|(_, value)| (*value).to_string())
        .unwrap_or_else(|| key.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_fallback_for_unknown_language() {
        assert_eq!(tr("fr", "nav.programs"), "Programs");
    }

    #[test]
    fn overlay_applies_when_present() {
        assert_eq!(tr("de", "nav.programs"), "Programme");
        assert_eq!(tr("de-AT", "nav.settings"), "Einstellungen");
    }

    #[test]
    fn german_overlay_covers_every_module_title_key() {
        // The desktop renders every module title and nav label through these
        // keys; the overlay must cover all of them for the language selector
        // to be meaningful rather than a demonstration.
        for key in [
            "nav.programs",
            "nav.operation-history",
            "nav.hunter",
            "nav.windows-apps",
            "nav.browser-extensions",
            "nav.browser-cleaner",
            "nav.backups",
            "nav.junk-files",
            "nav.windows-tools",
            "nav.autoruns",
            "nav.trace-logs",
            "nav.settings",
            "action.refresh",
            "action.cancel-scan",
            "action.refresh-unavailable",
            "action.search",
            "programs.catalog",
            "programs.leftovers",
            "programs.export-html",
            "programs.select-visible",
            "programs.clear-selection",
            "programs.assign-selected",
            "programs.ungroup-selected",
            "programs.set-comment",
            "programs.columns",
            "programs.sort-ascending",
            "programs.sort-descending",
            "action.uninstall-traced",
            "action.confirm-traced-uninstall",
            "action.clean",
            "action.restore",
            "action.uninstall",
            "autoruns.startup-entries",
            "autoruns.services",
            "autoruns.scheduled-tasks",
            "settings.theme",
            "settings.font-scale",
            "settings.language",
            "settings.import-export",
            "settings.start-module",
            "settings.visibility",
            "settings.export",
            "settings.import",
            "settings.note",
        ] {
            let german = tr("de", key);
            assert_ne!(german, key, "missing German overlay for {key}");
            assert!(
                DE.iter().any(|(candidate, _)| *candidate == key),
                "key {key} resolves only through the English fallback"
            );
        }
    }

    #[test]
    fn missing_key_falls_back_to_english() {
        assert_eq!(tr("de", "nonexistent.key"), "nonexistent.key");
    }
}
