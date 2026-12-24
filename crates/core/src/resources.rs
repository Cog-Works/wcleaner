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
    ("action.help", "Help"),
    ("help.close", "Close help"),
    (
        "help.no-topics",
        "No help topics are available for this module yet.",
    ),
    ("diagnostics.heading", "Support diagnostics"),
    ("diagnostics.prepare", "Prepare diagnostic export"),
    ("diagnostics.preparing", "Preparing redacted export..."),
    (
        "diagnostics.review-note",
        "Review the redacted export below. Nothing is written or sent until you confirm; there is no automatic upload or telemetry.",
    ),
    ("diagnostics.writing", "Writing reviewed local export..."),
    ("diagnostics.write-reviewed", "Write reviewed export"),
    ("diagnostics.discard", "Discard"),
    ("diagnostics.dismiss", "Dismiss"),
    (
        "diagnostics.written",
        "Export written locally to {}; nothing was uploaded.",
    ),
    ("diagnostics.failed", "Diagnostic export failed: {}"),
    (
        "settings.current-summary",
        "Theme: {} · font scale {}% · font {} · start module {} · language {}",
    ),
    (
        "tools.load-error",
        "custom Windows tools could not be loaded; built-in tools remain available: {}",
    ),
    (
        "tools.shown-note",
        "{} tools shown; launch is never repair completion",
    ),
    ("action.cancel-scan", "Cancel scan"),
    ("action.refresh-unavailable", "Refresh unavailable"),
    ("action.search", "Search"),
    ("programs.catalog", "Catalog"),
    ("programs.leftovers", "Leftovers"),
    ("programs.export-html", "Export HTML"),
    ("export.standard", "Export: standard fields"),
    ("export.visible", "Export: visible columns ✓"),
    ("export.programs", "Export programs"),
    ("export.traces", "Export matching traces"),
    ("export.failed", "Export failed: {}"),
    ("export.extension", "Choose a new .{} file"),
    ("export.saved", "Exported {} rows to {}"),
    ("programs.select-visible", "Select visible"),
    ("programs.select-entry", "Select {}"),
    ("programs.deselect-entry", "Deselect {}"),
    ("programs.clear-selection", "Clear selection"),
    ("programs.assign-selected", "Assign selected"),
    ("programs.ungroup-selected", "Ungroup selected"),
    ("programs.set-comment", "Set comment"),
    ("programs.columns", "Columns"),
    ("programs.sort-ascending", "Ascending"),
    ("programs.sort-descending", "Descending"),
    ("action.confirm-uninstall", "Confirm uninstall"),
    (
        "action.confirm-unsigned-uninstall",
        "Run unsigned uninstaller",
    ),
    (
        "programs.unsigned-found",
        "The uninstaller for {} was not started, because it has no digital signature. Choose Uninstall again to review and continue.",
    ),
    (
        "programs.unsigned-armed",
        "The uninstaller for {} has no digital signature, so Windows cannot confirm who made it. Continue only if you trust this program.",
    ),
    (
        "programs.running-vendor-uninstall",
        "Running vendor uninstaller for {}...",
    ),
    (
        "programs.uninstall-armed",
        "Uninstall armed for {}; press Ctrl+U again to confirm.",
    ),
    (
        "programs.uninstall-no-target",
        "No program is available for uninstall.",
    ),
    (
        "programs.uninstall-wrong-module",
        "Ctrl+U uninstall is available only while the Programs module is active.",
    ),
    ("programs.details", "Details"),
    ("programs.mode-list", "List"),
    ("programs.mode-icons", "Icons"),
    ("programs.group-none", "No grouping"),
    ("programs.group-new", "New programs"),
    ("programs.group-publisher", "Publisher"),
    ("programs.group-type", "Type"),
    ("programs.group-scope", "Account scope"),
    ("programs.group-custom", "Custom group"),
    ("programs.badge-new", "New"),
    ("programs.badge-update", "Update"),
    ("programs.badge-hidden", "Hidden"),
    ("programs.badge-system", "System"),
    ("programs.version", "Version"),
    ("programs.install-date", "Install date"),
    ("programs.location", "location"),
    ("programs.product", "product"),
    ("programs.registry", "Registry"),
    ("programs.uninstall-cmd", "uninstall"),
    ("programs.new-only", "New only"),
    ("programs.updates-only", "Updates only"),
    ("programs.hidden-shown", "Hidden shown"),
    ("programs.show-hidden", "Show hidden"),
    ("programs.system-shown", "System shown"),
    ("programs.show-system", "Show system"),
    ("programs.group", "Group:"),
    ("programs.sort", "Sort:"),
    ("programs.comment", "Comment"),
    ("programs.website", "Website"),
    ("programs.help-link", "Help link"),
    ("programs.update-link", "Update link"),
    ("column.name", "Name"),
    ("column.size", "Size"),
    ("column.version", "Version"),
    ("column.type", "Type"),
    ("column.installation-date", "Installation Date"),
    ("column.company", "Company"),
    ("column.uninstall-string", "Uninstall String"),
    ("column.registry-key", "Registry Key"),
    ("column.scope", "Scope"),
    ("column.product-id", "Product ID"),
    ("history.states", "states:"),
    ("history.items", "items:"),
    ("history.updated", "updated"),
    ("action.uninstall-traced", "Uninstall traced program"),
    (
        "action.confirm-traced-uninstall",
        "Confirm traced uninstall",
    ),
    ("trace.monitor-title", "Monitor installation"),
    ("trace.installer-placeholder", "Installer path"),
    ("trace.browse-installer", "Browse installer..."),
    ("trace.start-monitor", "Start monitored install"),
    ("trace.cancel-monitor", "Cancel capture"),
    ("trace.import-archive", "Import archive..."),
    ("trace.rename-placeholder", "New trace log name"),
    (
        "trace.rename-note",
        "The Rename action on a log uses this name.",
    ),
    (
        "trace.monitor-note",
        "Capture uses the validated CLI/worker monitored-installer path; cancellation is never reported as a successful trace. Explorer integration is registered separately per user.",
    ),
    ("trace.inspect", "Inspect"),
    ("trace.rename", "Rename"),
    ("trace.change-icon", "Change icon..."),
    ("trace.clear-icon", "Clear icon"),
    ("trace.delete", "Delete log"),
    ("trace.confirm-delete", "Confirm permanent delete"),
    ("trace.export-json", "Export JSON"),
    ("trace.export-zip", "Export ZIP"),
    ("trace.export-text", "Export text"),
    ("trace.export-html", "Export HTML"),
    ("action.clean", "Clean"),
    ("action.restore", "Restore"),
    ("action.restore-item", "Restore item"),
    ("action.confirm-item-restore", "Confirm item restore"),
    ("action.restore-operation", "Restore operation"),
    (
        "action.confirm-operation-restore",
        "Confirm operation restore",
    ),
    (
        "backup.restoring-operation",
        "Restoring remaining backups for operation {}...",
    ),
    (
        "backups.rollback-note",
        "Item restore is selective; operation restore processes the incomplete remainder. Changed current files or registry values are reported as conflicts and are not overwritten. Vendor uninstall/package changes require separate reinstall.",
    ),
    ("action.uninstall", "Uninstall"),
    ("autoruns.startup-entries", "Startup entries"),
    ("autoruns.services", "Services"),
    ("autoruns.scheduled-tasks", "Scheduled tasks"),
    ("settings.theme", "Theme"),
    ("font.system", "Geist (default)"),
    ("font.serif", "Serif"),
    ("font.monospace", "Monospace"),
    ("font.segoe-ui", "Segoe UI"),
    ("font.georgia", "Georgia"),
    ("font.consolas", "Consolas"),
    ("settings.font-scale", "Font scale"),
    ("settings.language", "Language"),
    ("settings.import-export", "Import / export"),
    ("settings.start-module", "Start module"),
    ("settings.visibility", "Module visibility"),
    ("settings.export", "Export settings"),
    ("settings.import", "Import settings"),
    ("settings.file-type", "WCleaner settings JSON"),
    ("settings.theme-option", "Theme: {}"),
    ("settings.accent", "Accent color"),
    ("settings.accent-option", "Accent color: {}"),
    ("settings.accent-set", "Accent color set to {}."),
    (
        "settings.accent-contrast",
        "High contrast uses its own colors. Your accent is kept for other themes.",
    ),
    ("accent.orange", "Orange"),
    ("accent.blue", "Blue"),
    ("accent.teal", "Teal"),
    ("accent.violet", "Violet"),
    ("accent.slate", "Slate"),
    ("settings.font-scale-option", "Font scale: {}"),
    ("settings.font-family", "Font family"),
    ("settings.font-family-option", "Font family: {}"),
    ("settings.language-option", "Language: {}"),
    ("settings.start-module-option", "Start module: {}"),
    ("settings.hide-module-option", "Hide module: {}"),
    ("settings.show-module-option", "Show module: {}"),
    ("settings.picker-density-option", "Picker density: {}"),
    (
        "settings.tray-return-option",
        "Picker tray icon preference: {}",
    ),
    (
        "settings.dialog-unavailable",
        "Settings file dialog unavailable: {}",
    ),
    (
        "settings.font-scale-set",
        "Font scale set to {}%; takes effect on next launch",
    ),
    (
        "settings.font-family-set",
        "Font family set to {}; applies live",
    ),
    (
        "settings.start-module-set",
        "Start module set to {}; takes effect on next launch",
    ),
    (
        "settings.visibility-updated",
        "Visibility for {} updated; takes effect on next launch",
    ),
    (
        "settings.language-set",
        "Language set to {}; takes effect on next launch",
    ),
    ("settings.tray-return-enabled", "Picker tray icon: enabled"),
    (
        "settings.tray-return-disabled",
        "Picker tray icon: disabled",
    ),
    (
        "settings.tray-return-updated",
        "Picker tray icon preference updated; applies to the next picker launch",
    ),
    (
        "settings.note",
        "Settings are validated before saving and never carry cleanup consent. Theme and font family apply live; font scale, language, start module, and visibility apply on next launch; picker preferences apply to the next picker launch.",
    ),
    ("status.save-error", "Could not save settings: {}"),
    ("settings.theme-set", "Theme set to {}; applied live"),
    ("settings.exported", "Settings exported to {}"),
    ("settings.export-error", "Export failed: {}"),
    ("settings.import-refused", "Import refused: {}"),
    ("settings.visibility-rejected", "Visibility rejected: {}"),
    ("status.inventory-failed", "Inventory loading failed: {}"),
    (
        "status.inventory-queue-error",
        "Inventory could not be queued: {}",
    ),
    (
        "status.inventory-worker-error",
        "Inventory worker startup failed: {}",
    ),
    (
        "status.inventory-loading",
        "Loading local inventories in the background...",
    ),
    (
        "status.inventory-cancelled",
        "Inventory scan cancelled; partial results discarded",
    ),
    (
        "status.another-op-running",
        "Another inventory operation is already running; wait for it to finish",
    ),
    ("status.autoruns-op-failed", "Autoruns operation failed: {}"),
    (
        "status.autoruns-queue-error",
        "Autoruns operation could not be queued: {}",
    ),
    (
        "status.cancellation-requested",
        "Inventory scan cancellation requested",
    ),
    (
        "status.windows-tool-queue-error",
        "Could not queue Windows tool launch: {}",
    ),
    ("updates.heading", "Updates"),
    ("updates.toggle-show", "Show update tools"),
    ("updates.toggle-hide", "Hide update tools"),
    (
        "updates.intro",
        "Signed update checks are explicit and offline-safe. Downloading only stages verified bytes; installation re-verifies the package and writes a rollback snapshot first. Scheduled checks never install updates by themselves. The desktop does not elevate itself; install and recovery handoffs can require the privileged CLI workflow.",
    ),
    ("updates.manifest-label", "Manifest URL"),
    ("updates.signer-label", "Signer thumbprint"),
    ("updates.key-id-label", "Signing key id"),
    ("updates.verifying-key-label", "Manifest verifying key"),
    ("updates.save-settings", "Save update settings"),
    ("updates.saved", "Update settings saved"),
    (
        "updates.incomplete",
        "Enter the https manifest URL, signer thumbprint, key id, and verifying key together, or leave all update fields empty.",
    ),
    (
        "updates.clear-while-enabled",
        "Disable daily update checks before clearing the signed update settings.",
    ),
    ("updates.check-now", "Check now"),
    ("updates.download", "Download update"),
    ("updates.enable-schedule", "Enable daily checks"),
    ("updates.disable-schedule", "Disable daily checks"),
    ("updates.schedule-status", "Schedule status"),
    ("updates.enabled", "Enabled"),
    ("updates.disabled", "Disabled"),
    ("updates.task-present", "present"),
    ("updates.task-missing", "missing"),
    (
        "updates.settings-invalid",
        "Update settings are invalid: {}",
    ),
    (
        "updates.schedule-status-result",
        "Daily checks in settings: {}; task registered: {}",
    ),
    ("updates.check-recovery", "Check recovery"),
    ("updates.checking", "Checking the signed update manifest..."),
    ("updates.current", "WCleaner is up to date (version {})."),
    (
        "updates.no-suitable",
        "No suitable update package matches this architecture, signer, and Windows build.",
    ),
    (
        "updates.available",
        "Update {} is available ({} bytes). Downloading stages and verifies it without executing anything.",
    ),
    (
        "updates.cache-warning",
        "The desktop notice cache could not be written: {}",
    ),
    (
        "updates.downloading",
        "Downloading and verifying the update package...",
    ),
    (
        "updates.staged",
        "Update {} is staged and verified. Review the exact version and hash before installing.",
    ),
    ("updates.review-install", "Review installation"),
    (
        "updates.install-warning",
        "Installing update {} replaces the running WCleaner installation. Administrator approval may be required, and the installer may close WCleaner or require a restart. The package is re-hashed and Authenticode-verified immediately before launch, and a rollback snapshot is written first. Installer launch is not update completion. Package SHA-256: {}",
    ),
    ("updates.confirm-install", "Confirm installation"),
    ("updates.cancel-review", "Cancel review"),
    (
        "updates.installing",
        "Launching the verified update installer...",
    ),
    (
        "updates.install-launched",
        "Verified installer for update {} was launched. WCleaner may close or require a restart; check update recovery after restart if completion is interrupted. Further update actions are disabled in this desktop session.",
    ),
    (
        "updates.signer-changed",
        "The signer thumbprint changed after this package was staged. Download the update again before reviewing installation.",
    ),
    (
        "updates.recovery-checking",
        "Checking the authenticated update recovery journal...",
    ),
    ("updates.recovery-none", "No interrupted update is pending."),
    ("updates.recovery-status", "Update recovery state: {}"),
    (
        "updates.recovery-restart",
        "Restart Windows to finish update recovery. Locked files are replaced or removed during startup; the desktop does not restart the machine automatically.",
    ),
    ("updates.review-rollback", "Review rollback restore"),
    (
        "updates.rollback-warning",
        "Rollback restores the verified pre-upgrade installation snapshot and removes files introduced by the interrupted update. Locked files finish at restart. Confirm only when the upgrade failed or was interrupted.",
    ),
    ("updates.confirm-rollback", "Confirm rollback restore"),
    (
        "updates.restoring",
        "Restoring the pre-upgrade installation snapshot...",
    ),
    (
        "updates.schedule-status-working",
        "Reading the scheduled update check state...",
    ),
    (
        "updates.schedule-working",
        "Updating the scheduled update check...",
    ),
    (
        "updates.schedule-enabled",
        "Daily signed update checks are enabled. They never download or install packages by themselves.",
    ),
    (
        "updates.schedule-disabled",
        "Daily update checks are disabled.",
    ),
    ("updates.failed", "Update operation failed: {}"),
    (
        "updates.unavailable",
        "Update operations need the bundled wcleaner-cli executable and background worker.",
    ),
    (
        "status.update-available",
        "WCleaner update {} is available. Open Settings > Updates to review it.",
    ),
    (
        "status.update-recovery-recorded",
        "An update started but completion was not recorded. Open Settings > Updates and check recovery.",
    ),
    (
        "status.update-rollback-boot",
        "Update recovery is waiting for a Windows restart. Restart to finish restoring the previous installation.",
    ),
    (
        "status.update-rollback-manual",
        "Update recovery is incomplete. Open Settings > Updates and check recovery after closing other instances.",
    ),
    (
        "status.catalog-no-keys",
        "Catalog unavailable: no trusted key store configured",
    ),
    (
        "status.catalog-no-cache",
        "Catalog unavailable: no signed offline cache; refresh the catalog first",
    ),
    (
        "status.worker-offline",
        "Execution unavailable: inventory worker offline",
    ),
    ("junk.confirm-cleanup", "Confirm cleanup of {} file(s)"),
    ("junk.clean-count", "Clean {} eligible file(s)"),
    ("junk.cleaning", "Cleaning {} junk file(s)..."),
    ("history.restoring", "Restoring backup {}..."),
    (
        "trace.uninstall-running",
        "Running traced uninstall for {}...",
    ),
    ("autoruns.enabled", "Enabled"),
    ("autoruns.disabled", "Disabled"),
    ("autoruns.enable", "Enable"),
    ("autoruns.disable", "Disable"),
    ("autoruns.protected-suffix", "{} · protected"),
    ("autoruns.publisher-unknown", "publisher unknown"),
    ("autoruns.enabling-entry", "Enabling {}..."),
    ("autoruns.disabling-entry", "Disabling {}..."),
    ("autoruns.set-manual", "Set manual"),
    ("autoruns.set-disabled", "Set disabled"),
    ("autoruns.set-automatic", "Set automatic"),
    (
        "autoruns.setting-start-type",
        "Setting {} start type to {}...",
    ),
    ("autoruns.enabling-task", "Enabling scheduled task {}..."),
    ("autoruns.disabling-task", "Disabling scheduled task {}..."),
    (
        "autoruns.counts-note",
        "{} startup entries, {} services, {} tasks shown; service/task results are capped at 100 each; unprotected entries can be toggled through the journaled engine",
    ),
    ("theme.light", "Light"),
    ("theme.dark", "Dark"),
    ("theme.high-contrast", "High contrast"),
    ("theme.system", "System"),
    ("settings.hidden-suffix", "{} (hidden)"),
    ("action.confirm-restore", "Confirm restore"),
    (
        "traces.counts-note",
        "Showing {} of {} matching trace logs. List exports include every match.",
    ),
    (
        "traces.load-error",
        "Trace logs could not be loaded: {}; showing no trace rows rather than guessing",
    ),
    (
        "privacy.counts-note",
        "{} privacy categories shown across discovered browser profiles; Firefox history cleanup is row-level and preserves bookmarks",
    ),
    (
        "browser.entries-line",
        "{} entries · reclaimable {} bytes · {} · {}",
    ),
    (
        "extensions.counts-note",
        "{} extensions shown; results are capped at 200; Firefox non-managed extensions can be removed through the journaled engine",
    ),
    (
        "junk.bytes-line",
        "{} · logical {} bytes · reclaimable {} bytes",
    ),
    (
        "junk.counts-note",
        "{} junk files shown ({} automatic eligible) from {} eligible bytes; {} scan issues{}; results capped at 200",
    ),
    ("backup.item-line", "{} · {} · {} · operation {}"),
    (
        "backups.counts-note",
        "{} backups shown; verification is read-only",
    ),
    ("storeapps.removing", "Removing store app {}..."),
    ("storeapps.protected", "Protected"),
    ("storeapps.framework", "Framework"),
    ("storeapps.removable", "Removable metadata"),
    ("storeapps.confirm-removal", "Confirm removal"),
    ("storeapps.remove", "Remove"),
    (
        "storeapps.counts-note",
        "{} apps shown; read-only inventory; results are capped at 200",
    ),
    ("history.state-completed", "completed"),
    ("history.state-failed", "failed"),
    ("history.state-cancelled", "cancelled"),
    ("history.state-running", "running"),
    ("history.state-interrupted", "interrupted"),
    ("history.state-pending", "pending"),
    ("history.state-skipped", "skipped"),
    ("history.items-word", "{} items"),
    (
        "history.counts-note",
        "{} operations shown; read-only local history; results are capped at 200",
    ),
    (
        "tools.custom-load-error",
        "custom Windows tools could not be loaded; built-in tools remain available: {}",
    ),
    ("tools.custom-prefix", "custom · "),
    ("tools.elevation-expected", "elevation expected · "),
    ("tools.manual-section", " · manual section {}"),
    (
        "browser.running-blocked",
        "browser running - cleanup blocked",
    ),
    ("browser.not-running", "browser not running"),
    (
        "traces.records-line",
        "{} · {} records · automatic {} · review {} · blocked {}",
    ),
    ("browser.confirm-cleanup", "Confirm cleanup"),
    ("browser.clean", "Clean"),
    (
        "settings.import-success",
        "Settings imported and validated; theme and font family apply live, other shell preferences take effect on next launch, and picker preferences apply to the next picker launch",
    ),
    ("picker.compact-label", "Picker: compact"),
    ("picker.normal-label", "Picker: normal"),
    (
        "picker.appearance-updated",
        "Picker appearance updated; applies to the next picker launch",
    ),
    ("tools.confirm-launch", "Confirm + Launch"),
    ("tools.launch", "Launch"),
    ("tools.unavailable", "Unavailable"),
    ("tools.launching", "Launching {}..."),
    (
        "tools.launch-cancelled",
        "{} launch cancelled before any process started",
    ),
    ("picker.ambiguous", "Ambiguous"),
    ("picker.no-inventory-match", "No inventory match"),
    ("picker.title", "WCleaner Picker"),
    ("picker.drag-hint", "⊕ drag from here"),
    ("picker.open-location", "open location"),
    ("picker.close-app", "close app"),
    ("picker.uninstall", "uninstall"),
    ("picker.details", "details"),
    ("picker.search", "search"),
    ("picker.forced-scan", "forced scan"),
    ("picker.autoruns", "startup"),
    ("picker.kind-window", "window"),
    ("picker.kind-shortcut", "desktop shortcut"),
    ("picker.kind-tray", "tray icon"),
    ("picker.kind-file", "dropped file"),
    (
        "picker.status-drag",
        "Drag the crosshair onto a window, shortcut, or tray icon",
    ),
    (
        "picker.status-dragging",
        "Release over the target window, shortcut, or tray icon",
    ),
    (
        "picker.no-match",
        "{}
{}
No installed product matches — safe unresolved state",
    ),
    (
        "picker.matches",
        "{}
{}
Matches: {}",
    ),
    (
        "picker.matches-ambiguous",
        "{}
{}
Matches: {} (ambiguous)",
    ),
    (
        "picker.path-unknown",
        "(path unknown — protected or elevated)",
    ),
    (
        "picker.confirm-close",
        "Press C again to confirm terminating {}",
    ),
    (
        "picker.confirm-uninstall",
        "Press U again to confirm uninstalling {}",
    ),
    (
        "picker.confirm-unsigned-uninstall",
        "The uninstaller for {} has no digital signature, so Windows cannot confirm who made it. Press U again to run it anyway",
    ),
    (
        "picker.confirm-forced",
        "Press F again to confirm forced removal of {} ({})",
    ),
    ("picker.scanning", "Scanning {} in background — F cancels"),
    (
        "picker.executing",
        "Removing remnants of {} — journaled; F cancels between items",
    ),
    (
        "picker.cancelling",
        "Cancelling {} after the current item — journaled partial outcome",
    ),
    ("picker.unresolved", "Unresolved: {}"),
    (
        "picker.idle-hint",
        "Drag the crosshair onto a target or drop a file here; Escape closes",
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
    ("action.help", "Hilfe"),
    ("help.close", "Hilfe schließen"),
    (
        "help.no-topics",
        "Für dieses Modul sind noch keine Hilfethemen verfügbar.",
    ),
    ("diagnostics.heading", "Support-Diagnose"),
    ("diagnostics.prepare", "Diagnose-Export vorbereiten"),
    (
        "diagnostics.preparing",
        "Bereinigter Export wird vorbereitet...",
    ),
    (
        "diagnostics.review-note",
        "Prüfen Sie den bereinigten Export unten. Ohne Ihre Bestätigung wird nichts geschrieben oder gesendet; es gibt keinen automatischen Upload und keine Telemetrie.",
    ),
    (
        "diagnostics.writing",
        "Geprüfter Export wird lokal gespeichert...",
    ),
    ("diagnostics.write-reviewed", "Geprüften Export schreiben"),
    ("diagnostics.discard", "Verwerfen"),
    ("diagnostics.dismiss", "Schließen"),
    (
        "diagnostics.written",
        "Export lokal nach {} geschrieben; nichts wurde hochgeladen.",
    ),
    ("diagnostics.failed", "Diagnose-Export fehlgeschlagen: {}"),
    (
        "settings.current-summary",
        "Design: {} · Schriftgrad {}% · Schrift {} · Startmodul {} · Sprache {}",
    ),
    (
        "tools.load-error",
        "Benutzerdefinierte Windows-Werkzeuge konnten nicht geladen werden; integrierte Werkzeuge bleiben verfügbar: {}",
    ),
    (
        "tools.shown-note",
        "{} Werkzeuge angezeigt; Start ist niemals Reparaturabschluss",
    ),
    ("action.cancel-scan", "Scan abbrechen"),
    (
        "action.refresh-unavailable",
        "Aktualisierung nicht verfügbar",
    ),
    ("action.search", "Suchen"),
    ("programs.catalog", "Katalog"),
    ("programs.leftovers", "Reste"),
    ("programs.export-html", "HTML exportieren"),
    ("export.standard", "Export: Standardfelder"),
    ("export.visible", "Export: sichtbare Spalten ✓"),
    ("export.programs", "Programme exportieren"),
    ("export.traces", "Passende Protokolle exportieren"),
    ("export.failed", "Export fehlgeschlagen: {}"),
    ("export.extension", "Neue .{}-Datei auswählen"),
    ("export.saved", "{} Zeilen exportiert nach {}"),
    ("programs.select-visible", "Sichtbare auswählen"),
    ("programs.select-entry", "{} auswählen"),
    ("programs.deselect-entry", "{} abwählen"),
    ("programs.clear-selection", "Auswahl aufheben"),
    ("programs.assign-selected", "Ausgewählte zuweisen"),
    ("programs.ungroup-selected", "Gruppierung aufheben"),
    ("programs.set-comment", "Kommentar setzen"),
    ("programs.columns", "Spalten"),
    ("programs.sort-ascending", "Aufsteigend"),
    ("programs.sort-descending", "Absteigend"),
    ("action.confirm-uninstall", "Deinstallation bestätigen"),
    (
        "action.confirm-unsigned-uninstall",
        "Unsigniertes Programm ausführen",
    ),
    (
        "programs.unsigned-found",
        "Das Deinstallationsprogramm für {} wurde nicht gestartet, weil es keine digitale Signatur hat. Wählen Sie erneut Deinstallieren, um dies zu prüfen und fortzufahren.",
    ),
    (
        "programs.unsigned-armed",
        "Das Deinstallationsprogramm für {} hat keine digitale Signatur. Windows kann den Hersteller daher nicht bestätigen. Fahren Sie nur fort, wenn Sie diesem Programm vertrauen.",
    ),
    (
        "programs.running-vendor-uninstall",
        "Hersteller-Deinstallationsprogramm für {} wird ausgeführt...",
    ),
    (
        "programs.uninstall-armed",
        "Deinstallation für {} vorgemerkt; zur Bestätigung erneut STRG+U drücken.",
    ),
    (
        "programs.uninstall-no-target",
        "Kein Programm ist für die Deinstallation verfügbar.",
    ),
    (
        "programs.uninstall-wrong-module",
        "Die Deinstallation mit STRG+U ist nur verfügbar, während das Modul Programme aktiv ist.",
    ),
    ("programs.details", "Details"),
    ("programs.mode-list", "Liste"),
    ("programs.mode-icons", "Symbole"),
    ("programs.group-none", "Keine Gruppierung"),
    ("programs.group-new", "Neue Programme"),
    ("programs.group-publisher", "Herausgeber"),
    ("programs.group-type", "Typ"),
    ("programs.group-scope", "Kontobereich"),
    ("programs.group-custom", "Benutzerdefinierte Gruppe"),
    ("programs.badge-new", "Neu"),
    ("programs.badge-update", "Update"),
    ("programs.badge-hidden", "Ausgeblendet"),
    ("programs.badge-system", "System"),
    ("programs.version", "Version"),
    ("programs.install-date", "Installationsdatum"),
    ("programs.location", "Speicherort"),
    ("programs.product", "Produkt"),
    ("programs.registry", "Registrierung"),
    ("programs.uninstall-cmd", "Deinstallation"),
    ("programs.new-only", "Nur neue"),
    ("programs.updates-only", "Nur Updates"),
    ("programs.hidden-shown", "Ausgeblendete gezeigt"),
    ("programs.show-hidden", "Ausgeblendete zeigen"),
    ("programs.system-shown", "System gezeigt"),
    ("programs.show-system", "System zeigen"),
    ("programs.group", "Gruppe:"),
    ("programs.sort", "Sortierung:"),
    ("programs.comment", "Kommentar"),
    ("programs.website", "Webseite"),
    ("programs.help-link", "Hilfe-Link"),
    ("programs.update-link", "Update-Link"),
    ("column.name", "Name"),
    ("column.size", "Größe"),
    ("column.version", "Version"),
    ("column.type", "Typ"),
    ("column.installation-date", "Installationsdatum"),
    ("column.company", "Herausgeber"),
    ("column.uninstall-string", "Deinstallationszeichenfolge"),
    ("column.registry-key", "Registrierungsschlüssel"),
    ("column.scope", "Bereich"),
    ("column.product-id", "Produkt-ID"),
    ("history.states", "Zustände:"),
    ("history.items", "Einträge:"),
    ("history.updated", "aktualisiert"),
    (
        "action.uninstall-traced",
        "Aufgezeichnetes Programm deinstallieren",
    ),
    (
        "action.confirm-traced-uninstall",
        "Aufgezeichnete Deinstallation bestätigen",
    ),
    ("trace.monitor-title", "Installation überwachen"),
    ("trace.installer-placeholder", "Installer-Pfad"),
    ("trace.browse-installer", "Installer auswählen..."),
    ("trace.start-monitor", "Überwachte Installation starten"),
    ("trace.cancel-monitor", "Aufzeichnung abbrechen"),
    ("trace.import-archive", "Archiv importieren..."),
    ("trace.rename-placeholder", "Neuer Protokollname"),
    (
        "trace.rename-note",
        "Die Umbenennen-Aktion eines Protokolls verwendet diesen Namen.",
    ),
    (
        "trace.monitor-note",
        "Die Aufzeichnung verwendet den geprüften CLI-/Worker-Pfad für überwachte Installer; ein Abbruch wird niemals als erfolgreiche Aufzeichnung gemeldet. Die Explorer-Integration wird separat pro Benutzer registriert.",
    ),
    ("trace.inspect", "Prüfen"),
    ("trace.rename", "Umbenennen"),
    ("trace.change-icon", "Symbol ändern..."),
    ("trace.clear-icon", "Symbol entfernen"),
    ("trace.delete", "Protokoll löschen"),
    ("trace.confirm-delete", "Endgültiges Löschen bestätigen"),
    ("trace.export-json", "JSON exportieren"),
    ("trace.export-zip", "ZIP exportieren"),
    ("trace.export-text", "Text exportieren"),
    ("trace.export-html", "HTML exportieren"),
    ("action.clean", "Bereinigen"),
    ("action.restore", "Wiederherstellen"),
    ("action.restore-item", "Element wiederherstellen"),
    (
        "action.confirm-item-restore",
        "Elementwiederherstellung bestätigen",
    ),
    ("action.restore-operation", "Vorgang wiederherstellen"),
    (
        "action.confirm-operation-restore",
        "Vorgangswiederherstellung bestätigen",
    ),
    (
        "backup.restoring-operation",
        "Verbleibende Sicherungen für Vorgang {} werden wiederhergestellt...",
    ),
    (
        "backups.rollback-note",
        "Die Elementwiederherstellung ist selektiv; die Vorgangswiederherstellung verarbeitet den unvollständigen Rest. Geänderte aktuelle Dateien oder Registrierungswerte werden als Konflikte gemeldet und nicht überschrieben. Deinstallations-/Paketänderungen des Herstellers erfordern eine separate Neuinstallation.",
    ),
    ("action.uninstall", "Deinstallieren"),
    ("autoruns.startup-entries", "Autostart-Einträge"),
    ("autoruns.services", "Dienste"),
    ("autoruns.scheduled-tasks", "Geplante Aufgaben"),
    ("settings.theme", "Design"),
    ("font.system", "Geist (Standard)"),
    ("font.serif", "Serifenschrift"),
    ("font.monospace", "Monospace"),
    ("font.segoe-ui", "Segoe UI"),
    ("font.georgia", "Georgia"),
    ("font.consolas", "Consolas"),
    ("settings.font-scale", "Schriftgrad"),
    ("settings.language", "Sprache"),
    ("settings.import-export", "Import / Export"),
    ("settings.start-module", "Startmodul"),
    ("settings.visibility", "Modulsichtbarkeit"),
    ("settings.export", "Einstellungen exportieren"),
    ("settings.import", "Einstellungen importieren"),
    ("settings.file-type", "WCleaner-Einstellungen (JSON)"),
    ("settings.theme-option", "Design: {}"),
    ("settings.accent", "Akzentfarbe"),
    ("settings.accent-option", "Akzentfarbe: {}"),
    ("settings.accent-set", "Akzentfarbe auf {} gesetzt."),
    (
        "settings.accent-contrast",
        "Hoher Kontrast nutzt eigene Farben. Deine Akzentfarbe bleibt für andere Designs gespeichert.",
    ),
    ("accent.orange", "Orange"),
    ("accent.blue", "Blau"),
    ("accent.teal", "Türkis"),
    ("accent.violet", "Violett"),
    ("accent.slate", "Schiefergrau"),
    ("settings.font-scale-option", "Schriftgrad: {}"),
    ("settings.font-family", "Schriftart"),
    ("settings.font-family-option", "Schriftart: {}"),
    ("settings.language-option", "Sprache: {}"),
    ("settings.start-module-option", "Startmodul: {}"),
    ("settings.hide-module-option", "Modul ausblenden: {}"),
    ("settings.show-module-option", "Modul einblenden: {}"),
    ("settings.picker-density-option", "Auswahl-Darstellung: {}"),
    (
        "settings.tray-return-option",
        "Einstellung für Auswahl-Infobereichssymbol: {}",
    ),
    (
        "settings.dialog-unavailable",
        "Dateidialog für Einstellungen nicht verfügbar: {}",
    ),
    (
        "settings.font-scale-set",
        "Schriftgrad auf {}% gesetzt; gilt ab dem nächsten Start",
    ),
    (
        "settings.font-family-set",
        "Schriftart auf {} gesetzt; gilt sofort",
    ),
    (
        "settings.start-module-set",
        "Startmodul auf {} gesetzt; gilt ab dem nächsten Start",
    ),
    (
        "settings.visibility-updated",
        "Sichtbarkeit für {} aktualisiert; gilt ab dem nächsten Start",
    ),
    (
        "settings.language-set",
        "Sprache auf {} gesetzt; gilt ab dem nächsten Start",
    ),
    (
        "settings.tray-return-enabled",
        "Auswahl-Infobereichssymbol: aktiviert",
    ),
    (
        "settings.tray-return-disabled",
        "Auswahl-Infobereichssymbol: deaktiviert",
    ),
    (
        "settings.tray-return-updated",
        "Einstellung für Auswahl-Infobereichssymbol aktualisiert; gilt für den nächsten Auswahlstart",
    ),
    (
        "settings.note",
        "Einstellungen werden vor dem Speichern geprüft und enthalten niemals eine Bereinigungszustimmung. Design und Schriftart gelten sofort; Schriftgrad, Sprache, Startmodul und Sichtbarkeit gelten ab dem nächsten Start; Auswahl-Einstellungen gelten für den nächsten Auswahlstart.",
    ),
    (
        "status.save-error",
        "Einstellungen konnten nicht gespeichert werden: {}",
    ),
    (
        "settings.theme-set",
        "Design auf {} gesetzt; sofort angewendet",
    ),
    ("settings.exported", "Einstellungen exportiert nach {}"),
    ("settings.export-error", "Export fehlgeschlagen: {}"),
    ("settings.import-refused", "Import abgelehnt: {}"),
    ("settings.visibility-rejected", "Sichtbarkeit abgelehnt: {}"),
    (
        "status.inventory-failed",
        "Laden des Inventars fehlgeschlagen: {}",
    ),
    (
        "status.inventory-queue-error",
        "Inventar konnte nicht eingereiht werden: {}",
    ),
    (
        "status.inventory-worker-error",
        "Start des Inventar-Arbeitsprozesses fehlgeschlagen: {}",
    ),
    (
        "status.inventory-loading",
        "Lokale Inventare werden im Hintergrund geladen...",
    ),
    (
        "status.inventory-cancelled",
        "Inventarscan abgebrochen; Teilergebnisse verworfen",
    ),
    (
        "status.another-op-running",
        "Ein weiterer Inventarvorgang läuft bereits; bitte warten, bis er abgeschlossen ist",
    ),
    (
        "status.autoruns-op-failed",
        "Autoruns-Vorgang fehlgeschlagen: {}",
    ),
    (
        "status.autoruns-queue-error",
        "Autoruns-Vorgang konnte nicht eingereiht werden: {}",
    ),
    (
        "status.cancellation-requested",
        "Abbruch des Inventarscans angefordert",
    ),
    (
        "status.windows-tool-queue-error",
        "Windows-Werkzeugstart konnte nicht eingereiht werden: {}",
    ),
    ("updates.heading", "Updates"),
    ("updates.toggle-show", "Update-Werkzeuge einblenden"),
    ("updates.toggle-hide", "Update-Werkzeuge ausblenden"),
    (
        "updates.intro",
        "Signierte Update-Prüfungen sind explizit und offline-sicher. Das Herunterladen legt nur geprüfte Bytes bereit; die Installation prüft das Paket erneut und schreibt zuerst eine Rollback-Momentaufnahme. Geplante Prüfungen installieren niemals selbst Updates. Der Desktop erhöht Rechte nicht selbst; Installations- und Wiederherstellungsübergaben können den privilegierten CLI-Ablauf erfordern.",
    ),
    ("updates.manifest-label", "Manifest-URL"),
    ("updates.signer-label", "Signatur-Fingerabdruck"),
    ("updates.key-id-label", "Signierschlüssel-ID"),
    ("updates.verifying-key-label", "Manifest-Prüfschlüssel"),
    ("updates.save-settings", "Update-Einstellungen speichern"),
    ("updates.saved", "Update-Einstellungen gespeichert"),
    (
        "updates.incomplete",
        "Geben Sie Manifest-URL, Signatur-Fingerabdruck, Schlüssel-ID und Prüfschlüssel gemeinsam ein oder lassen Sie alle Update-Felder leer.",
    ),
    (
        "updates.clear-while-enabled",
        "Deaktivieren Sie tägliche Update-Prüfungen, bevor Sie die signierten Update-Einstellungen löschen.",
    ),
    ("updates.check-now", "Jetzt prüfen"),
    ("updates.download", "Update herunterladen"),
    ("updates.enable-schedule", "Tägliche Prüfungen aktivieren"),
    (
        "updates.disable-schedule",
        "Tägliche Prüfungen deaktivieren",
    ),
    ("updates.schedule-status", "Zeitplanstatus"),
    ("updates.enabled", "Aktiviert"),
    ("updates.disabled", "Deaktiviert"),
    ("updates.task-present", "vorhanden"),
    ("updates.task-missing", "fehlt"),
    (
        "updates.settings-invalid",
        "Update-Einstellungen sind ungültig: {}",
    ),
    (
        "updates.schedule-status-result",
        "Tägliche Prüfungen in den Einstellungen: {}; Aufgabe registriert: {}",
    ),
    ("updates.check-recovery", "Wiederherstellung prüfen"),
    (
        "updates.checking",
        "Signiertes Update-Manifest wird geprüft...",
    ),
    ("updates.current", "WCleaner ist aktuell (Version {})."),
    (
        "updates.no-suitable",
        "Kein passendes Update-Paket entspricht dieser Architektur, diesem Signer und diesem Windows-Build.",
    ),
    (
        "updates.available",
        "Update {} ist verfügbar ({} Bytes). Das Herunterladen legt es geprüft bereit, ohne etwas auszuführen.",
    ),
    (
        "updates.cache-warning",
        "Der Desktop-Hinweiscache konnte nicht geschrieben werden: {}",
    ),
    (
        "updates.downloading",
        "Update-Paket wird heruntergeladen und geprüft...",
    ),
    (
        "updates.staged",
        "Update {} ist bereitgestellt und geprüft. Prüfen Sie vor der Installation die exakte Version und den Hash.",
    ),
    ("updates.review-install", "Installation prüfen"),
    (
        "updates.install-warning",
        "Die Installation von Update {} ersetzt die laufende WCleaner-Installation. Administratorrechte können erforderlich sein, und der Installer kann WCleaner schließen oder einen Neustart erfordern. Das Paket wird unmittelbar vor dem Start erneut gehasht und per Authenticode geprüft; zuerst wird eine Rollback-Momentaufnahme geschrieben. Der Installer-Start ist kein Update-Abschluss. Paket-SHA-256: {}",
    ),
    ("updates.confirm-install", "Installation bestätigen"),
    ("updates.cancel-review", "Prüfung abbrechen"),
    (
        "updates.installing",
        "Geprüfter Update-Installer wird gestartet...",
    ),
    (
        "updates.install-launched",
        "Der geprüfte Installer für Update {} wurde gestartet. WCleaner kann geschlossen werden oder einen Neustart erfordern; prüfen Sie nach einem Neustart die Update-Wiederherstellung, falls der Abschluss unterbrochen wurde. Weitere Update-Aktionen sind in dieser Desktop-Sitzung deaktiviert.",
    ),
    (
        "updates.signer-changed",
        "Der Signatur-Fingerabdruck wurde nach der Bereitstellung dieses Pakets geändert. Laden Sie das Update erneut herunter, bevor Sie die Installation prüfen.",
    ),
    (
        "updates.recovery-checking",
        "Authentifiziertes Update-Wiederherstellungsjournal wird geprüft...",
    ),
    (
        "updates.recovery-none",
        "Kein unterbrochenes Update steht aus.",
    ),
    (
        "updates.recovery-status",
        "Update-Wiederherstellungsstatus: {}",
    ),
    (
        "updates.recovery-restart",
        "Starten Sie Windows neu, um die Update-Wiederherstellung abzuschließen. Gesperrte Dateien werden beim Start ersetzt oder entfernt; der Desktop startet den Computer nicht automatisch neu.",
    ),
    (
        "updates.review-rollback",
        "Rollback-Wiederherstellung prüfen",
    ),
    (
        "updates.rollback-warning",
        "Das Rollback stellt die geprüfte Momentaufnahme der Installation vor dem Upgrade wieder her und entfernt Dateien, die durch das unterbrochene Update eingeführt wurden. Gesperrte Dateien werden beim Neustart abgeschlossen. Bestätigen Sie nur, wenn das Upgrade fehlgeschlagen oder unterbrochen wurde.",
    ),
    (
        "updates.confirm-rollback",
        "Rollback-Wiederherstellung bestätigen",
    ),
    (
        "updates.restoring",
        "Momentaufnahme der Installation vor dem Upgrade wird wiederhergestellt...",
    ),
    (
        "updates.schedule-status-working",
        "Status der geplanten Update-Prüfung wird gelesen...",
    ),
    (
        "updates.schedule-working",
        "Geplante Update-Prüfung wird aktualisiert...",
    ),
    (
        "updates.schedule-enabled",
        "Tägliche signierte Update-Prüfungen sind aktiviert. Sie laden oder installieren Pakete niemals selbst.",
    ),
    (
        "updates.schedule-disabled",
        "Tägliche Update-Prüfungen sind deaktiviert.",
    ),
    ("updates.failed", "Update-Vorgang fehlgeschlagen: {}"),
    (
        "updates.unavailable",
        "Update-Vorgänge benötigen die mitgelieferte wcleaner-cli und den Hintergrundarbeiter.",
    ),
    (
        "status.update-available",
        "WCleaner-Update {} ist verfügbar. Öffnen Sie Einstellungen > Updates, um es zu prüfen.",
    ),
    (
        "status.update-recovery-recorded",
        "Ein Update wurde gestartet, aber sein Abschluss wurde nicht erfasst. Öffnen Sie Einstellungen > Updates und prüfen Sie die Wiederherstellung.",
    ),
    (
        "status.update-rollback-boot",
        "Die Update-Wiederherstellung wartet auf einen Windows-Neustart. Starten Sie neu, um die Wiederherstellung der vorherigen Installation abzuschließen.",
    ),
    (
        "status.update-rollback-manual",
        "Die Update-Wiederherstellung ist unvollständig. Öffnen Sie Einstellungen > Updates und prüfen Sie die Wiederherstellung, nachdem andere Instanzen geschlossen wurden.",
    ),
    (
        "status.catalog-no-keys",
        "Katalog nicht verfügbar: kein vertrauenswürdiger Schlüsselspeicher konfiguriert",
    ),
    (
        "status.catalog-no-cache",
        "Katalog nicht verfügbar: kein signierter Offline-Cache; aktualisieren Sie zuerst den Katalog",
    ),
    (
        "status.worker-offline",
        "Ausführung nicht verfügbar: Inventar-Arbeitsprozess offline",
    ),
    (
        "junk.confirm-cleanup",
        "Bereinigung von {} Datei(en) bestätigen",
    ),
    ("junk.clean-count", "{} berechtigte Datei(en) bereinigen"),
    ("junk.cleaning", "{} Junk-Datei(en) werden bereinigt..."),
    (
        "history.restoring",
        "Sicherung {} wird wiederhergestellt...",
    ),
    (
        "trace.uninstall-running",
        "Protokollierte Deinstallation für {} läuft...",
    ),
    ("autoruns.enabled", "Aktiviert"),
    ("autoruns.disabled", "Deaktiviert"),
    ("autoruns.enable", "Aktivieren"),
    ("autoruns.disable", "Deaktivieren"),
    ("autoruns.protected-suffix", "{} · geschützt"),
    ("autoruns.publisher-unknown", "Herausgeber unbekannt"),
    ("autoruns.enabling-entry", "{} wird aktiviert..."),
    ("autoruns.disabling-entry", "{} wird deaktiviert..."),
    ("autoruns.set-manual", "Manuell festlegen"),
    ("autoruns.set-disabled", "Deaktiviert festlegen"),
    ("autoruns.set-automatic", "Automatisch festlegen"),
    (
        "autoruns.setting-start-type",
        "Starttyp von {} wird auf {} gesetzt...",
    ),
    (
        "autoruns.enabling-task",
        "Geplante Aufgabe {} wird aktiviert...",
    ),
    (
        "autoruns.disabling-task",
        "Geplante Aufgabe {} wird deaktiviert...",
    ),
    (
        "autoruns.counts-note",
        "{} Starteinträge, {} Dienste, {} Aufgaben angezeigt; Dienst-/Aufgabenergebnisse sind auf jeweils 100 begrenzt; ungeschützte Einträge können über die protokollierte Engine umgeschaltet werden",
    ),
    ("theme.light", "Hell"),
    ("theme.dark", "Dunkel"),
    ("theme.high-contrast", "Hoher Kontrast"),
    ("theme.system", "System"),
    ("settings.hidden-suffix", "{} (ausgeblendet)"),
    ("action.confirm-restore", "Wiederherstellung bestätigen"),
    (
        "traces.counts-note",
        "{} von {} passenden Protokollen angezeigt. Der Listenexport enthält alle Treffer.",
    ),
    (
        "traces.load-error",
        "Ablaufverfolgungsprotokolle konnten nicht geladen werden: {}; es werden keine Zeilen angezeigt, statt zu raten",
    ),
    (
        "privacy.counts-note",
        "{} Datenschutzkategorien über erkannte Browserprofile angezeigt; die Firefox-Verlaufsbereinigung erfolgt zeilenweise und erhält Lesezeichen",
    ),
    (
        "browser.entries-line",
        "{} Einträge · {} Bytes freigebbar · {} · {}",
    ),
    (
        "extensions.counts-note",
        "{} Erweiterungen angezeigt; Ergebnisse sind auf 200 begrenzt; nicht verwaltete Firefox-Erweiterungen können über die protokollierte Engine entfernt werden",
    ),
    (
        "junk.bytes-line",
        "{} · logisch {} Bytes · {} Bytes freigebbar",
    ),
    (
        "junk.counts-note",
        "{} Junk-Dateien angezeigt ({} automatisch berechtigt) aus {} berechtigten Bytes; {} Scanprobleme{}; Ergebnisse auf 200 begrenzt",
    ),
    ("backup.item-line", "{} · {} · {} · Vorgang {}"),
    (
        "backups.counts-note",
        "{} Sicherungen angezeigt; Überprüfung ist schreibgeschützt",
    ),
    ("storeapps.removing", "Store-App {} wird entfernt..."),
    ("storeapps.protected", "Geschützt"),
    ("storeapps.framework", "Framework"),
    ("storeapps.removable", "Entfernbare Metadaten"),
    ("storeapps.confirm-removal", "Entfernen bestätigen"),
    ("storeapps.remove", "Entfernen"),
    (
        "storeapps.counts-note",
        "{} Apps angezeigt; schreibgeschütztes Inventar; Ergebnisse sind auf 200 begrenzt",
    ),
    ("history.state-completed", "abgeschlossen"),
    ("history.state-failed", "fehlgeschlagen"),
    ("history.state-cancelled", "abgebrochen"),
    ("history.state-running", "läuft"),
    ("history.state-interrupted", "unterbrochen"),
    ("history.state-pending", "ausstehend"),
    ("history.state-skipped", "übersprungen"),
    ("history.items-word", "{} Elemente"),
    (
        "history.counts-note",
        "{} Vorgänge angezeigt; schreibgeschützter lokaler Verlauf; Ergebnisse sind auf 200 begrenzt",
    ),
    (
        "tools.custom-load-error",
        "Benutzerdefinierte Windows-Werkzeuge konnten nicht geladen werden; integrierte Werkzeuge bleiben verfügbar: {}",
    ),
    ("tools.custom-prefix", "benutzerdefiniert · "),
    ("tools.elevation-expected", "Erhöhung erwartet · "),
    ("tools.manual-section", " · Handbuchabschnitt {}"),
    (
        "browser.running-blocked",
        "Browser läuft - Bereinigung blockiert",
    ),
    ("browser.not-running", "Browser läuft nicht"),
    (
        "traces.records-line",
        "{} · {} Einträge · automatisch {} · prüfen {} · blockiert {}",
    ),
    ("browser.confirm-cleanup", "Bereinigung bestätigen"),
    ("browser.clean", "Bereinigen"),
    (
        "settings.import-success",
        "Einstellungen importiert und geprüft; Design und Schriftart gelten sofort, andere Shell-Einstellungen ab dem nächsten Start und Auswahl-Einstellungen beim nächsten Auswahlstart",
    ),
    ("picker.compact-label", "Auswahl: kompakt"),
    ("picker.normal-label", "Auswahl: normal"),
    (
        "picker.appearance-updated",
        "Auswahldarstellung aktualisiert; gilt für den nächsten Auswahlstart",
    ),
    ("tools.confirm-launch", "Bestätigen + Starten"),
    ("tools.launch", "Starten"),
    ("tools.unavailable", "Nicht verfügbar"),
    ("tools.launching", "{} wird gestartet..."),
    (
        "tools.launch-cancelled",
        "Start von {} vor dem Start eines Prozesses abgebrochen",
    ),
    ("picker.ambiguous", "Mehrdeutig"),
    ("picker.no-inventory-match", "Keine Inventarübereinstimmung"),
    ("picker.title", "WCleaner Picker"),
    ("picker.drag-hint", "⊕ von hier ziehen"),
    ("picker.open-location", "Ort öffnen"),
    ("picker.close-app", "App schließen"),
    ("picker.uninstall", "Deinstallieren"),
    ("picker.details", "Details"),
    ("picker.search", "Suchen"),
    ("picker.forced-scan", "Erzwungener Scan"),
    ("picker.autoruns", "Autostart"),
    ("picker.kind-window", "Fenster"),
    ("picker.kind-shortcut", "Desktop-Verknüpfung"),
    ("picker.kind-tray", "Infosymbol"),
    ("picker.kind-file", "abgelegte Datei"),
    (
        "picker.status-drag",
        "Fadenkreuz auf ein Fenster, eine Verknüpfung oder ein Infosymbol ziehen",
    ),
    (
        "picker.status-dragging",
        "Über dem Zielfenster, der Verknüpfung oder dem Infosymbol loslassen",
    ),
    (
        "picker.no-match",
        "{}
{}
Kein installiertes Produkt gefunden — sicherer unaufgelöster Zustand",
    ),
    (
        "picker.matches",
        "{}
{}
Treffer: {}",
    ),
    (
        "picker.matches-ambiguous",
        "{}
{}
Treffer: {} (mehrdeutig)",
    ),
    (
        "picker.path-unknown",
        "(Pfad unbekannt — geschützt oder erhöht)",
    ),
    (
        "picker.confirm-close",
        "Zum Bestätigen der Beendigung von {} erneut C drücken",
    ),
    (
        "picker.confirm-uninstall",
        "Zum Bestätigen der Deinstallation von {} erneut U drücken",
    ),
    (
        "picker.confirm-unsigned-uninstall",
        "Das Deinstallationsprogramm für {} hat keine digitale Signatur. Windows kann den Hersteller daher nicht bestätigen. Zum Ausführen erneut U drücken",
    ),
    (
        "picker.confirm-forced",
        "Zum Bestätigen der erzwungenen Entfernung von {} erneut F drücken ({})",
    ),
    (
        "picker.scanning",
        "{} wird im Hintergrund gescannt — F bricht ab",
    ),
    (
        "picker.executing",
        "Überreste von {} werden entfernt — journaliert; F bricht zwischen Elementen ab",
    ),
    (
        "picker.cancelling",
        "Abbruch von {} nach dem aktuellen Element — journaliertes Teilergebnis",
    ),
    ("picker.unresolved", "Unaufgelöst: {}"),
    (
        "picker.idle-hint",
        "Fadenkreuz auf ein Ziel ziehen oder eine Datei ablegen; Escape schließt",
    ),
];

static ENGLISH_TABLE: std::sync::LazyLock<std::collections::HashMap<&'static str, &'static str>> =
    std::sync::LazyLock::new(|| EN.iter().copied().collect());

static GERMAN_TABLE: std::sync::LazyLock<std::collections::HashMap<&'static str, &'static str>> =
    std::sync::LazyLock::new(|| DE.iter().copied().collect());

/// Look up `key` for `language`, falling back to English for unknown
/// languages and missing keys, and finally to the key itself so a missing
/// English entry is visible rather than blank.
pub fn tr(language: &str, key: &str) -> String {
    let lookup = match language.split('-').next().unwrap_or("") {
        "de" => GERMAN_TABLE.get(key).or_else(|| ENGLISH_TABLE.get(key)),
        _ => ENGLISH_TABLE.get(key),
    };
    lookup
        .map(|value| (*value).to_string())
        .unwrap_or_else(|| key.to_string())
}

/// Positional formatting over [`tr`]: each `{}` marker in the translated
/// template is replaced by the next argument in order.
pub fn trf(language: &str, key: &str, args: &[&str]) -> String {
    let mut out = tr(language, key);
    for arg in args {
        out = out.replacen("{}", arg, 1);
    }
    out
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
    fn trace_preview_distinguishes_displayed_and_exported_counts() {
        for language in ["en", "de"] {
            let note = trf(language, "traces.counts-note", &["200", "237"]);
            assert!(note.contains("200") && note.contains("237"));
            assert!(!note.contains("{}"));
        }
    }

    #[test]
    fn resource_tables_have_no_duplicate_keys() {
        // A duplicated key silently shadows whichever entry the lookup hits
        // first, so table authoring mistakes must fail the build rather than
        // reach runtime. Checked for both overlays.
        for (table, name) in [(EN, "EN"), (DE, "DE")] {
            let mut seen = std::collections::HashSet::new();
            for (key, _) in table {
                assert!(seen.insert(key), "duplicate resource key in {name}: {key}");
            }
        }
    }

    #[test]
    fn english_and_german_tables_have_identical_key_sets() {
        // A key present in one overlay but missing in the other silently
        // falls back or leaks English in one language only; parity must fail
        // the build rather than drift.
        let en: std::collections::BTreeSet<_> = EN.iter().map(|(key, _)| *key).collect();
        let de: std::collections::BTreeSet<_> = DE.iter().map(|(key, _)| *key).collect();
        let missing_de: Vec<_> = en.difference(&de).collect();
        let missing_en: Vec<_> = de.difference(&en).collect();
        assert!(
            missing_de.is_empty() && missing_en.is_empty(),
            "resource key parity drift: missing in DE {missing_de:?}, missing in EN {missing_en:?}"
        );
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
            "action.confirm-uninstall",
            "programs.details",
            "programs.mode-list",
            "programs.mode-icons",
            "programs.group-none",
            "programs.group-new",
            "programs.group-publisher",
            "programs.group-type",
            "programs.group-scope",
            "programs.version",
            "programs.install-date",
            "programs.location",
            "programs.product",
            "programs.registry",
            "programs.uninstall-cmd",
            "programs.new-only",
            "programs.updates-only",
            "programs.hidden-shown",
            "programs.show-hidden",
            "programs.system-shown",
            "programs.show-system",
            "programs.group",
            "programs.sort",
            "programs.comment",
            "programs.website",
            "programs.help-link",
            "programs.update-link",
            "column.name",
            "column.size",
            "column.version",
            "column.type",
            "column.installation-date",
            "column.company",
            "column.uninstall-string",
            "column.registry-key",
            "column.scope",
            "column.product-id",
            "history.states",
            "history.items",
            "history.updated",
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
