//! Validated user-interface settings shared by the CLI and desktop app.
//! Settings cover cosmetic/navigational preferences and signed update-check
//! configuration. The schema deliberately contains no destructive-operation
//! approval, approval fingerprint, or cleanup-scope field: update settings can
//! consent only to read-only signed manifest checks, never to download,
//! install, rollback, or cleanup. Unknown fields, out-of-range values, and
//! malformed documents are hard errors - a corrupt settings file falls back to
//! defaults rather than guessing.

use serde::{Deserialize, Serialize};

pub const SETTINGS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Theme {
    #[default]
    Light,
    Dark,
    HighContrast,
    /// Follow the operating system's light/dark application preference. The
    /// desktop shell watches the Windows personalization key while it runs.
    System,
}

/// Cosmetic accent preset. Values are stable for export and old files
/// without a preset still use WCleaner's original orange.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccentColor {
    #[default]
    Orange,
    Blue,
    Teal,
    Violet,
    Slate,
}

impl AccentColor {
    pub const ALL: [Self; 5] = [
        Self::Orange,
        Self::Blue,
        Self::Teal,
        Self::Violet,
        Self::Slate,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Orange => "orange",
            Self::Blue => "blue",
            Self::Teal => "teal",
            Self::Violet => "violet",
            Self::Slate => "slate",
        }
    }

    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// User-selectable interface font families. Named families are ordinary
/// presentation choices only; unavailable families fall back through the
/// platform font database rather than executing or loading anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UiFontFamily {
    /// The application's default interface font. Retains the legacy
    /// `"system"` settings key so existing preference files still load.
    #[default]
    System,
    /// The platform's serif family.
    Serif,
    /// The platform's monospace family.
    Monospace,
    /// Segoe UI, the standard Windows interface family.
    SegoeUi,
    /// Georgia, a widely available serif Windows family.
    Georgia,
    /// Consolas, a widely available monospace Windows family.
    Consolas,
}

impl UiFontFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            UiFontFamily::System => "system",
            UiFontFamily::Serif => "serif",
            UiFontFamily::Monospace => "monospace",
            UiFontFamily::SegoeUi => "segoe-ui",
            UiFontFamily::Georgia => "georgia",
            UiFontFamily::Consolas => "consolas",
        }
    }
}

/// Decorative texture of the storage map. This is deliberately separate
/// from search patterns, cleanup categories and file selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiskPattern {
    Bayer8,
    Bayer4,
    Stipple,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskSurface {
    pub mode: DiskPattern,
    pub intensity: u8,
}

impl DiskSurface {
    pub const INITIAL: Self = Self {
        mode: DiskPattern::Bayer8,
        intensity: 72,
    };
}

impl Default for DiskSurface {
    fn default() -> Self {
        Self::INITIAL
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSettings {
    pub schema_version: u32,

    #[serde(default)]
    pub theme: Theme,

    #[serde(default, skip_serializing_if = "AccentColor::is_default")]
    pub accent_color: AccentColor,

    /// Disable decorative motion in addition to system accessibility settings.
    #[serde(default)]
    pub reduce_motion: bool,

    /// Let the backdrop show through the desktop's panels, blurred. High
    /// contrast and the system's transparency preference turn it off.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub frosted_glass: bool,

    /// Make a Windows restore point before each uninstall. The person chooses
    /// this in the uninstall review. It never replaces the approval.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restore_point_before_uninstall: bool,

    #[serde(default)]
    pub disk_surface: DiskSurface,

    /// Font scaling factor clamped to 0.75..=2.0; values outside the range are
    /// a validation error on import rather than silently clamped.
    #[serde(default = "default_font_scale")]
    pub font_scale: f64,

    /// Interface font family. The desktop applies this cosmetically through
    /// zgx theme tokens; it never changes workflow authority or consent.
    #[serde(default)]
    pub font_family: UiFontFamily,

    /// BCP-47-ish language tag for UI resources; only ASCII alphanumeric and
    /// hyphen, 2..=16 chars. Resources for unknown tags fall back to English.
    #[serde(default = "default_language")]
    pub language: String,

    /// Desktop module shown at startup; must be a known module id.
    #[serde(default = "default_start_module")]
    pub start_module: String,

    /// Compact picker chrome: a smaller floating picker window with reduced
    /// padding for users who keep it resident. Purely cosmetic; it never
    /// changes what the picker can resolve or invoke.
    #[serde(default)]
    pub picker_compact: bool,

    /// Whether the floating hunter picker exposes its narrow notification-area
    /// return icon. zgx has no general tray API; the Windows adapter owns only
    /// that picker restoration surface. This cosmetic preference never changes
    /// target resolution and can never reduce or bypass a destructive
    /// operation's required approval.
    #[serde(default)]
    pub minimize_to_tray: bool,

    /// Whether scheduled update checks are enabled. The schedule itself is
    /// registered with Windows Task Scheduler; this flag is the user-visible
    /// consent record. Default false: update checks never happen silently.
    #[serde(default)]
    pub update_checks_enabled: bool,

    /// https URL of the signed update manifest used by scheduled and manual
    /// checks. Empty means unconfigured; must be https or empty.
    #[serde(default)]
    pub update_manifest_url: String,

    /// Expected signer certificate thumbprint (40 hex) for update packages.
    /// Empty means unconfigured. Validated as hex so it can never carry
    /// command-line or control content into the scheduled task.
    #[serde(default)]
    pub update_signer_thumbprint: String,

    /// ed25519 verifying key hex pinned for signed update manifests.
    /// Empty means no verifying key is configured.
    #[serde(default)]
    pub update_verifying_key: String,

    /// Key id expected on signed update manifests.
    #[serde(default)]
    pub update_key_id: String,

    /// Desktop modules hidden from the navigation tab layout. Each entry
    /// must be a known module id; duplicates, unknown ids, hiding every
    /// module, or hiding the configured start module are validation errors.
    /// Hiding modules never deletes data or disables functionality; the
    /// settings module itself can never be hidden.
    #[serde(default)]
    pub hidden_modules: Vec<String>,
}

fn default_font_scale() -> f64 {
    1.0
}

fn default_language() -> String {
    "en".to_string()
}

fn default_start_module() -> String {
    "programs".to_string()
}

fn default_true() -> bool {
    true
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_true(value: &bool) -> bool {
    *value
}

impl Default for UiSettings {
    fn default() -> Self {
        UiSettings {
            schema_version: SETTINGS_SCHEMA_VERSION,
            // New installations start on the Precision dark canvas. Existing
            // persisted choices and the legacy serde fallback are unchanged.
            theme: Theme::Dark,
            accent_color: AccentColor::default(),
            reduce_motion: false,
            frosted_glass: true,
            restore_point_before_uninstall: false,
            disk_surface: DiskSurface::default(),
            font_scale: 1.0,
            font_family: UiFontFamily::System,
            language: default_language(),
            // New profiles open on the overview. A document saved without
            // this field keeps opening on Programs, as it always has.
            start_module: HOME_PAGE_ID.into(),
            minimize_to_tray: false,
            picker_compact: false,
            update_checks_enabled: false,
            update_manifest_url: String::new(),
            update_signer_thumbprint: String::new(),
            update_verifying_key: String::new(),
            update_key_id: String::new(),
            hidden_modules: Vec::new(),
        }
    }
}

pub const KNOWN_MODULE_IDS: &[&str] = &[
    "programs",
    "hunter",
    "autoruns",
    "windows-apps",
    "browser-extensions",
    "browser-cleaner",
    "junk-files",
    "backups",
    "trace-logs",
    "windows-tools",
    "history",
];

/// The overview the app opens on. It is not a module: it can be the start
/// page, but it can never be hidden.
pub const HOME_PAGE_ID: &str = "home";

impl UiSettings {
    /// Validate every field. Returns Err with a precise reason on the first
    /// violation; import paths must surface this to the user and write nothing.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SETTINGS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported settings schema version {}",
                self.schema_version
            ));
        }
        if self.disk_surface.intensity > 100 {
            return Err("disk surface intensity must be 0..=100".into());
        }
        if !(0.75..=2.0).contains(&self.font_scale) || !self.font_scale.is_finite() {
            return Err(format!(
                "font_scale {} outside supported range 0.75..=2.0",
                self.font_scale
            ));
        }
        let lang_ok = !self.language.is_empty()
            && self.language.len() <= 16
            && self
                .language
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !lang_ok {
            return Err(format!("invalid language tag {:?}", self.language));
        }
        if !self.update_verifying_key.is_empty() {
            let key_ok = self.update_verifying_key.len() == 64
                && self
                    .update_verifying_key
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit());
            if !key_ok {
                return Err("update verifying key must be 64 hex chars or empty".into());
            }
        }
        if !self.update_key_id.is_empty()
            && (self.update_key_id.len() > 64
                || !self
                    .update_key_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err("update key id must be <=64 ascii alphanumeric or hyphen".into());
        }
        if !self.update_signer_thumbprint.is_empty() {
            let thumb_ok = self.update_signer_thumbprint.len() == 40
                && self
                    .update_signer_thumbprint
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit());
            if !thumb_ok {
                return Err("update signer thumbprint must be 40 hex chars or empty".into());
            }
        }
        if !self.update_manifest_url.is_empty() {
            let url_ok = self.update_manifest_url.len() <= 2048
                && self.update_manifest_url.starts_with("https://")
                && self
                    .update_manifest_url
                    .chars()
                    .all(|c| c.is_ascii_graphic());
            if !url_ok {
                return Err(format!(
                    "update manifest url must be a single-token https url, got {:?}",
                    self.update_manifest_url
                ));
            }
        }
        if self.start_module != HOME_PAGE_ID
            && !KNOWN_MODULE_IDS.contains(&self.start_module.as_str())
        {
            return Err(format!(
                "unknown start module {:?}; expected {HOME_PAGE_ID} or one of {}",
                self.start_module,
                KNOWN_MODULE_IDS.join(", ")
            ));
        }
        let mut seen_hidden = std::collections::BTreeSet::new();
        for module in &self.hidden_modules {
            if !KNOWN_MODULE_IDS.contains(&module.as_str()) {
                return Err(format!(
                    "unknown hidden module {:?}; expected one of {}",
                    module,
                    KNOWN_MODULE_IDS.join(", ")
                ));
            }
            if !seen_hidden.insert(module.as_str()) {
                return Err(format!("duplicate hidden module {module:?}"));
            }
        }
        if self.hidden_modules.len() >= KNOWN_MODULE_IDS.len() {
            return Err("hiding every module is not a valid layout".into());
        }
        if self
            .hidden_modules
            .iter()
            .any(|module| module == &self.start_module)
        {
            return Err(format!(
                "start module {:?} cannot be hidden",
                self.start_module
            ));
        }
        Ok(())
    }
}

pub fn parse_settings(document: &str) -> Result<UiSettings, String> {
    let settings: UiSettings = serde_json::from_str(document)
        .map_err(|error| format!("invalid settings JSON: {error}"))?;
    settings.validate()?;
    Ok(settings)
}

pub fn serialize_settings(settings: &UiSettings) -> Result<String, String> {
    serde_json::to_string_pretty(settings).map_err(|error| error.to_string())
}

pub fn settings_path() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|base| {
        std::path::Path::new(&base)
            .join("WCleaner")
            .join("settings.json")
    })
}

/// Load persisted settings; missing file yields defaults, corrupt or invalid
/// content yields defaults rather than a partial or guessed configuration.
pub fn load_settings() -> UiSettings {
    let Some(path) = settings_path() else {
        return UiSettings::default();
    };
    let Ok(document) = std::fs::read_to_string(path) else {
        return UiSettings::default();
    };
    parse_settings(&document).unwrap_or_default()
}

pub fn save_settings(settings: &UiSettings) -> Result<(), String> {
    settings.validate()?;
    let path = settings_path().ok_or("LOCALAPPDATA is unavailable")?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    std::fs::write(path, serialize_settings(settings)?).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        UiSettings::default().validate().unwrap();
    }

    #[test]
    fn round_trip_preserves_fields() {
        let settings = UiSettings {
            theme: Theme::Dark,
            reduce_motion: true,
            font_scale: 1.5,
            start_module: "junk-files".into(),
            ..UiSettings::default()
        };
        let parsed = parse_settings(&serialize_settings(&settings).unwrap()).unwrap();
        assert_eq!(parsed.theme, Theme::Dark);
        assert!(parsed.reduce_motion);
        assert_eq!(parsed.font_scale, 1.5);
        assert_eq!(parsed.start_module, "junk-files");
    }

    #[test]
    fn accent_is_optional_and_round_trips_as_a_validated_preset() {
        let mut settings = parse_settings(r#"{"schema_version":1,"theme":"dark"}"#).unwrap();
        assert_eq!(settings.accent_color, AccentColor::Orange);
        let default_document = serialize_settings(&settings).unwrap();
        assert!(!default_document.contains("accent_color"));
        for accent in AccentColor::ALL {
            settings.accent_color = accent;
            let document = serialize_settings(&settings).unwrap();
            assert_eq!(parse_settings(&document).unwrap().accent_color, accent);
            if accent != AccentColor::Orange {
                let json: serde_json::Value = serde_json::from_str(&document).unwrap();
                assert_eq!(json["accent_color"], accent.as_str());
            }
        }
        for bad in [r#""magenta""#, r##""#ff8054""##, "1", "null"] {
            assert!(
                parse_settings(&format!(r#"{{"schema_version":1,"accent_color":{bad}}}"#)).is_err()
            );
        }
    }

    #[test]
    fn motion_follows_system_by_default_and_accepts_legacy_settings() {
        assert!(!UiSettings::default().reduce_motion);
        assert!(
            !parse_settings(r#"{"schema_version":1}"#)
                .unwrap()
                .reduce_motion
        );
        assert!(parse_settings(r#"{"schema_version":1,"reduce_motion":1}"#).is_err());
    }

    #[test]
    fn disk_surface_migrates_legacy_settings_and_rejects_unknown_or_out_of_range_values() {
        let mut value = parse_settings(r#"{"schema_version":1}"#).unwrap();
        assert_eq!(value.disk_surface, DiskSurface::INITIAL);
        for intensity in [0, 72, 100] {
            value.disk_surface = DiskSurface {
                mode: DiskPattern::Stipple,
                intensity,
            };
            let document = serialize_settings(&value).unwrap();
            assert_eq!(
                parse_settings(&document).unwrap().disk_surface,
                value.disk_surface
            );
        }
        value.disk_surface.intensity = 101;
        assert!(value.validate().is_err());
        assert!(parse_settings(&serialize_settings(&value).unwrap()).is_err());
        assert!(
            parse_settings(
                r#"{"schema_version":1,"disk_surface":{"mode":"other","intensity":30}}"#
            )
            .is_err()
        );
        assert!(parse_settings(r#"{"schema_version":1,"disk_surface":{"mode":"off","intensity":0,"approval":true}}"#).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let document = r#"{"schema_version":1,"font_scale":1.0,"language":"en","start_module":"programs","minimize_to_tray":false,"theme":"light","approval_fingerprint":"abc"}"#;
        assert!(parse_settings(document).is_err());
    }

    #[test]
    fn rejects_out_of_range_font_scale() {
        let settings = UiSettings {
            font_scale: 3.0,
            ..UiSettings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn rejects_unknown_module() {
        let settings = UiSettings {
            start_module: "shell".into(),
            ..UiSettings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn home_can_be_the_start_page_but_never_hidden() {
        assert_eq!(UiSettings::default().start_module, HOME_PAGE_ID);
        assert!(UiSettings::default().validate().is_ok());
        let legacy = r#"{"schema_version":1,"font_scale":1.0,"language":"en","theme":"light"}"#;
        assert_eq!(parse_settings(legacy).unwrap().start_module, "programs");
        let settings = UiSettings {
            hidden_modules: vec![HOME_PAGE_ID.into()],
            start_module: "programs".into(),
            ..UiSettings::default()
        };
        assert!(settings.validate().is_err());
    }

    #[test]
    fn rejects_bad_language_tag() {
        let settings = UiSettings {
            language: "en; drop table".into(),
            ..UiSettings::default()
        };
        assert!(settings.validate().is_err());
    }
}
