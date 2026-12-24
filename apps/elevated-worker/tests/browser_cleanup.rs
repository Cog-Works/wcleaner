#![cfg(windows)]

use std::path::{Path, PathBuf};

#[path = "support/ipc.rs"]
mod ipc;
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity,
};

const NO_RUNNING_PROCESSES: &str = ";";

fn run_worker(
    request: &PrivilegedRequest,
    vault: &Path,
    local_app_data: &Path,
    roaming_app_data: &Path,
) -> (serde_json::Value, String) {
    run_worker_with_running_processes(
        request,
        vault,
        local_app_data,
        roaming_app_data,
        NO_RUNNING_PROCESSES,
    )
}

fn run_worker_with_running_processes(
    request: &PrivilegedRequest,
    vault: &Path,
    local_app_data: &Path,
    roaming_app_data: &Path,
    running_processes: &str,
) -> (serde_json::Value, String) {
    let input = serde_json::to_string(request).unwrap() + "\n";
    let stdout = ipc::worker_output(
        &input,
        vault,
        &[
            ("LOCALAPPDATA", local_app_data.as_os_str()),
            ("APPDATA", roaming_app_data.as_os_str()),
            (
                wcleaner_windows::TEST_RUNNING_PROCESSES_ENV,
                std::ffi::OsStr::new(running_processes),
            ),
        ],
    );
    let first_line = stdout
        .lines()
        .next()
        .unwrap_or_else(|| panic!("worker produced no IPC response"));
    let json = serde_json::from_str(first_line)
        .unwrap_or_else(|error| panic!("worker output was not JSON: {error}; stdout: {stdout}"));
    (json, String::new())
}

fn browser_request(
    operation_id: &str,
    browser: &str,
    profile_id: &str,
    profile_root: &Path,
    category: &str,
    expected_paths: Vec<String>,
) -> PrivilegedRequest {
    let target = CleanupTarget::BrowserProfileCategoryCleanup {
        browser: browser.into(),
        profile_id: profile_id.into(),
        profile_root: profile_root.display().to_string(),
        category: category.into(),
        expected_paths: expected_paths.clone(),
    };
    let plan = OperationPlan {
        id: operation_id.into(),
        module: Module::BrowserHistory,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![target],
        requested_by_sid: ipc::current_user_sid(),
        created_epoch_seconds: ipc::now_epoch_seconds(),
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: ipc::now_epoch_seconds() + 300,
        },
        operation: PrivilegedOperation::CleanBrowserProfileCategory {
            operation_id: plan.id.clone(),
            browser: browser.into(),
            profile_id: profile_id.into(),
            profile_root: profile_root.display().to_string(),
            category: category.into(),
            expected_paths,
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: ipc::now_epoch_seconds(),
        plan,
    }
}

fn fixture_roots() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let local = temp.path().join("local-app-data");
    let roaming = temp.path().join("roaming-app-data");
    let vault = temp.path().join("vault");
    std::fs::create_dir_all(&local).unwrap();
    std::fs::create_dir_all(&roaming).unwrap();
    (temp, local, roaming, vault)
}

fn write_firefox_places(path: &Path) {
    let connection = rusqlite::Connection::open(path).unwrap();
    // Firefox keeps these databases in WAL mode.
    connection.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    connection
        .execute_batch(
            r#"
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, url_hash INTEGER DEFAULT 0, origin_id INTEGER, foreign_count INTEGER DEFAULT 0, visit_count INTEGER DEFAULT 0, last_visit_date INTEGER, recalc_frecency INTEGER DEFAULT 0, recalc_alt_frecency INTEGER DEFAULT 0);
CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
CREATE TABLE moz_inputhistory(place_id INTEGER, input TEXT, use_count INTEGER);
CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,type INTEGER,fk INTEGER,parent INTEGER,title TEXT,keyword_id INTEGER);
CREATE TABLE moz_keywords(id INTEGER PRIMARY KEY, keyword TEXT, place_id INTEGER, post_data TEXT);
CREATE TABLE moz_places_metadata(id INTEGER PRIMARY KEY, place_id INTEGER, referrer_place_id INTEGER, search_query_id INTEGER);
CREATE TABLE moz_places_metadata_search_queries(id INTEGER PRIMARY KEY, terms TEXT UNIQUE);
CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER, content TEXT);
CREATE TABLE moz_places_extra(place_id INTEGER PRIMARY KEY, sync_json TEXT);
CREATE TABLE moz_historyvisits_extra(visit_id INTEGER PRIMARY KEY, sync_json TEXT);
CREATE TABLE moz_origins(id INTEGER PRIMARY KEY, host TEXT, prefix TEXT, recalc_frecency INTEGER DEFAULT 0, recalc_alt_frecency INTEGER DEFAULT 0);
CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY,page_url TEXT,page_url_hash INTEGER);
CREATE TABLE moz_icons(id INTEGER PRIMARY KEY,icon_url TEXT,root INTEGER,data BLOB);
CREATE TABLE moz_icons_to_pages(page_id INTEGER,icon_id INTEGER,expire_ms INTEGER);
CREATE TABLE moz_newtab_shortcuts_interaction(id INTEGER PRIMARY KEY,place_id INTEGER,event_type INTEGER,timestamp_s INTEGER,pinned INTEGER,tile_position INTEGER);
CREATE TABLE moz_newtab_story_click(id INTEGER PRIMARY KEY,feature TEXT,feature_value INTEGER,timestamp_s INTEGER);
CREATE TABLE moz_newtab_story_impression(id INTEGER PRIMARY KEY,feature TEXT,feature_value INTEGER,timestamp_s INTEGER);
INSERT INTO moz_places VALUES (1,'https://www.bookmark.example/','bookmark',101,1,1,4,1000,0,0),(2,'https://keyword.example/','keyword',102,2,1,2,2000,0,0),(3,'https://history.example/','history',103,3,0,1,3000,0,0);
INSERT INTO moz_historyvisits VALUES (11,1,1,1),(12,2,2,1),(13,3,3,1);
INSERT INTO moz_inputhistory VALUES (1,'bookmark',1),(2,'keyword',1),(3,'history',1);
INSERT INTO moz_bookmarks VALUES (21,1,1,0,'bookmark',NULL);
INSERT INTO moz_keywords VALUES (31,'kw',2,NULL),(32,'null-keyword',NULL,NULL);
INSERT INTO moz_places_metadata VALUES (41,3,NULL,NULL),(42,1,NULL,NULL);
INSERT INTO moz_places_metadata_search_queries VALUES (51,'query');
INSERT INTO moz_annos VALUES (61,1,'keep'),(62,3,'drop');
INSERT INTO moz_places_extra VALUES (1,'{}'),(2,'{}'),(3,'{}');
INSERT INTO moz_historyvisits_extra VALUES (11,'{}'),(13,'{}');
INSERT INTO moz_origins VALUES (1,'www.bookmark.example','https://',0,0),(2,'keyword.example','https://',0,0),(3,'history.example','https://',0,0);
INSERT INTO moz_pages_w_icons VALUES (71,'https://www.bookmark.example/',101),(72,'https://history.example/',103);
INSERT INTO moz_icons VALUES (81,'https://bookmark.example/favicon.ico',0,x'01'),(82,'https://history.example/favicon.ico',0,x'02'),(83,'https://history.example/favicon.ico',1,x'03'),(84,'https://bookmark.example/favicon.ico',1,x'04');
INSERT INTO moz_icons_to_pages VALUES (71,81,0),(72,82,0);
INSERT INTO moz_newtab_shortcuts_interaction VALUES (91,1,1,1,0,0),(92,3,1,1,0,0);
INSERT INTO moz_newtab_story_click VALUES (95,'topic',1,100);
INSERT INTO moz_newtab_story_impression VALUES (96,'topic',1,100);
"#,
        )
        .unwrap();
}

fn write_firefox_favicons(path: &Path) {
    let connection = rusqlite::Connection::open(path).unwrap();
    // Firefox keeps these databases in WAL mode.
    connection.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    connection
        .execute_batch(
            r#"
CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY,page_url TEXT,page_url_hash INTEGER);
CREATE TABLE moz_icons(id INTEGER PRIMARY KEY,icon_url TEXT,root INTEGER,data BLOB);
CREATE TABLE moz_icons_to_pages(page_id INTEGER,icon_id INTEGER,expire_ms INTEGER);
INSERT INTO moz_pages_w_icons VALUES (171,'https://www.bookmark.example/',101),(172,'https://history.example/',103);
INSERT INTO moz_icons VALUES (181,'https://bookmark.example/favicon.ico',0,x'01'),(182,'https://history.example/favicon.ico',0,x'02'),(183,'https://history.example/favicon.ico',1,x'03'),(184,'https://bookmark.example/favicon.ico',1,x'04');
INSERT INTO moz_icons_to_pages VALUES (171,181,0),(172,182,0);
"#,
        )
        .unwrap();
}

fn count_rows(database: &Path, sql: &str) -> i64 {
    rusqlite::Connection::open(database)
        .unwrap()
        .query_row(sql, [], |row| row.get(0))
        .unwrap()
}

fn write_minimal_places_without_bookmarks_table(path: &Path) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT);\
             CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER);\
             INSERT INTO moz_places VALUES (1, 'https://unsupported.example/');\
             INSERT INTO moz_historyvisits VALUES (1, 1);",
        )
        .unwrap();
}

fn write_minimal_chromium_history(path: &Path) {
    let connection = rusqlite::Connection::open(path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT);\
             INSERT INTO urls VALUES (1, 'https://edge-history.example/');",
        )
        .unwrap();
}

fn write_edge_profile_fixture(local: &Path, profile_name: &str) -> std::path::PathBuf {
    let profile = local
        .join("Microsoft")
        .join("Edge")
        .join("User Data")
        .join(profile_name);
    std::fs::create_dir_all(profile.join("Network")).unwrap();
    std::fs::write(profile.join("Preferences"), b"{}").unwrap();
    std::fs::write(profile.join("Bookmarks"), b"edge-bookmarks-control").unwrap();
    std::fs::write(profile.join("Login Data"), b"edge-logins-control").unwrap();
    std::fs::write(
        profile.join("Network").join("Cookies"),
        b"edge-cookies-control",
    )
    .unwrap();
    profile
}

#[test]
fn firefox_history_cleanup_preserves_bookmarks_credentials_and_sibling_profile() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profiles = roaming.join("Mozilla").join("Firefox").join("Profiles");
    let profile = profiles.join("aaaa.default-release");
    let sibling = profiles.join("bbbb.default");
    let local_profile = local
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("aaaa.default-release");
    let cache_entries = local_profile.join("cache2").join("entries");
    std::fs::create_dir_all(&cache_entries).unwrap();
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::create_dir_all(&sibling).unwrap();
    let places = profile.join("places.sqlite");
    let favicons = profile.join("favicons.sqlite");
    write_firefox_places(&places);
    write_firefox_favicons(&favicons);
    std::fs::write(profile.join("cookies.sqlite"), b"cookies-negative-control").unwrap();
    std::fs::write(profile.join("logins.json"), b"logins-negative-control").unwrap();
    std::fs::write(profile.join("key4.db"), b"key4-negative-control").unwrap();
    std::fs::write(cache_entries.join("cache-entry"), b"cache-negative-control").unwrap();
    let sibling_places = sibling.join("places.sqlite");
    std::fs::write(&sibling_places, b"sibling-profile-negative-control").unwrap();
    let sibling_before = std::fs::read(&sibling_places).unwrap();

    let request = browser_request(
        "op-firefox-history-fixture",
        "Firefox",
        "aaaa.default-release",
        &profile,
        "history",
        vec![places.display().to_string(), favicons.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("completed"),
        "response: {response}; stderr: {stderr}"
    );
    let result = &response["result"];
    assert_eq!(result["row_level"].as_bool(), Some(true));
    assert_eq!(result["bookmarks_preserved"].as_bool(), Some(true));
    assert_eq!(result["visits_deleted"].as_u64(), Some(3));
    assert_eq!(result["orphan_places_deleted"].as_u64(), Some(1));
    assert_eq!(result["favicon_rows_deleted"].as_u64(), Some(4));
    assert!(result["file_backup_id"].as_str().is_some());
    assert!(result["favicons_backup_id"].as_str().is_some());

    assert!(places.is_file());
    for database in [&places, &favicons] {
        let mode: String = rusqlite::Connection::open(database)
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal", "{}", database.display());
    }
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_inputhistory"),
        2
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_inputhistory WHERE place_id = 3"
        ),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits_extra"),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_places_metadata"),
        0
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_places_metadata_search_queries"
        ),
        0
    );
    assert_eq!(count_rows(&places, "SELECT count(*) FROM moz_places"), 2);
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_places WHERE id = 3"),
        0
    );
    assert_eq!(count_rows(&places, "SELECT count(*) FROM moz_bookmarks"), 1);
    assert_eq!(count_rows(&places, "SELECT count(*) FROM moz_keywords"), 2);
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_places WHERE visit_count != 0 OR last_visit_date IS NOT NULL OR recalc_frecency != 1 OR recalc_alt_frecency != 1"
        ),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_annos WHERE place_id = 1"),
        1
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_annos WHERE place_id = 3"),
        0
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_places_extra WHERE place_id = 3"
        ),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_origins WHERE id = 3"),
        0
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_origins WHERE recalc_frecency != 1 OR recalc_alt_frecency != 1"
        ),
        0
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_pages_w_icons WHERE id = 71"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_pages_w_icons WHERE id = 72"
        ),
        0
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_icons_to_pages WHERE page_id = 71"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_icons_to_pages WHERE page_id = 72"
        ),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_icons WHERE id = 81"),
        1
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_icons WHERE id = 82"),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_icons WHERE id = 83"),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_icons WHERE id = 84"),
        1
    );
    assert_eq!(
        count_rows(
            &favicons,
            "SELECT count(*) FROM moz_pages_w_icons WHERE id = 171"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &favicons,
            "SELECT count(*) FROM moz_pages_w_icons WHERE id = 172"
        ),
        0
    );
    assert_eq!(
        count_rows(
            &favicons,
            "SELECT count(*) FROM moz_icons_to_pages WHERE page_id = 171"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &favicons,
            "SELECT count(*) FROM moz_icons_to_pages WHERE page_id = 172"
        ),
        0
    );
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_icons WHERE id = 181"),
        1
    );
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_icons WHERE id = 182"),
        0
    );
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_icons WHERE id = 183"),
        0
    );
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_icons WHERE id = 184"),
        1
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_newtab_shortcuts_interaction WHERE place_id = 1"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &places,
            "SELECT count(*) FROM moz_newtab_shortcuts_interaction WHERE place_id = 3"
        ),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_newtab_story_click"),
        0
    );
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_newtab_story_impression"),
        0
    );

    assert_eq!(
        std::fs::read(profile.join("cookies.sqlite")).unwrap(),
        b"cookies-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("logins.json")).unwrap(),
        b"logins-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("key4.db")).unwrap(),
        b"key4-negative-control"
    );
    assert_eq!(
        std::fs::read(cache_entries.join("cache-entry")).unwrap(),
        b"cache-negative-control"
    );
    assert_eq!(std::fs::read(&sibling_places).unwrap(), sibling_before);

    let backup_id = result["file_backup_id"].as_str().unwrap();
    let (copies, corrupt) = wcleaner_backup::list_file_copy_backups(&vault).unwrap();
    assert!(corrupt.is_empty(), "{corrupt:?}");
    assert!(copies.iter().any(|copy| copy.backup_id == backup_id));
    let favicons_backup_id = result["favicons_backup_id"].as_str().unwrap();
    assert!(
        copies
            .iter()
            .any(|copy| copy.backup_id == favicons_backup_id)
    );
}

#[test]
fn firefox_cache_cleanup_uses_parallel_local_cache_only() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("cache-only.default");
    let local_profile = local
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("cache-only.default");
    let cache_entries = local_profile.join("cache2").join("entries");
    std::fs::create_dir_all(&profile).unwrap();
    std::fs::create_dir_all(&cache_entries).unwrap();
    std::fs::write(profile.join("places.sqlite"), b"places-negative-control").unwrap();
    std::fs::write(
        profile.join("favicons.sqlite"),
        b"favicons-negative-control",
    )
    .unwrap();
    std::fs::write(profile.join("cookies.sqlite"), b"cookies-negative-control").unwrap();
    std::fs::write(profile.join("logins.json"), b"logins-negative-control").unwrap();
    std::fs::write(cache_entries.join("cache-entry"), b"cache-entry-control").unwrap();

    let request = browser_request(
        "op-firefox-cache-fixture",
        "Firefox",
        "cache-only.default",
        &profile,
        "cache",
        vec![cache_entries.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("completed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(local_profile.join("cache2").is_dir());
    assert!(!cache_entries.exists());
    assert_eq!(
        std::fs::read(profile.join("places.sqlite")).unwrap(),
        b"places-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("favicons.sqlite")).unwrap(),
        b"favicons-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("cookies.sqlite")).unwrap(),
        b"cookies-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("logins.json")).unwrap(),
        b"logins-negative-control"
    );
}

#[test]
fn firefox_history_cleanup_is_blocked_when_simulated_browser_is_running() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("running-browser.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    write_firefox_places(&places);
    std::fs::write(profile.join("cookies.sqlite"), b"cookies-negative-control").unwrap();
    std::fs::write(profile.join("logins.json"), b"logins-negative-control").unwrap();
    let places_before = std::fs::read(&places).unwrap();

    let request = browser_request(
        "op-firefox-running-browser-fixture",
        "Firefox",
        "running-browser.default",
        &profile,
        "history",
        vec![places.display().to_string()],
    );
    let (response, stderr) =
        run_worker_with_running_processes(&request, &vault, &local, &roaming, "424242:firefox.exe");
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(
        response["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("browser cleanup is blocked while browser processes are running: [424242]"),
        "response: {response}"
    );
    assert_eq!(std::fs::read(&places).unwrap(), places_before);
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        3
    );
    assert_eq!(count_rows(&places, "SELECT count(*) FROM moz_places"), 3);
    assert_eq!(
        std::fs::read(profile.join("cookies.sqlite")).unwrap(),
        b"cookies-negative-control"
    );
    assert_eq!(
        std::fs::read(profile.join("logins.json")).unwrap(),
        b"logins-negative-control"
    );
    let (copies, corrupt) = wcleaner_backup::list_file_copy_backups(&vault).unwrap();
    assert!(copies.is_empty(), "{copies:?}");
    assert!(corrupt.is_empty(), "{corrupt:?}");
}

#[test]
fn unsupported_firefox_favicons_schema_is_reported_without_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("unsupported-favicons.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    let favicons = profile.join("favicons.sqlite");
    write_firefox_places(&places);
    rusqlite::Connection::open(&favicons)
        .unwrap()
        .execute_batch("CREATE TABLE moz_pages_w_icons(id INTEGER PRIMARY KEY, page_url TEXT);")
        .unwrap();
    let places_before = std::fs::read(&places).unwrap();
    let favicons_before = std::fs::read(&favicons).unwrap();

    let request = browser_request(
        "op-firefox-unsupported-favicons-fixture",
        "Firefox",
        "unsupported-favicons.default",
        &profile,
        "history",
        vec![places.display().to_string(), favicons.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(
        response["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("favicons.sqlite schema is unexpected"),
        "response: {response}"
    );
    assert_eq!(std::fs::read(&places).unwrap(), places_before);
    assert_eq!(std::fs::read(&favicons).unwrap(), favicons_before);
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        3
    );
}

#[test]
fn edge_history_cleanup_removes_only_selected_database_and_profile() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = write_edge_profile_fixture(&local, "Default");
    let sibling = write_edge_profile_fixture(&local, "Profile 1");
    let history = profile.join("History");
    let sibling_history = sibling.join("History");
    write_minimal_chromium_history(&history);
    std::fs::write(profile.join("History-wal"), b"edge-history-wal-control").unwrap();
    std::fs::write(profile.join("History-shm"), b"edge-history-shm-control").unwrap();
    std::fs::write(&sibling_history, b"edge-sibling-history-control").unwrap();
    let sibling_before = std::fs::read(&sibling_history).unwrap();

    let request = browser_request(
        "op-edge-history-fixture",
        "Edge",
        "Default",
        &profile,
        "history",
        vec![
            history.display().to_string(),
            profile.join("History-wal").display().to_string(),
            profile.join("History-shm").display().to_string(),
        ],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("completed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(!history.exists());
    assert!(!profile.join("History-wal").exists());
    assert!(!profile.join("History-shm").exists());
    assert_eq!(
        std::fs::read(profile.join("Bookmarks")).unwrap(),
        b"edge-bookmarks-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Login Data")).unwrap(),
        b"edge-logins-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Network").join("Cookies")).unwrap(),
        b"edge-cookies-control"
    );
    assert_eq!(std::fs::read(&sibling_history).unwrap(), sibling_before);
}

#[test]
fn locked_edge_history_database_fails_without_file_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = write_edge_profile_fixture(&local, "Default");
    let history = profile.join("History");
    write_minimal_chromium_history(&history);
    let before = std::fs::read(&history).unwrap();
    let connection = rusqlite::Connection::open(&history).unwrap();
    connection.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let request = browser_request(
        "op-edge-locked-history-fixture",
        "Edge",
        "Default",
        &profile,
        "history",
        vec![history.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert_eq!(std::fs::read(&history).unwrap(), before);
    connection.execute_batch("ROLLBACK").unwrap();
    assert_eq!(count_rows(&history, "SELECT count(*) FROM urls"), 1);
    assert_eq!(
        std::fs::read(profile.join("Bookmarks")).unwrap(),
        b"edge-bookmarks-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Login Data")).unwrap(),
        b"edge-logins-control"
    );
}

#[test]
fn opera_current_layout_cleanup_uses_roaming_profile_and_local_cache_only() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let roaming_user_data = roaming.join("Opera Software").join("Opera Stable");
    let profile = roaming_user_data.join("Default");
    let local_profile = local
        .join("Opera Software")
        .join("Opera Stable")
        .join("Default");
    let cache = local_profile.join("Cache");
    let cache_data = cache.join("Cache_Data");
    std::fs::create_dir_all(profile.join("Network")).unwrap();
    std::fs::create_dir_all(&cache_data).unwrap();
    std::fs::create_dir_all(local_profile.join("Code Cache")).unwrap();
    std::fs::write(profile.join("Preferences"), b"{}").unwrap();
    let history = profile.join("History");
    std::fs::write(&history, b"opera-history-fixture").unwrap();
    std::fs::write(profile.join("Bookmarks"), b"opera-bookmarks-control").unwrap();
    std::fs::write(profile.join("Login Data"), b"opera-logins-control").unwrap();
    std::fs::write(
        profile.join("Network").join("Cookies"),
        b"opera-cookies-control",
    )
    .unwrap();
    std::fs::write(cache.join("index"), b"opera-cache-index").unwrap();
    std::fs::write(cache_data.join("data"), b"opera-cache-data").unwrap();
    std::fs::write(
        local_profile.join("Code Cache").join("code"),
        b"opera-code-cache-control",
    )
    .unwrap();

    let history_request = browser_request(
        "op-opera-history-fixture",
        "Opera",
        "opera-stable",
        &profile,
        "history",
        vec![history.display().to_string()],
    );
    let (history_response, history_stderr) = run_worker(&history_request, &vault, &local, &roaming);
    assert_eq!(
        history_response["status"].as_str(),
        Some("completed"),
        "response: {history_response}; stderr: {history_stderr}"
    );
    assert!(!history.exists());
    assert_eq!(
        std::fs::read(profile.join("Bookmarks")).unwrap(),
        b"opera-bookmarks-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Login Data")).unwrap(),
        b"opera-logins-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Network").join("Cookies")).unwrap(),
        b"opera-cookies-control"
    );
    assert!(cache.join("index").is_file());
    assert!(cache_data.join("data").is_file());

    let cache_request = browser_request(
        "op-opera-cache-fixture",
        "Opera",
        "opera-stable",
        &profile,
        "cache",
        vec![
            cache.join("index").display().to_string(),
            cache_data.display().to_string(),
        ],
    );
    let (cache_response, cache_stderr) = run_worker(&cache_request, &vault, &local, &roaming);
    assert_eq!(
        cache_response["status"].as_str(),
        Some("completed"),
        "response: {cache_response}; stderr: {cache_stderr}"
    );
    assert!(cache.is_dir());
    assert!(!cache.join("index").exists());
    assert!(!cache_data.exists());
    assert_eq!(
        std::fs::read(profile.join("Bookmarks")).unwrap(),
        b"opera-bookmarks-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Login Data")).unwrap(),
        b"opera-logins-control"
    );
    assert_eq!(
        std::fs::read(profile.join("Network").join("Cookies")).unwrap(),
        b"opera-cookies-control"
    );
    assert_eq!(
        std::fs::read(local_profile.join("Code Cache").join("code")).unwrap(),
        b"opera-code-cache-control"
    );
}

#[test]
fn locked_firefox_database_fails_without_row_or_file_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("locked.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    write_firefox_places(&places);
    let before = std::fs::read(&places).unwrap();
    let connection = rusqlite::Connection::open(&places).unwrap();
    connection.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let request = browser_request(
        "op-firefox-locked-fixture",
        "Firefox",
        "locked.default",
        &profile,
        "history",
        vec![places.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(
        response["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("no rows mutated"),
        "response: {response}"
    );
    assert_eq!(std::fs::read(&places).unwrap(), before);
    connection.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        3
    );
}

#[test]
fn locked_firefox_favicons_database_rolls_back_without_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("locked-favicons.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    let favicons = profile.join("favicons.sqlite");
    write_firefox_places(&places);
    write_firefox_favicons(&favicons);
    let connection = rusqlite::Connection::open(&favicons).unwrap();
    connection.execute_batch("BEGIN EXCLUSIVE").unwrap();

    let request = browser_request(
        "op-firefox-locked-favicons-fixture",
        "Firefox",
        "locked-favicons.default",
        &profile,
        "history",
        vec![places.display().to_string(), favicons.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    connection.execute_batch("ROLLBACK").unwrap();
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        3
    );
    assert_eq!(count_rows(&places, "SELECT count(*) FROM moz_places"), 3);
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_pages_w_icons"),
        2
    );
    assert_eq!(
        count_rows(&favicons, "SELECT count(*) FROM moz_icons_to_pages"),
        2
    );
    assert_eq!(count_rows(&favicons, "SELECT count(*) FROM moz_icons"), 4);
}

#[test]
fn uncheckpointed_firefox_wal_is_reported_without_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("wal-sidecar.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    let favicons = profile.join("favicons.sqlite");
    write_firefox_places(&places);
    write_firefox_favicons(&favicons);
    std::fs::write(profile.join("places.sqlite-wal"), b"uncheckpointed-wal").unwrap();
    let places_before = std::fs::read(&places).unwrap();
    let favicons_before = std::fs::read(&favicons).unwrap();

    let request = browser_request(
        "op-firefox-wal-sidecar-fixture",
        "Firefox",
        "wal-sidecar.default",
        &profile,
        "history",
        vec![places.display().to_string(), favicons.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(
        response["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("uncheckpointed or ambiguous WAL sidecar"),
        "response: {response}"
    );
    assert_eq!(std::fs::read(&places).unwrap(), places_before);
    assert_eq!(std::fs::read(&favicons).unwrap(), favicons_before);
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        3
    );
}

#[test]
fn unsupported_firefox_schema_is_reported_without_mutation() {
    let (_temp, local, roaming, vault) = fixture_roots();
    let profile = roaming
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles")
        .join("unsupported.default");
    std::fs::create_dir_all(&profile).unwrap();
    let places = profile.join("places.sqlite");
    write_minimal_places_without_bookmarks_table(&places);
    let before = std::fs::read(&places).unwrap();

    let request = browser_request(
        "op-firefox-unsupported-fixture",
        "Firefox",
        "unsupported.default",
        &profile,
        "history",
        vec![places.display().to_string()],
    );
    let (response, stderr) = run_worker(&request, &vault, &local, &roaming);
    assert_eq!(
        response["status"].as_str(),
        Some("failed"),
        "response: {response}; stderr: {stderr}"
    );
    assert!(
        response["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("schema is unexpected"),
        "response: {response}"
    );
    assert_eq!(std::fs::read(&places).unwrap(), before);
    assert_eq!(
        count_rows(&places, "SELECT count(*) FROM moz_historyvisits"),
        1
    );
}
