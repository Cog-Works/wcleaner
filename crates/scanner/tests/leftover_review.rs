//! Exercise discovery through approval against a disposable tree and a read-only registry fixture.
use std::{
    fs,
    sync::{Arc, atomic::AtomicBool},
};
use wcleaner_core::{
    AccountScope, ApprovalError, CleanupTarget, Confidence, EvidenceKind, OwnershipEvidence,
    RegistryView, ReviewedSource, ScanIntensity, normalize_path,
};
use wcleaner_scanner::{
    FileScanRoot, RegistryProvider, RegistryScanRoot,
    review::{Review, ReviewOptions, Tree},
};

struct FixtureRegistry;

impl RegistryProvider for FixtureRegistry {
    fn subkeys(&self, _view: &RegistryView, path: &str) -> Result<Vec<String>, String> {
        match path {
            r"HKCU\Fixture" => Ok(vec!["Excluded".into()]),
            r"HKCU\Shared" | r"HKLM\Owned" => Ok(vec![]),
            _ => panic!("unexpected registry traversal: {path}"),
        }
    }

    fn values(&self, view: &RegistryView, path: &str) -> Result<Vec<(String, String)>, String> {
        match path {
            r"HKCU\Shared" => Ok(vec![
                ("Product".into(), "FixtureApp".into()),
                ("Unrelated".into(), "Other".into()),
            ]),
            r"HKLM\Owned" if *view == RegistryView::X86 => Err("fixture access denied".into()),
            _ => Ok(vec![]),
        }
    }
}

fn root(path: &str, view: RegistryView, shared_key: bool) -> RegistryScanRoot {
    RegistryScanRoot {
        key_path: path.into(),
        view,
        shared_key,
        evidence: vec![OwnershipEvidence {
            kind: EvidenceKind::ProductId,
            detail: "fixture registration".into(),
            confidence: Confidence::High,
        }],
        match_terms: vec!["FixtureApp".into()],
    }
}

fn review() -> Review {
    Review::new(ReviewOptions {
        scope: AccountScope::CurrentUser,
        intensity: ScanIntensity::Safe,
        exclusions: vec![r"HKCU\Fixture\Excluded".into()],
    })
}

#[test]
fn shared_values_and_leaf_keys_keep_view_identity_and_scope_changes_revoke_consent() {
    let mut review = review();
    review.scan(
        vec![],
        vec![
            root(r"HKCU\Shared", RegistryView::X64, true),
            root(r"HKCU\Fixture", RegistryView::X64, false),
            root(r"HKLM\Owned", RegistryView::X64, false),
            root(r"HKLM\Owned", RegistryView::X86, false),
        ],
        &FixtureRegistry,
        Arc::default(),
    );
    assert!(review.items(Tree::Registry).iter().all(|i| !i.selected()));
    assert!(review.notices().iter().any(|s| s.contains("access denied")));
    review.select(Tree::Registry, None, true);
    review.approve("fixture".into(), "fixture-user".into(), 100);
    let (plan, approval) = review.approved(101).unwrap();
    assert_eq!(
        plan.targets,
        vec![
            CleanupTarget::RegistryValue {
                key_path: r"hkcu\shared".into(),
                value_name: "Product".into(),
                view: RegistryView::X64,
            },
            CleanupTarget::RegistryKey {
                path: r"hklm\owned".into(),
                view: RegistryView::X64
            },
        ]
    );
    let mut changed = plan.clone();
    changed.account_scope = AccountScope::AllUsers;
    assert_eq!(
        approval.validate(&changed, "fixture-user", 101),
        Err(ApprovalError::WrongScope)
    );
    let mut options = review.options().clone();
    options.scope = AccountScope::AllUsers;
    review.reset(options);
    assert!(review.approved(101).is_none());
    assert!(review.items(Tree::Registry).is_empty());
    review.approve("fixture".into(), "fixture-user".into(), 102);
    assert!(review.approved(103).is_none());
}

#[test]
fn review_deselect_and_cancel_preserve_owned_excluded_and_unrelated_files() {
    // Relative roots keep Unix fixture paths out of Windows redirected-path policy.
    let dir = tempfile::tempdir_in(".").unwrap();
    let folder = std::path::PathBuf::from(dir.path().file_name().unwrap());
    let owned = folder.join("owned");
    fs::create_dir(&owned).unwrap();
    let keep = owned.join("keep.txt");
    let selected = owned.join("selected.txt");
    let unrelated = folder.join("unrelated.txt");
    for path in [&keep, &unrelated] {
        fs::write(path, b"intact").unwrap();
    }

    fs::hard_link(&keep, &selected).unwrap();
    let mut review = review();
    let mut options = review.options().clone();
    options.exclusions.push(keep.display().to_string());
    review.reset(options);
    let roots = vec![FileScanRoot::owned_install_path(&owned, "fixture")];
    review.scan(
        roots.clone(),
        vec![root(r"HKCU\Shared", RegistryView::X64, true)],
        &FixtureRegistry,
        Arc::default(),
    );
    assert_eq!(review.items(Tree::Registry).len(), 1);
    let index = review
        .items(Tree::Files)
        .iter()
        .position(|i| i.name == "selected.txt")
        .unwrap();
    // Both names have a logical size even when the excluded link retains the data.
    assert!(
        review
            .items(Tree::Files)
            .iter()
            .filter(|item| item.name.ends_with(".txt"))
            .all(|item| item.logical_bytes == 6)
    );
    review.select(Tree::Files, None, true);
    review.approve("files".into(), "fixture-user".into(), 100);
    assert_eq!(
        review.approved(101).unwrap().0.targets,
        vec![CleanupTarget::File {
            path: normalize_path(&selected.to_string_lossy()),
        }]
    );
    assert!(review.approved(1000).is_none());
    review.select(Tree::Files, Some(index), false);
    assert!(review.approved(102).is_none());
    assert!(review.items(Tree::Files).iter().all(|i| !i.selected()));
    review.select(Tree::Files, Some(index), true);
    review.approve("again".into(), "fixture-user".into(), 103);
    assert!(review.approved(104).is_some());
    review.select(Tree::Registry, None, true);
    assert!(review.approved(104).is_none());
    review.approve("both".into(), "fixture-user".into(), 105);
    assert_eq!(review.approved(106).unwrap().0.targets.len(), 2);
    review.cancel();
    assert!(review.approved(107).is_none());
    assert!(review.items(Tree::Registry).is_empty());
    review.scan(
        roots,
        vec![],
        &FixtureRegistry,
        Arc::new(AtomicBool::new(true)),
    );
    assert!(review.items(Tree::Files).is_empty());
    assert!(review.notices().iter().any(|s| s.contains("cancelled")));
    for path in [&keep, &selected, &unrelated] {
        assert_eq!(fs::read(path).unwrap(), b"intact");
    }
}

#[test]
fn publisher_substring_in_shared_startup_value_cannot_authorize_another_product() {
    let mut shared = root(r"HKCU\Shared", RegistryView::X64, true);
    shared.match_terms = vec!["Other".into()];
    shared.evidence = vec![OwnershipEvidence {
        kind: EvidenceKind::SharedOwnership,
        detail: "shared startup key".into(),
        confidence: Confidence::Medium,
    }];
    for intensity in [ScanIntensity::Moderate, ScanIntensity::Advanced] {
        let mut review = Review::new(ReviewOptions {
            scope: AccountScope::CurrentUser,
            intensity,
            exclusions: vec![],
        });
        review.scan(
            vec![],
            vec![shared.clone()],
            &FixtureRegistry,
            Arc::default(),
        );
        assert_eq!(review.items(Tree::Registry)[0].name, "Unrelated");
        review.select(Tree::Registry, None, true);
        review.select(Tree::Registry, Some(0), true);
        review.approve("startup".into(), "fixture-user".into(), 100);
        assert!(review.approved(101).is_none());
    }
}

/// `App` has the subkey `Window`, which has the subkey `Pane`.
struct NestedKeys;

impl RegistryProvider for NestedKeys {
    fn subkeys(&self, _: &RegistryView, path: &str) -> Result<Vec<String>, String> {
        Ok(match path.rsplit('\\').next() {
            Some("App") => vec!["Window".into()],
            Some("Window") => vec!["Pane".into()],
            _ => vec![],
        })
    }

    fn values(&self, _: &RegistryView, _: &str) -> Result<Vec<(String, String)>, String> {
        Ok(vec![("Setting".into(), "1".into())])
    }
}

#[test]
fn keys_with_subkeys_can_go_after_an_uninstall_and_follow_their_subkeys() {
    let app = r"HKCU\Software\App";
    let scan = |uninstalled: bool| {
        let mut review = review();
        review.scan(
            vec![],
            vec![root(app, RegistryView::X64, false)],
            &NestedKeys,
            Arc::default(),
        );
        if uninstalled {
            review.set_uninstalled_roots(vec![app.into()]);
        }
        review.capture_identities("owner", |target| {
            let CleanupTarget::RegistryKey { path, view } = target else {
                panic!("{target:?}")
            };
            Ok(ReviewedSource::RegistryKey {
                path: path.clone(),
                view: view.clone(),
                sha256: "0".repeat(64),
            })
        });
        review.select(Tree::Registry, None, true);
        review.approve("keys".into(), "fixture-user".into(), 100);
        let (plan, _) = review.approved(101).unwrap();
        plan.targets
            .iter()
            .map(|target| match target {
                CleanupTarget::ReviewedLeftover {
                    source: ReviewedSource::RegistryKey { path, .. },
                    ..
                } => path.clone(),
                other => panic!("{other:?}"),
            })
            .collect::<Vec<_>>()
    };
    let pane = r"hkcu\software\app\window\pane";
    assert_eq!(
        scan(true),
        [pane, r"hkcu\software\app\window", r"hkcu\software\app"]
    );
    // An installed program still uses the keys above.
    assert_eq!(scan(false), [pane]);
}
