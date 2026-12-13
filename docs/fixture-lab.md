# Disposable fixture lab

WC-04 provides a deterministic, synthetic Windows application lab in `crates/fixtures`. It is designed for resettable VMs and local test temporary directories. The generator writes only beneath an explicitly supplied lab root; it never changes the real Windows registry, uninstall registrations, startup configuration, or files outside that root.

## Coverage

The generated lab includes:

- machine-scope MSI-shaped media and installed files;
- per-user EXE-shaped media installed across synthetic `FixtureUserA` and `FixtureUserB` profile trees;
- a broken application whose uninstall registration points at a missing executable;
- a shared runtime with a reference-count style registry ground-truth record;
- two simultaneously installed side-by-side application versions;
- Unicode user data;
- protected negative controls and unrelated negative controls;
- synthetic registry ground truth with `<FixtureRoot>` placeholders rather than operator-specific absolute paths.

The `.msi` and `.exe` artifacts are deterministic installer-shaped fixture media, not vendor installers and not executable setup programs. Installed state is materialized directly so tests can exercise inventory, scan, backup, and cleanup behavior without running unknown setup code. If future tests need end-to-end installer execution, those installers must be built and run only inside a resettable disposable VM.

## Use

The existing `wcleaner-cli fixture create <root>` entry point materializes the full lab through the compatibility API. The fixture package also provides a focused helper binary:

```powershell
cargo run -p wcleaner-fixtures --bin wcleaner-fixture-lab -- create C:\wcleaner-fixture-lab
cargo run -p wcleaner-fixtures --bin wcleaner-fixture-lab -- reset C:\wcleaner-fixture-lab
cargo run -p wcleaner-fixtures --bin wcleaner-fixture-lab -- delta C:\reference-lab C:\candidate-lab C:\candidate-lab\delta.json
```

`create` requires an empty directory or an already marked fixture lab; it refuses a populated unmarked directory so pre-existing files cannot later be exposed to reset. `reset` first validates the marker in `wcleaner-fixture-lab.json`, rejects symlink/junction redirection before deleting anything, and refuses unmarked or broad roots. It deletes only the marked disposable lab root before recreating pristine state. Keep each lab in its own empty directory.

## Manifests, snapshots, and deltas

- `wcleaner-fixture-lab.json` is the schema-2 lab manifest: package identities, synthetic registry ground truth, file roles, and pristine snapshot.
- `fixture-manifest.json` is the schema-1 compatibility manifest used by the original fixture API. It retains the original absolute `path` and `sha256_like_digest` fields for existing readers and contains only the legacy file-fixture subset; new consumers should use the schema-2 lab manifest instead.
- `pristine-snapshot.json` contains sorted relative paths, sizes, and SHA-256 digests for payload files.
- Delta exports contain only relative paths, fixture roles, digests, and change counts. They intentionally omit absolute roots so exports do not disclose user profile paths or other personal machine data.
- `NegativeControls` and `SharedRuntime` changes are counted separately so tests fail loudly when protected or shared data is affected.

Lab metadata files are excluded from payload snapshots. Registry state is represented as data under `registry\ground-truth.json`; adapters may replay it into a disposable registry hive in a VM, but the generator itself does not perform registry mutation.

## Verification contract

The fixture tests verify that repeated generation is byte-for-byte deterministic, reset restores the pristine manifest after modification/deletion/addition, MSI/EXE/broken/shared-runtime/multi-user/Unicode/side-by-side cases are represented, schema-1 readers keep their original field shape, delta exports count protected and shared-runtime changes without counting a previous report, creation refuses populated unmarked directories, and reset refuses unmarked or redirected directories before deletion.
