# Actual WCleaner MSIX packaging candidate

This builds the desktop, CLI and worker directly from the reviewed main
commit, not a dummy app or an installer inside an MSIX. The test artifact
uses the exact Store package identity. It is not signed, certified, tested
on Windows, or ready for submission. Never run it on a user's machine.

Application SemVer 0.2.0 and Store identity version 1.2.0.0 are independent.
Bump the Store version explicitly in each candidate change; use a positive
major and reserved last component zero. Record both versions and the exact
product commit in BUILD.json. Changes to main require a new reviewed pin;
do not edit or replace an existing published package.

MakeAppx and archive checks do not prove that elevation or install/update
works. The package requests allowElevation because the real worker uses
UAC; Microsoft must review this restricted capability. Test the exact
layout, UAC, real registry and filesystem behavior, non-admin behavior,
backup/rollback, and Store-managed updates on disposable VMs before any
submission. No virtualization bypass is attempted; no self-update behavior
is represented as supported in the package. The small embedded image is lab
branding only, not final Store artwork.
