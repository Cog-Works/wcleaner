# Shared release tag for WCleaner
Merging releases nothing. Someone starts `Release WCleaner` in GitHub Actions on
main once the newest commit has passed ci. That run reserves the next patch at
or above the workspace's version in its major/minor lane.
For example, v1.2.3 maps to Cargo and Setup 1.2.3 and Store MSIX 1.2.3.0.
The allocator queues serially and never creates a second tag for a commit.
Only the current protected main tip participates. If a newer commit lands
first, the release run may be superseded; a tag is never moved.

Package builds stamp the exact tag into Cargo.toml and Cargo.lock in their
ephemeral checkouts. The Setup uses this version for WiX; the MSIX manifest
uses the same version plus a fourth component of 0. Receipts record the
original Git SHA and release tag. Main never receives version-bump commits.

The CI-created tag explicitly dispatches both artifact builds from main with
certification off. An existing exact tag on a second release run is a no-op, avoiding
duplicate builds. After a partial dispatch, run only the missing packaging
workflow from main with the existing tag (for Store also supply the exact
source SHA and leave certify off). If main has already moved, the next green
tip needs its own release run and version. Normal externally pushed tags still trigger
both artifact builds, subject to the same source checks. Protect v* tags
against manual changes and retain the original release bytes. The Setup build
is published as an unsigned GitHub pre-release. Nothing is submitted to Partner Center.

For Store updates, complete and publish the first submission manually, and
verify the account can associate an Entra application. Configure GitHub
environment windows-store with required reviewers and selected branch main only,
and no tags; prevent self-review and bypass when possible. Use an isolated Entra
service principal with the supported Partner Center Manager role; its access
is meaningful and must be approved. Scope these variables to the environment:
STORE_TENANT_ID, STORE_CLIENT_ID, STORE_PUBLISHED_SUBMISSION_ID (exact approved
published submission ID). Set STORE_CLIENT_SECRET only as an environment
secret. Do not use a personal login or put secrets in repository-wide settings.
Do not enable certification if account capability or review rules are missing.

Only opt into certify after validating the release and prior submission.
Approval starts the separate update job: no pending submission, one prior x64
package, reviewed listing preserved, one newer package, explicit Manual
publish mode before commit. Check status and select Publish now yourself
after successful certification. A failure may leave a legitimate API-created
draft: don't edit it in Partner Center, delete it automatically, or retry
blindly. Inspect the ID/status and use supported API recovery or contact
support. The [Microsoft MSIX API](https://learn.microsoft.com/windows/uwp/monetize/manage-app-submissions)
requires a last published submission and a short-lived Entra token.

Setup remains an unsigned preview until a trusted Authenticode provider and
signed-VM qualification are configured. The same tag is not authorization to
publish unsigned software or a substitute for Windows runtime tests. Use
the signed Setup's exact bytes on a reviewed GitHub Release under that
existing tag; never overwrite published assets.
