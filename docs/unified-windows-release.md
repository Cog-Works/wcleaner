# Shared release tag for WCleaner
A release uses workspace SemVer for the Setup EXE and the same four-part
MSIX version ending in zero. Next proposed release: v1.2.3 / MSIX 1.2.3.0.
Leave 1.2.2.0 and its existing Store submission alone. The tag must be a
new lightweight tag on the exact reviewed and tested protected main tip,
and both build workflows run on its push after rechecking protected main. If needed, explicitly
dispatch either workflow from protected main with that same tag.
Protect v* tag creation/updates and retain immutable original release bytes.
A tag alone never triggers publication or certification.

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
