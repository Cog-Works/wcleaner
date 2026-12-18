#!/usr/bin/env bash
# This is the only standalone publication entry point. Never run it from PR or tag-push builds.
set -euo pipefail
repository=suryavamsi6/wcleaner
[[ "$GITHUB_REPOSITORY" == "$repository" && "$GITHUB_EVENT_NAME" == workflow_dispatch &&
   "$GITHUB_REF" == refs/heads/main && "$GITHUB_REF_PROTECTED" == true && "$PUBLIC_PREVIEW" == true &&
   "$APPROVED_SHA" =~ ^[0-9a-f]{40}$ && "$APPROVED_SHA" == "$GITHUB_SHA" &&
   "$RELEASE_TAG" =~ ^v[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})$ &&
   "$ARTIFACT_ID" =~ ^[1-9][0-9]*$ && "$ARTIFACT_DIGEST" =~ ^(sha256:)?[0-9a-f]{64}$ ]]
[[ -n "$GH_TOKEN" ]]

check_source() {
  python3 -B scripts/release/check_release_tag.py
  gh api --hostname github.com "repos/$repository/branches/main" |
    jq -e --arg sha "$APPROVED_SHA" '.name == "main" and .protected == true and .commit.sha == $sha' >/dev/null
  gh api --hostname github.com "repos/$repository/git/ref/tags/$RELEASE_TAG" |
    jq -e --arg sha "$APPROVED_SHA" '.object.type == "commit" and .object.sha == $sha' >/dev/null
}

check_source
work=$(mktemp -d "$RUNNER_TEMP/wcleaner-preview.XXXXXXXX")
endpoint="repos/$repository/actions/artifacts/$ARTIFACT_ID"
gh api --hostname github.com "$endpoint" > "$work/artifact.json"
python3 -B scripts/release/verify_setup_preview.py "$work/artifact.json"
gh api --hostname github.com "$endpoint/zip" > "$work/artifact.zip"
python3 -B scripts/release/verify_setup_preview.py "$work/artifact.json" "$work/artifact.zip" "$work/assets"

# A failed auth/list operation must not look like a missing release. Include drafts in the check.
gh api --hostname github.com --paginate "repos/$repository/releases?per_page=100" --jq '.[].tag_name' > "$work/release-tags"
if grep -Fxq -- "$RELEASE_TAG" "$work/release-tags"; then
  echo "A release or draft already exists for $RELEASE_TAG; leaving it untouched."
  exit 0
fi
check_source

asset="WCleaner-${RELEASE_TAG#v}-Setup-x64-UNSIGNED.exe"
notes="$work/NOTES.md"
cat > "$notes" <<NOTES
Unsigned Windows x64 standalone Setup pre-release for testing. Not a production release, Store package, or update-channel release. Windows may warn that the publisher is unknown. Verify the Setup SHA-256 against SHA256SUMS.txt before testing in a disposable environment.

Source commit: \`$APPROVED_SHA\`
Build: https://github.com/$repository/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT
NOTES
# gh stages the three assets on a new draft before publishing. Never reuse a draft, overwrite
# an asset, create a missing tag, change Latest, or touch an existing release.
gh release create "$RELEASE_TAG" --repo "github.com/$repository" --verify-tag --prerelease --latest=false \
  --title "WCleaner $RELEASE_TAG (unsigned standalone pre-release)" --notes-file "$notes" \
  "$work/assets/$asset" "$work/assets/SHA256SUMS.txt" "$work/assets/BUILD.json"
