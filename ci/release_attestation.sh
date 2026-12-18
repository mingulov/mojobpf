#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
set -euo pipefail
readonly repo=mingulov/mojobpf
readonly api="repos/$repo"
readonly qual_ref=refs/heads/release/qualification
readonly qual_workflow=.github/workflows/release-qualification.yml
readonly release_workflow=.github/workflows/release.yml
readonly publish_env=mojobpf-release-production
readonly ownersigners=f3d8f50ad805a04b92870152be983be3e84e8d6dd77ca91d046f58dbf307be0e
readonly cli_version=2.108.0
readonly cli_archive_sha256=09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e
readonly cli_archive_bytes=15257291

fail() { printf '%s\n' "release refused: $1" >&2; exit 2; }
check_sha() { [[ $1 =~ ^[0-9a-f]{40}$ ]] || fail "expected exact commit/tag object"; }
check_id() { [[ $1 =~ ^[1-9][0-9]{0,17}$ ]] || fail "expected numeric Actions identity"; }

release_context() {
  [[ $GITHUB_REPOSITORY == "$repo" && $GITHUB_EVENT_NAME == "${1:-push}" &&
     $GITHUB_ACTOR == mingulov && $GITHUB_TRIGGERING_ACTOR == mingulov ]] ||
    fail "expected authorized first-party owner tag event"
  [[ $GITHUB_REF =~ ^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
    fail "expected stable signed release tag"
  version=${GITHUB_REF#refs/tags/v}
  tag=${GITHUB_REF#refs/tags/}
  check_sha "$REVIEWED_COMMIT"
}

release_identity() {
  release_context "${1:-push}"
  printf '%s  docs/allowed_signers\n' "$ownersigners" | sha256sum --strict --check - >/dev/null
  tag_oid=$(git rev-parse --verify "$GITHUB_REF^{tag}")
  commit=$(git rev-parse --verify "$GITHUB_REF^{commit}")
  event_commit=$(git rev-parse --verify "$GITHUB_SHA^{commit}")
  check_sha "$tag_oid"
  check_sha "$commit"
  [[ $commit == "$event_commit" && $commit == "$REVIEWED_COMMIT" &&
     $commit == "$(git rev-parse --verify HEAD)" ]] || fail "tag, event, reviewed checkout differ"
  git -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=docs/allowed_signers verify-tag "$tag_oid"
  remote_tag_lease "$tag_oid"
  default_branch_lease
}

default_branch_lease() {
  local head
  head=$(git ls-remote --exit-code --symref https://github.com/mingulov/mojobpf.git HEAD)
  [[ $head == 'ref: refs/heads/main'$'\tHEAD\n'"$commit"$'\tHEAD' ]] ||
    fail "the release commit must still be the exact live default-branch tip"
}

remote_tag_lease() {
  local live
  live=$(git ls-remote --exit-code --refs https://github.com/mingulov/mojobpf.git "$GITHUB_REF")
  [[ $live == "$1"$'\t'"$GITHUB_REF" ]] || fail "remote annotated tag does not match reviewed object"
}

bootstrap_cli() {
  [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || fail "expected Linux amd64"
  local folder stem archive
  folder=$(mktemp -d "$RUNNER_TEMP/mojobpf-release-gh.XXXXXXXX")
  stem=gh_${cli_version}_linux_amd64
  archive="$folder/$stem.tar.gz"
  curl --silent --show-error --fail --location --proto '=https' --proto-redir '=https' \
    --max-time 120 --max-filesize "$cli_archive_bytes" --output "$archive" \
    "https://github.com/cli/cli/releases/download/v$cli_version/$stem.tar.gz"
  [[ $(wc -c <"$archive") -eq $cli_archive_bytes ]] || fail "pinned CLI archive size mismatch"
  printf '%s  %s\n' "$cli_archive_sha256" "$archive" | sha256sum --strict --check - >/dev/null
  mkdir -m 0700 "$folder/bin"
  tar -xzOf "$archive" "$stem/bin/gh" >"$folder/bin/gh"
  chmod 0500 "$folder/bin/gh"
  "$folder/bin/gh" --version
  printf '%s\n' "$folder/bin" >> "$GITHUB_PATH"
}

github_api() {
  timeout 90s gh api --hostname github.com -H 'X-GitHub-Api-Version: 2026-03-10' "$@"
}

fetch_artifact() {
  local id="$1" folder="$2"
  check_id "$id"
  (ulimit -f 8192; github_api "$api/actions/artifacts/$id" >"$folder/artifact.json")
  (ulimit -f 49152; github_api "$api/actions/artifacts/$id/zip" >"$folder/artifact.zip")
}

verify_attested_file() {
  local file="$1" workflow="$2" ref="$3" commit="$4" run="$5" attempt="$6" expected verified
  check_sha "$commit"
  check_id "$run"
  check_id "$attempt"
  expected="https://github.com/$repo/actions/runs/$run/attempts/$attempt"
  # The run URI comes from the verified OIDC certificate, not a mutable
  # summary, attachment caption, or caller-generated provenance predicate.
  verified=$(timeout 90s gh attestation verify "$file" \
    --repo "$repo" \
    --signer-workflow "$repo/$workflow" \
    --signer-digest "$commit" \
    --source-ref "$ref" --source-digest "$commit" \
    --deny-self-hosted-runners --predicate-type 'https://slsa.dev/provenance/v1' \
    --format json \
    --jq "any(.[]; .verificationResult.signature.certificate.runInvocationURI == \"$expected\")")
  [[ $verified == true ]] || fail "no valid attestation from the selected Actions run and attempt"
}

beta_candidate() {
  local folder="$1"
  (ulimit -f 8192; github_api "$api/actions/runs?head_sha=$commit&per_page=100" >"$folder/runs.json")
  python3 ci/release_attestation.py beta-scope "$folder/tag-message" "$commit" \
    "$folder/runs.json" "$version" "docs/release-notes-$version.md"
}

read_release_scope() {
  local folder="$1"
  # Read the message from the same immutable tag object that verify-tag checked.
  git cat-file tag "$tag_oid" | sed '1,/^$/d' >"$folder/tag-message"
  if grep -q '^Beta-Host-Lanes-v1:' "$folder/tag-message"; then
    grep -q '^Qualification-v1:' "$folder/tag-message" &&
      fail "tag selects both a beta and a qualification"
    release_scope=beta
  else
    grep -q '^Qualification-v1:' "$folder/tag-message" || fail "tag has no release selector"
    release_scope=qualified
  fi
}

qualified_candidate() {
  local folder="$1" selection run attempt artifact digest profile protected_head
  read_release_scope "$folder"
  if [[ $release_scope == beta ]]; then
    beta_candidate "$folder"
    return
  fi
  selection=$(python3 ci/release_attestation.py pointer "$folder/tag-message")
  read -r run attempt artifact digest profile <<< "$selection"
  check_id "$run"
  check_id "$attempt"
  (ulimit -f 8192; github_api "$api/actions/runs/$run" >"$folder/run.json")
  fetch_artifact "$artifact" "$folder"
  python3 ci/release_attestation.py qualification-envelope \
    "$commit" "$folder/tag-message" "$folder/run.json" "$folder/artifact.json" \
    "$folder/artifact.zip" "$folder/qualification"
  verify_attested_file "$folder/qualification/qualification.json" "$qual_workflow" "$qual_ref" \
    "$commit" "$run" "$attempt"
  python3 ci/release_attestation.py qualification-files \
    "$commit" "$folder/tag-message" "$folder/qualification"
  protected_head=$(github_api "$api/branches/release%2Fqualification" \
    --jq 'select(.protected == true) | .commit.sha')
  [[ $protected_head == "$commit" ]] || fail "qualified source is not the protected qualification ref"
}

admit() {
  release_identity
  local folder
  folder=$(mktemp -d "$RUNNER_TEMP/mojobpf-release-admit.XXXXXXXX")
  trap "rm -rf -- $(printf '%q' "$folder")" EXIT
  qualified_candidate "$folder"
  remote_tag_lease "$tag_oid"
  printf 'version=%s\ncommit=%s\ntag_oid=%s\n' "$version" "$commit" "$tag_oid" >> "$GITHUB_OUTPUT"
  if [[ $release_scope == beta ]]; then
    printf '%s\n' 'Beta accepted: green first-party main host lanes at this commit; guest claims out of scope.'
  else
    printf '%s\n' 'Qualification accepted: exact canonical host lanes, 140 KVM cells, separate guest quickstart.'
  fi
}

draft_assets() {
  release_identity
  [[ $commit == "$ADMITTED_COMMIT" && $tag_oid == "$ADMITTED_TAG_OID" ]] ||
    fail "promotion checkout no longer matches admission"
  local folder raw_assets path existing digest created
  local -a assets
  check_id "$RELEASE_ARTIFACT_ID"
  [[ $RELEASE_ARTIFACT_DIGEST =~ ^(sha256:)?[0-9a-f]{64}$ ]] || fail "malformed transfer digest"
  digest=${RELEASE_ARTIFACT_DIGEST#sha256:}
  folder=$(mktemp -d "$RUNNER_TEMP/mojobpf-release-promote.XXXXXXXX")
  trap "rm -rf -- $(printf '%q' "$folder")" EXIT
  fetch_artifact "$RELEASE_ARTIFACT_ID" "$folder"
  python3 ci/release_attestation.py release-transfer "$commit" "$version" \
    "$RELEASE_ARTIFACT_ID" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$digest" \
    "$folder/artifact.json" "$folder/artifact.zip" "$folder/assets"
  raw_assets=$(python3 ci/release_attestation.py assets "$version" "$folder/assets")
  mapfile -t assets <<< "$raw_assets"
  for path in "${assets[@]}"; do
    verify_attested_file "$path" "$release_workflow" "$GITHUB_REF" "$commit" \
      "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
  done
  # gh release create --draft does not check for a pre-existing draft.
  # An API error is not evidence of absence; require a successful listing.
  existing=$(github_api "$api/releases?per_page=100" --paginate \
    --jq ".[] | select(.tag_name == \"$tag\") | .id")
  [[ -z $existing ]] || fail "there is already a release or draft for this tag; no overwrite"
  remote_tag_lease "$tag_oid"
  default_branch_lease
  # Explicit caller-supplied file list came solely from checked_assets.
  # A beta tag marks the GitHub release as a pre-release. The beta
  # consumes the version tag, so a later stable release takes a new
  # version; tags are never moved.
  read_release_scope "$folder"
  if [[ $release_scope == beta ]]; then
    gh release create "$tag" "${assets[@]}" --repo "$repo" --verify-tag --draft --prerelease \
      --target "$commit" --title "MojoBPF $tag Beta" --notes-file "docs/release-notes-$version.md"
  else
    gh release create "$tag" "${assets[@]}" --repo "$repo" --verify-tag --draft \
      --target "$commit" --title "MojoBPF $tag" --notes-file "docs/release-notes-$version.md"
  fi
  created=$(github_api "$api/releases?per_page=100" --paginate \
    --jq ".[] | select(.tag_name == \"$tag\" and .draft == true) | .id")
  check_id "$created"
  (ulimit -f 8192; github_api "$api/releases/$created" >"$folder/draft.json")
  python3 ci/release_attestation.py draft-record "$version" "$folder/assets" "$folder/draft.json" "$release_scope"
  remote_tag_lease "$tag_oid"
  if [[ -n ${GITHUB_STEP_SUMMARY:-} ]]; then
    {
      printf '## Verified release draft\n\n'
      printf 'Draft ID: `%s`\n\nBuild run: `%s`, attempt `%s`\n\n' \
        "$created" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
      printf 'SHA256SUMS digest: `%s`\n' "$(sha256sum "$folder/assets/SHA256SUMS" | cut -d' ' -f1)"
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}

publish_policy() {
  local folder="$1" base="$api/environments/$publish_env"
  (ulimit -f 8192; github_api "$base" >"$folder/environment.json")
  (ulimit -f 8192; github_api "$base/deployment-branch-policies?per_page=100" >"$folder/ref-policy.json")
  python3 ci/release_attestation.py publish-policy \
    "$folder/environment.json" "$folder/ref-policy.json" "$tag"
}

draft_snapshot() {
  local folder="$1" out="$2" only
  only=$(github_api "$api/releases?per_page=100" --paginate \
    --jq ".[] | select(.tag_name == \"$tag\") | .id")
  [[ $only == "$PUBLISH_DRAFT_ID" ]] || fail "tag does not have only the approved draft"
  (ulimit -f 8192; github_api "$api/releases/$PUBLISH_DRAFT_ID" >"$folder/release.json")
  python3 ci/release_attestation.py publish-snapshot "$folder/release.json" \
    "$PUBLISH_DRAFT_ID" "$version" "$release_scope" >"$out"
}

verify_transferred_build() {
  local folder="$1" selected id digest raw_assets file
  local -a assets
  mkdir -m 0700 "$folder"
  selected=$(github_api "$api/actions/runs/$PUBLISH_BUILD_RUN/artifacts?name=release-assets-$PUBLISH_BUILD_RUN-$PUBLISH_BUILD_ATTEMPT" \
    --jq '.artifacts[] | select(.expired == false) | "\(.id) \(.digest)"')
  [[ $selected =~ ^([1-9][0-9]{0,17})[[:blank:]]sha256:([0-9a-f]{64})$ ]] ||
    fail "selected draft-build attempt does not have one eligible transfer"
  id=${BASH_REMATCH[1]}
  digest=${BASH_REMATCH[2]}
  transfer_binding="$id:$digest"
  fetch_artifact "$id" "$folder"
  python3 ci/release_attestation.py release-transfer "$commit" "$version" \
    "$id" "$PUBLISH_BUILD_RUN" "$PUBLISH_BUILD_ATTEMPT" "$digest" "$folder/artifact.json" \
    "$folder/artifact.zip" "$folder/assets"
  raw_assets=$(python3 ci/release_attestation.py assets "$version" "$folder/assets")
  mapfile -t assets <<< "$raw_assets"
  for file in "${assets[@]}"; do
    verify_attested_file "$file" "$release_workflow" "$GITHUB_REF" "$commit" \
      "$PUBLISH_BUILD_RUN" "$PUBLISH_BUILD_ATTEMPT"
  done
  printf '%s  %s\n' "$PUBLISH_MANIFEST_SHA256" "$folder/assets/SHA256SUMS" | sha256sum --strict --check - >/dev/null
}

publish_draft() {
  local mode="$1" folder environment_id file asset_id size sha
  release_identity workflow_dispatch
  [[ ${PUBLISH_OPT_IN:-false} == true ]] || fail "publication not explicitly enabled"
  [[ $GITHUB_RUN_ATTEMPT == 1 ]] || fail "publication reruns are not authorized"
  check_id "$GITHUB_RUN_ID"
  check_id "$PUBLISH_DRAFT_ID"
  check_id "$PUBLISH_BUILD_RUN"
  check_id "$PUBLISH_BUILD_ATTEMPT"
  [[ $PUBLISH_MANIFEST_SHA256 =~ ^[0-9a-f]{64}$ ]] || fail "expected reviewed SHA256SUMS digest"
  folder=$(mktemp -d "$RUNNER_TEMP/mojobpf-release-publish.XXXXXXXX")
  trap "rm -rf -- $(printf '%q' "$folder")" EXIT
  environment_id=$(publish_policy "$folder")
  if [[ $mode == publish ]]; then
    [[ $PUBLISH_IMMUTABILITY_REVIEWED == true ]] || fail "owner has not confirmed immutable releases"
    [[ $environment_id == "$PREFLIGHT_ENVIRONMENT" ]] || fail "review environment changed"
    (ulimit -f 8192; github_api "$api/actions/runs/$GITHUB_RUN_ID/approvals" >"$folder/approval.json")
    python3 ci/release_attestation.py publish-approval "$folder/approval.json" "$environment_id"
  fi
  qualified_candidate "$folder"
  (ulimit -f 8192; github_api "$api/actions/runs/$PUBLISH_BUILD_RUN" >"$folder/build.json")
  python3 ci/release_attestation.py publish-draft-run "$folder/build.json" \
    "$PUBLISH_BUILD_RUN" "$PUBLISH_BUILD_ATTEMPT" "$commit" "$tag"
  verify_transferred_build "$folder/transfer"
  if [[ $mode == preflight ]]; then
    # GitHub does not guarantee draft visibility to a read-only token.
    # Verify the exact Actions artifact instead; never grant extra rights
    # to fetch unpublished drafts before actual environment approval.
    printf 'environment_id=%s\ntransfer=%s\n' "$environment_id" "$transfer_binding" >> "$GITHUB_OUTPUT"
    exit 0
  fi
  [[ $transfer_binding == "$PREFLIGHT_TRANSFER" ]] || fail "the immutable build artifact changed"
  draft_snapshot "$folder" "$folder/assets-pre"
  mkdir -m 0700 "$folder/assets"
  while read -r file asset_id size sha; do
    check_id "$asset_id"
    (ulimit -f 49152; github_api -H 'Accept: application/octet-stream' \
      "$api/releases/assets/$asset_id" >"$folder/assets/$file")
    [[ $(wc -c <"$folder/assets/$file") -eq $size ]] || fail "draft download size mismatch"
    printf '%s  %s\n' "${sha#sha256:}" "$folder/assets/$file" | sha256sum --strict --check - >/dev/null
    cmp -s "$folder/transfer/assets/$file" "$folder/assets/$file" ||
      fail "draft asset does not match the exact attested build bytes"
  done <"$folder/assets-pre"
  draft_snapshot "$folder" "$folder/assets-current"
  cmp -s "$folder/assets-pre" "$folder/assets-current" || fail "draft changed during verification"
  [[ $(publish_policy "$folder") == "$environment_id" ]] || fail "review environment changed"
  remote_tag_lease "$tag_oid"
  default_branch_lease

  # No file, note, tag, or target fields are changed. A rerun cannot overwrite
  # the now-published release. No retry if the API outcome is ambiguous.
  (ulimit -f 8192; github_api --method PATCH "$api/releases/$PUBLISH_DRAFT_ID" \
    -F draft=false >"$folder/published.json")
  python3 ci/release_attestation.py publish-snapshot "$folder/published.json" \
    "$PUBLISH_DRAFT_ID" "$version" "$release_scope" --published >"$folder/assets-published"
  cmp -s "$folder/assets-pre" "$folder/assets-published" || fail "published assets do not match verified draft"
  remote_tag_lease "$tag_oid"
}

case "${1:-}" in
  bootstrap) bootstrap_cli ;;
  admit) admit ;;
  draft) draft_assets ;;
  preflight) publish_draft preflight ;;
  publish) publish_draft publish ;;
  *) fail "expected bootstrap, admit, draft, preflight or publish" ;;
esac
