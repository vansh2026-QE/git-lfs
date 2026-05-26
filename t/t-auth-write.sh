#!/usr/bin/env bash

. "$(dirname "$0")/testlib.sh"

# policy_file_for returns the per-repo auth-policy file path the test
# gitserver consults on every batch request. Scoping the file by reponame
# (rather than sharing one global JSON keyed by reponame) is what isolates
# parallel test workers from each other under `prove -j9`.
policy_file_for() {
  printf '%s/auth-policy-%s.json' "$REMOTEDIR" "$1"
}

# write_auth_policy writes a per-repo policy. Args:
#   $1: reponame, $2: JSON for the user->op->[patterns] mapping
write_auth_policy() {
  local reponame="$1"
  local body="$2"
  mkdir -p "$REMOTEDIR"
  printf '%s\n' "$body" > "$(policy_file_for "$reponame")"
}

# clear_auth_policy removes only the policy file for the given repo, leaving
# any other concurrently-running test's policy untouched.
clear_auth_policy() {
  local reponame="$1"
  rm -f "$(policy_file_for "$reponame")"
}

begin_test "auth-write: denied upload aborts push"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-write-deny"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  # No policy in effect while we set up. The test gitserver's policy hook
  # is dormant unless the policy file exists.
  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p secret
  printf 'super secret push' > secret/no.bin

  secret_oid=$(calc_oid 'super secret push')

  git add .gitattributes secret
  git commit -m "add secret file"

  # Apply policy: "user" may upload "public/**" only. Anything outside
  # that prefix (e.g. "secret/no.bin") must be denied with a per-object
  # 403 in the batch upload response.
  #
  # Grant download:["**"] so the post-push refute_server_object helper
  # (which issues a download batch with no name) is not itself blocked
  # by policy. matchPolicyPattern shortcircuits "**" to true for any
  # name, including the empty name those helpers send.
  write_auth_policy "$reponame" '{
    "user": {
      "download": ["**"],
      "upload":   ["public/**"]
    }
  }'

  # git push must exit non-zero when the LFS server denies an object in
  # the batch upload response. Capture the failure explicitly so set -e
  # does not abort the test on the expected non-zero status.
  set +e
  git push origin main >push.log 2>&1
  status=$?
  set -e

  cat push.log

  [ "$status" -ne 0 ]

  # The user-visible error must name the denied path (not just the
  # OID), so policy denials are actionable without a manual OID->path
  # lookup. tq/transfer_queue.go echoes Transfer.Name back into the
  # wrapped error on the upload direction; the server includes it in
  # the per-object error response.
  grep -F "secret/no.bin" push.log

  # And the denied object must NOT be present on the server: the batch
  # response carried a 403 in the per-object error block, so no upload
  # action was minted and no bytes were ever transferred.
  refute_server_object "$reponame" "$secret_oid"
)
end_test

begin_test "auth-write: allowed paths upload normally under policy"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-write-allow"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p public
  printf 'public alpha push' > public/a.bin
  printf 'public beta push'  > public/b.bin

  a_oid=$(calc_oid 'public alpha push')
  b_oid=$(calc_oid 'public beta push')

  git add .gitattributes public
  git commit -m "add allowed files"

  # Apply policy: "user" may upload all of public/**. The push must
  # succeed end-to-end and both objects must land on the server. This
  # guards against the path-in-error-wrapping change accidentally
  # turning successful upload responses into errors.
  write_auth_policy "$reponame" '{
    "user": {
      "download": ["**"],
      "upload":   ["public/**"]
    }
  }'

  git push origin main

  assert_server_object "$reponame" "$a_oid"
  assert_server_object "$reponame" "$b_oid"
)
end_test

begin_test "auth-write: mixed allow/deny in same batch aborts the ref push"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-write-mixed"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p public secret
  printf 'public ok bytes'   > public/ok.bin
  printf 'secret deny bytes' > secret/no.bin

  ok_oid=$(calc_oid 'public ok bytes')
  no_oid=$(calc_oid 'secret deny bytes')

  git add .gitattributes public secret
  git commit -m "add public and secret files in one commit"
  local_sha=$(git rev-parse HEAD)

  # Apply policy: "user" may upload public/** only. The single commit
  # contains one allowed and one denied LFS object in the same batch
  # request.
  write_auth_policy "$reponame" '{
    "user": {
      "download": ["**"],
      "upload":   ["public/**"]
    }
  }'

  set +e
  git push origin main >push.log 2>&1
  status=$?
  set -e

  cat push.log

  # 1. The push must exit non-zero so callers / CI / pre-push hooks see
  #    a clean failure signal.
  [ "$status" -ne 0 ]

  # 2. The error output names the denied path (the wrapping change in
  #    tq/transfer_queue.go for the upload direction).
  grep -F "secret/no.bin" push.log

  # 3. Neither LFS object reaches the server. The server-side
  #    atomicity pre-pass in lfsBatchHandler rejects the entire batch
  #    with a top-level 403 the moment any object is denied, so no
  #    upload action is minted for any object - not even allowed
  #    siblings. This is the strict "no orphan uploads" guarantee.
  refute_server_object "$reponame" "$no_oid"
  refute_server_object "$reponame" "$ok_oid"

  # 4. The remote ref did NOT update. With the batch rejected, the
  #    pre-push hook exits non-zero and git aborts the ref push. The
  #    new commit is not advertised by origin, so no other clone will
  #    ever see a tree referencing partial LFS content.
  remote_main=$(git ls-remote origin main | awk '{print $1}')
  [ "$remote_main" != "$local_sha" ]
)
end_test
