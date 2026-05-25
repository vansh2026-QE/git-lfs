#!/usr/bin/env bash

. "$(dirname "$0")/testlib.sh"

# Path of the shared auth-policy file the test gitserver consults on every
# batch request. The file is keyed by reponame, so tests in this file (and
# in parallel test files) isolate themselves by using unique repo names and
# cleaning their own entries on exit.
POLICY_FILE="$REMOTEDIR/auth-policy.json"

# write_auth_policy writes a single-repo policy. Args:
#   $1: reponame, $2: JSON for the user->op->[patterns] mapping
write_auth_policy() {
  local reponame="$1"
  local body="$2"
  mkdir -p "$REMOTEDIR"
  printf '{ "%s": %s }\n' "$reponame" "$body" > "$POLICY_FILE"
}

clear_auth_policy() {
  rm -f "$POLICY_FILE"
}

begin_test "auth-write: denied upload aborts push"
(
  set -e
  trap clear_auth_policy EXIT

  reponame="t-auth-write-deny"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  # No policy in effect while we set up. The test gitserver's policy hook
  # is dormant unless the policy file exists.
  clear_auth_policy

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
  trap clear_auth_policy EXIT

  reponame="t-auth-write-allow"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy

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
  trap clear_auth_policy EXIT

  reponame="t-auth-write-mixed"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy

  git lfs track "*.bin"
  mkdir -p public secret
  printf 'public ok bytes'   > public/ok.bin
  printf 'secret deny bytes' > secret/no.bin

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

  # 3. The denied LFS object never reaches the server: per-object 403
  #    in the batch response means no upload action was minted and no
  #    bytes were ever transferred.
  refute_server_object "$reponame" "$no_oid"

  # 4. Crucially, the remote ref did NOT update. git-lfs's pre-push
  #    hook returns non-zero, which causes git to abort the ref push,
  #    so the new commit is not visible on origin. This is the real
  #    "no half-push" guarantee:
  #
  #    - We do NOT claim the allowed LFS object stayed off the server.
  #      The current LFS client uploads allowed-direction objects in a
  #      mixed batch in parallel with surfacing per-object errors, so
  #      public/ok.bin's bytes may land in storage as an orphan.
  #    - We DO guarantee the new commit is not advertised by origin,
  #      so no other clone will ever see a tree referencing partial
  #      LFS content.
  remote_main=$(git ls-remote origin main | awk '{print $1}')
  [ "$remote_main" != "$local_sha" ]
)
end_test
