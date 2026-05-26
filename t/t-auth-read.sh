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

# is_lfs_pointer returns success if the file is an LFS pointer (begins with
# "version https://git-lfs.github.com/spec/v1") rather than the smudged
# binary content.
is_lfs_pointer() {
  local f="$1"
  [ -f "$f" ] && head -1 "$f" 2>/dev/null | grep -q '^version https://git-lfs.github.com/spec/v1$'
}

begin_test "auth-read: denied download silently leaves file as pointer"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-read-deny"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  # Make sure no policy is in effect while we seed the repo (the test
  # credential helper authenticates as "user", and we'd otherwise need
  # upload grants too just to populate the remote).
  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p public secret
  printf 'public bytes' > public/ok.bin
  printf 'super secret' > secret/no.bin

  public_oid=$(calc_oid 'public bytes')
  secret_oid=$(calc_oid 'super secret')

  git add .gitattributes public secret
  git commit -m "add public and secret files"
  git push origin main

  assert_server_object "$reponame" "$public_oid"
  assert_server_object "$reponame" "$secret_oid"

  # Apply policy: "user" may download public/** only.
  write_auth_policy "$reponame" '{
    "user": {
      "download": ["public/**"],
      "upload":   ["**"]
    }
  }'

  # Fresh clone with the client opted in to treating 403 as
  # "download declined", so the smudge filter leaves the secret as a
  # pointer instead of aborting the clone.
  cd "$TRASHDIR"
  rm -rf "$reponame-clone"
  # `git clone` exits non-zero on smudge filter failure; assert success
  # explicitly before inspecting the working tree.
  git -c "lfs.skipdownloaderrorcodes=403" \
      clone "$GITSERVER/$reponame" "$reponame-clone"

  cd "$reponame-clone"

  # The allowed file has its real bytes.
  [ "public bytes" = "$(cat public/ok.bin)" ]
  ! is_lfs_pointer public/ok.bin

  # The denied file is still a pointer in the working tree.
  is_lfs_pointer secret/no.bin

  # And the LFS object cache does NOT contain the secret bytes (server
  # never minted a download URL for it).
  refute_local_object "$secret_oid"
)
end_test

begin_test "auth-read: without skipdownloaderrorcodes, denied download aborts smudge"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-read-deny-strict"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p secret
  printf 'super secret 2' > secret/no.bin
  git add .gitattributes secret
  git commit -m "add secret file"
  git push origin main

  # Apply policy: "user" has NO download grants at all.
  write_auth_policy "$reponame" '{
    "user": {
      "download": [],
      "upload":   ["**"]
    }
  }'

  # Fresh clone WITHOUT the opt-in config. The client should treat the
  # 403 as a hard error.
  cd "$TRASHDIR"
  rm -rf "$reponame-clone"
  set +e
  git clone "$GITSERVER/$reponame" "$reponame-clone" >clone.log 2>&1
  status=$?
  set -e

  # git clone exits non-zero when the smudge filter fails.
  [ "$status" -ne 0 ]
  grep -E "smudge|filter|error" clone.log
)
end_test

begin_test "auth-read: allowed paths download normally under policy"
(
  set -e
  trap 'clear_auth_policy "$reponame"' EXIT

  reponame="t-auth-read-allow"
  setup_remote_repo "$reponame"
  clone_repo "$reponame" "$reponame"

  clear_auth_policy "$reponame"

  git lfs track "*.bin"
  mkdir -p public
  printf 'public alpha' > public/a.bin
  printf 'public beta'  > public/b.bin

  a_oid=$(calc_oid 'public alpha')
  b_oid=$(calc_oid 'public beta')

  git add .gitattributes public
  git commit -m "add allowed files"
  git push origin main

  # Apply policy: "user" may read all of public/**.
  write_auth_policy "$reponame" '{
    "user": {
      "download": ["public/**"],
      "upload":   ["**"]
    }
  }'

  cd "$TRASHDIR"
  rm -rf "$reponame-clone"
  git -c "lfs.skipdownloaderrorcodes=403" \
      clone "$GITSERVER/$reponame" "$reponame-clone"

  cd "$reponame-clone"
  [ "public alpha" = "$(cat public/a.bin)" ]
  [ "public beta"  = "$(cat public/b.bin)" ]
  assert_local_object "$a_oid" 12
  assert_local_object "$b_oid" 11
)
end_test
