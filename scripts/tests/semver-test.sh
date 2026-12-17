#!/usr/bin/env bash
# End-to-end tests for scripts/semver.py: Conventional Commits enforcement,
# SemVer folding (0.x vs 1.x, tags, anchors), and Android versionCode derivation.
# Usage: semver-test.sh [SEMVER_SCRIPT]
set -euo pipefail

semver_script="$(realpath "${1:-"$(dirname "$0")/../semver.py"}")"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

assert_eq() {
  local got="$1" expected="$2" label="$3"
  if [ "$got" != "$expected" ]; then
    fail "${label}: expected '${expected}', got '${got}'"
  fi
}

repo="$work_dir/repo"
mkdir -p "$repo"
git -C "$repo" init --quiet -b main
git -C "$repo" config user.name "Test Author"
git -C "$repo" config user.email "test@example.invalid"

echo "init" >"$repo/README.md"
git -C "$repo" add README.md
git -C "$repo" commit --quiet -m "legacy: initial commit before semver anchor"
anchor_sha="$(git -C "$repo" rev-parse HEAD)"

cat >"$repo/.semver.toml" <<EOF
base_version = "0.2.0"
anchor_commit = "${anchor_sha}"
EOF
git -C "$repo" add .semver.toml
git -C "$repo" commit --quiet -m "chore(semver): initialize semver anchor"

# 1. Anchor + chore commit keeps 0.2.0 (androidVersionCode = 2000)
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.2.0" "anchor + chore"
assert_eq "$(python3 "$semver_script" --repo "$repo" version --android-version-code)" "2000" "android code 0.2.0"

# 2. fix, perf, deps, revert bump patch; docs/test/ci/refactor do not
echo a >"$repo/a.txt"
git -C "$repo" add a.txt
git -C "$repo" commit --quiet -m "fix(android): bind WS-UDP loopback to IPv4"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.2.1" "after fix"
assert_eq "$(python3 "$semver_script" --repo "$repo" version --android-version-code)" "2001" "android code 0.2.1"

echo b >"$repo/b.txt"
git -C "$repo" add b.txt
git -C "$repo" commit --quiet -m "perf(tabnet,vt100): patch dirty rows in place"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.2.2" "after perf"

echo c >"$repo/c.txt"
git -C "$repo" add c.txt
git -C "$repo" commit --quiet -m "docs: document semantic versioning"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.2.2" "after docs (no bump)"

# 3. feat bumps minor and resets patch
echo d >"$repo/d.txt"
git -C "$repo" add d.txt
git -C "$repo" commit --quiet -m "feat(android): add speaker and microphone bridge"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.3.0" "after feat"
assert_eq "$(python3 "$semver_script" --repo "$repo" version --android-version-code)" "3000" "android code 0.3.0"

# 4. Breaking commit while 0.x bumps minor (0.3.0 -> 0.4.0), NOT major
echo e >"$repo/e.txt"
git -C "$repo" add e.txt
git -C "$repo" commit --quiet -m "feat(api)!: change grant payload format"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "0.4.0" "0.x breaking bumps minor"

# 5. check-range passes on clean conventional history
python3 "$semver_script" --repo "$repo" check-range >/dev/null ||
  fail "clean conventional history should pass check-range"

# 6. Explicit v1.0.0 tag promotes to 1.0.0
git -C "$repo" tag -a v1.0.0 -m "Release 1.0.0"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "1.0.0" "at v1.0.0 tag"
assert_eq "$(python3 "$semver_script" --repo "$repo" version --android-version-code)" "1000000" "android code 1.0.0"

# 7. At >= 1.0.0, fix -> 1.0.1, breaking ! -> 2.0.0, BREAKING CHANGE footer -> 3.0.0
echo f >"$repo/f.txt"
git -C "$repo" add f.txt
git -C "$repo" commit --quiet -m "fix(client): add connect timeout"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "1.0.1" "1.x fix"

echo g >"$repo/g.txt"
git -C "$repo" add g.txt
git -C "$repo" commit --quiet -m "feat(relay)!: drop v1 ticket format"
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "2.0.0" "1.x breaking bumps major"

echo h >"$repo/h.txt"
git -C "$repo" add h.txt
git -C "$repo" commit --quiet -m "refactor(cli): rename watch command" -m "BREAKING CHANGE: watch-url replaces watch."
assert_eq "$(python3 "$semver_script" --repo "$repo" version)" "3.0.0" "BREAKING CHANGE footer bumps major"

# 8. Invalid commit in history fails check-range
echo i >"$repo/i.txt"
git -C "$repo" add i.txt
git -C "$repo" commit --quiet -m "android: legacy non-conventional header"
if python3 "$semver_script" --repo "$repo" check-range >/dev/null 2>&1; then
  fail "non-conventional commit in range should fail check-range"
fi
git -C "$repo" reset --hard --quiet HEAD^

# 9. Commit message linter edge cases
msg_file="$work_dir/msg.txt"
for bad_msg in \
  "android: legacy linux style" \
  "feat(API): uppercase scope" \
  "feat: trailing period." \
  "unknown(scope): invalid type" \
  "feat:no space after colon"; do
  printf '%s\n' "$bad_msg" >"$msg_file"
  if python3 "$semver_script" --repo "$repo" lint-msg "$msg_file" >/dev/null 2>&1; then
    fail "expected invalid commit message to fail: $bad_msg"
  fi
done

printf 'fix(cli): missing blank line\nbody starts on line 2\n' >"$msg_file"
if python3 "$semver_script" --repo "$repo" lint-msg "$msg_file" >/dev/null 2>&1; then
  fail "missing blank line between header and body should fail"
fi

printf 'fixup! feat(android): add speaker and microphone bridge\n' >"$msg_file"
python3 "$semver_script" --repo "$repo" lint-msg --allow-autosquash "$msg_file" >/dev/null ||
  fail "fixup! should pass with --allow-autosquash"
if python3 "$semver_script" --repo "$repo" lint-msg "$msg_file" >/dev/null 2>&1; then
  fail "fixup! should fail without --allow-autosquash"
fi

echo "PASS: semver derivation, Conventional Commits linting, and Android versionCode"
