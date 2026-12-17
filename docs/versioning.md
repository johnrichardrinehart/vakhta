# Semantic Versioning

`vakhta` derives its semantic version automatically from commit history with
Conventional Commits 1.0.0 and SemVer 2.0.0 rules.

## Commit Format

Every commit after the `.semver.toml` anchor must use this header format:

```text
<type>[(<scope>)][!]: <short imperative description>

[optional body wrapped at 72 columns]

[optional footers, e.g. BREAKING CHANGE: ...]
```

### Allowed Types and Version Bumps

| Type       | Version Bump        | Purpose                                      |
| ---------- | ------------------- | -------------------------------------------- |
| `feat`     | minor (`X.(Y+1).0`) | New user-facing or API feature               |
| `fix`      | patch (`X.Y.(Z+1)`) | Bug fix                                      |
| `perf`     | patch (`X.Y.(Z+1)`) | Performance improvement                      |
| `deps`     | patch (`X.Y.(Z+1)`) | Dependency update affecting outputs          |
| `revert`   | patch (`X.Y.(Z+1)`) | Revert of a previous commit                  |
| `build`    | none                | Build system or Nix packaging maintenance    |
| `chore`    | none                | Repository maintenance                       |
| `ci`       | none                | CI pipeline changes                          |
| `docs`     | none                | Documentation changes                        |
| `refactor` | none                | Internal refactoring without behavior change |
| `style`    | none                | Formatting or lint-only changes              |
| `test`     | none                | Test-only changes                            |

### Breaking Changes

Mark breaking changes with `!` before `:` (for example `feat(api)!: ...`) or a
`BREAKING CHANGE: <reason>` footer:

- While `major == 0`, breaking changes bump minor (`0.y.z` -> `0.(y+1).0`).
- Once `major >= 1`, breaking changes bump major (`x.y.z` -> `(x+1).0.0`).

Autosquash commits (`fixup!`, `squash!`, `amend!`) pass local `commit-msg`
checks and fail `pre-push` history checks until squashed.

## Version Folding and Tagging

`scripts/semver.py version` resolves the nearest reachable ancestor among:

1. Any git tag matching `vMAJOR.MINOR.PATCH`.
2. `anchor_commit` and `base_version` in `.semver.toml`.

It then left-folds every first-parent commit after that anchor to `HEAD`.
To graduate from `0.x` to `1.0.0`, create and push an annotated tag:

```bash
git tag -a v1.0.0 -m "Release 1.0.0"
git push origin v1.0.0
```

## Build and Runtime Version Reporting

- **Nix packages:** Read `base_version` from `.semver.toml` by default and
  accept a `VAKHTA_BUILD_VERSION` override from `scripts/semver.py version`.
- **Android APK (`vakhta-android`):** Uses the derived SemVer as `versionName`
  and computes `versionCode` as `major * 1_000_000 + minor * 1_000 + patch`.
- **Web (`tabnet/version.json`):** Publishes `version` alongside the git
  revision and commit timestamp.
- **CLI (`vakhta --version`):** Reports the build SemVer and short git revision.
