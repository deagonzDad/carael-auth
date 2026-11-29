# Contributing and releasing

## Checks

Run these before pushing. They match the steps in `.github/workflows/ci.yml`.

```bash
uv sync
uv run pytest
uv run --with ruff==0.17.6 ruff check .
uv run ty check
uv build
```

### Run them automatically before each push

Enable the Git hook once per clone:

```bash
git config core.hooksPath .githooks
```

`git push` then runs the checks and stops if one fails. The test run includes
the HTTP end-to-end tests. The hook uses your default Python; to cover every
version CI tests:

```bash
PYTHON_VERSIONS="3.11 3.12 3.13 3.14" git push
```

`git push --no-verify` skips the hook. When you change a check in `ci.yml`,
change `.githooks/pre-push` too.

## Commit messages

One commit has one purpose, and the message says what changed:
`fix: reject expired reset link`, not `update code`.

| Prefix | Use for |
| :--- | :--- |
| `fix:` | Bug or security fix |
| `feat:` | New feature |
| `feat!:` or `fix!:` | Breaking change |
| `docs:`, `ci:`, `chore:` | No release needed on their own |

Check `git status` before `git add .`, and read `git diff --staged` before
committing, so that secrets and stray files stay out.

## Choosing the version

Versions are `MAJOR.MINOR.PATCH`.

| Change | From 1.0.0 on | While on 0.x |
| :--- | :--- | :--- |
| Fix, nothing breaks | patch: `1.2.3` to `1.2.4` | patch: `0.1.0` to `0.1.1` |
| New feature, old code still works | minor: `1.2.3` to `1.3.0` | minor, or patch if small |
| Breaking change | major: `1.2.3` to `2.0.0` | minor: `0.1.0` to `0.2.0` |

A change is breaking when users have to change something: a renamed method, a
new required argument, a new repository port method, a changed default or a
dropped Python version.

## Release steps

The example releases `0.1.1`.

1. Commit your work.

   ```bash
   git status
   git add .
   git diff --staged
   git commit -m "fix: describe the change"
   ```

2. Bump the version. This updates `pyproject.toml` and `uv.lock`.

   ```bash
   uv version --bump patch   # or minor, major
   ```

3. Update by hand:
   * `README.md`: the tag in both install commands.
   * `CHANGELOG.md`: a new `## 0.1.1` section at the top, with breaking changes
     clearly marked.

4. Run the [checks](#checks).

5. Commit the release and push.

   ```bash
   git add pyproject.toml uv.lock README.md CHANGELOG.md
   git commit -m "chore(release): v0.1.1"
   git push origin main
   ```

6. Wait for CI to pass, then tag that commit. A plain `git push` does not send
   tags.

   ```bash
   git tag -a v0.1.1 -m "v0.1.1"
   git push origin v0.1.1
   ```

7. Do not draft the release by hand. Pushing the tag runs
   `.github/workflows/release.yml`, which runs the checks and publishes the
   GitHub release with that version's `CHANGELOG.md` section and the install
   command. It fails if the tag differs from the version in `pyproject.toml` or
   the changelog section is missing. To preview the notes before tagging:

   ```bash
   python3 .github/release_notes.py v0.1.1
   ```

## Tag rules

* Never move or reuse a published tag. If a release is broken, release the next
  patch.
* The tag matches the package version: `v0.1.1` means `version = "0.1.1"`. The
  push hook and the release workflow both reject a mismatch.
* Tag only a commit with passing CI. CI runs on `main` and pull requests, not on
  tags.

## Security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
