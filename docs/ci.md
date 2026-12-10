# CI & Release Notes

### Release notes in CI

When running the **build** workflow manually, enable `generate_changelog` to
include GitHub-generated notes in either a release or a pre-release. The
option defaults to enabled; `extra_notes` are kept above generated notes. Turn
it off to publish only the manually entered notes. Notes are generated only
when `publish` is enabled and the build succeeds; if GitHub cannot generate
them, the workflow warns and keeps any manual notes.
