# Platform-scoped CI

A pull request builds only the targets its changed paths affect. Native client paths (`apps/<platform>/`) affect that client only. Shared Rust crates, vendored code, sample profiles, the workspace manifest and toolchain, and cross-platform fixtures affect every target. Changes to `cn` also affect the desktop CLI tests, the Windows guard binary and the WireGuard jobs that build that binary. Documentation alone builds nothing. A path that no rule lists builds every required target.

Shared typography (`apps/shared/fonts/`) and the encrypted preference exchange check (`.github/scripts/preference_return.py`) affect all native clients. The Android and Apple checks are selected by the scope job; the Linux, Windows and HarmonyOS workflows include the same paths in their own filters.

The eight required check names stay unchanged. In the Android, Rust, Apple, Desktop CLI and WireGuard workflows, the lightweight `Required CI scope` job selects builds from the Git diff of the pull request (`.github/scripts/ci_scope.py`). A non-applicable build is skipped without allocating its build runner, and GitHub accepts the skipped required check. If the diff cannot be determined, every required build runs. Do not use a workflow-level path filter for a required PR check: GitHub would leave it pending. The Windows, Linux and HarmonyOS native workflows are not required checks and use workflow-level path filters on pull requests.

Every push to `main` schedules all platforms. A skipped pull-request check is not test evidence for that platform. Use the `main` run at the merged SHA.

**Desktop CLI** checks the default and Direct builds on Windows and Ubuntu. It checks debug linker maps and exercises compatibility workers on loopback. For each release build it checks the final link map, executable markers and command options, then starts a fresh process without an engine flag and checks `rust-native` against 100,001 rules. The optional sustained run uses the Direct executable. These checks neither publish the binaries nor certify the native app packages.

Manual runs target the selected workflow. For Control Center and Home Screen checks, dispatch **Apple** with `widget_only` enabled. `widget_runtime` selects the latest installed iOS runtime by default. Choose `18.6` to check that version explicitly; a runner without it fails rather than silently testing a newer release. The runtime choice applies only to the system controls, not the separate iPhone and iPad settings tests.

For a full test pre-release, select a single `main` SHA whose platform jobs all succeeded. Dispatch the Apple and HAP distribution workflows for that same SHA. A skipped check or an older platform package cannot complete the release; the publisher verifies the commit, source job, artifact digest, and package evidence.
