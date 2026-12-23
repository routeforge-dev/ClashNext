# Platform-scoped CI

A pull request builds only the targets its changed paths affect. Native client paths (`apps/<platform>/`) affect that client only. Shared Rust crates, vendored code, sample profiles, the workspace manifest and toolchain, and cross-platform fixtures affect every target. Changes to `cn` also affect the desktop CLI tests, the Windows guard binary and the WireGuard jobs that build that binary. Documentation alone builds nothing. A path that no rule lists builds every required target.

The eight required check names stay unchanged. In the Android, Rust, Apple, Desktop CLI and WireGuard workflows, the lightweight `Required CI scope` job selects builds from the Git diff of the pull request (`.github/scripts/ci_scope.py`). A non-applicable build is skipped without allocating its build runner, and GitHub accepts the skipped required check. If the diff cannot be determined, every required build runs. Do not use a workflow-level path filter for a required PR check: GitHub would leave it pending. The Windows, Linux and HarmonyOS native workflows are not required checks and use workflow-level path filters on pull requests.

Every push to `main` and every manual run builds all platforms, regardless of the changed paths. A skipped pull-request check is not test evidence for that platform. Use the `main` run at the merged SHA.

For a full test pre-release, select a single `main` SHA whose platform jobs all succeeded. Dispatch the Apple and HAP distribution workflows for that same SHA. A skipped check or an older platform package cannot complete the release; the publisher verifies the commit, source job, artifact digest, and package evidence.

## Parallel GitLab checks

Push the same reviewed branch to both remotes. GitHub remains the merge and release gate. The private GitLab project uses tagged, on-demand shell runners. Compare commit IDs, not branch names: a GitHub pull request can build a synthetic merge, while a GitLab branch pipeline tests the pushed commit. Only a matching `main` push on both services verifies the same integrated revision.

On GitLab, `main` and manual branch runs select the full supplementary matrix. Development branches select jobs by changes relative to the default branch; opening a same-project merge request replaces the duplicate branch pipeline. The Linux runner builds the CLI, tests the Rust workspace and Linux client, compiles Android debug and instrumentation Kotlin, and checks HarmonyOS project and offline transactions. Protected refs additionally run Windows CLI builds and tunnel unit tests and macOS Rust sync tests. No job changes a default route, invokes Apple distribution, or publishes a release. The Android device tests, HAP and WinUI builds remain separate GitHub checks.

Use Bash on Linux and macOS and PowerShell on Windows. Provision stable Rust via rustup, the native build tools, libclang, Linux UI development packages, Node 22.6 or newer, Python 3, JDK 17, Gradle 8.9 and Android SDK 35 on the relevant runners. Windows uses native Perl for OpenSSL and extracts a checksum-pinned portable copy for the job if absent. Restrict push access to trusted developers; do not enable parent pipelines for forks or relax protected-runner access. An offline runner is expected until a matching job queues.
