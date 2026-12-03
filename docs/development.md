# Development Guide

This guide describes how to build, extend, and verify the Ghidra Bridge codebase.

## Prerequisites

- **Java Development Kit**: Use JDK 21.
- **Ghidra**: Use Ghidra 12.1 or newer to compile adapters. CI uses Ghidra `12.1.4`.
- **Ghidra Native Tools**: On macOS and Linux ARM64, run `./support/gradle/gradlew --no-daemon buildNatives` in your Ghidra folder before you run tests.
- **Environment**: Set `GHIDRA_INSTALL_DIR` or `GHIDRA_HOME` when Ghidra is not in a standard location.
- **Windows Git Checkout**: Set `git config core.autocrlf false` so generated contract files keep LF line endings.

Gradle resolves Ghidra in this sequence:
1. The `-PghidraInstallDir` command line property.
2. The `GHIDRA_INSTALL_DIR` and `GHIDRA_HOME` environment variables.
3. The `analyzeHeadless` and `ghidraRun` launchers on `PATH` (`analyzeHeadless.bat` and `ghidraRun.bat` on Windows).
4. Homebrew installations of Ghidra on macOS and Linux.
5. Standard install folders on Linux, macOS (`Ghidra.app` bundles and `/Applications`), and Windows, newest version first.

## Use Gradle

Always use the Gradle Wrapper in this repository.

On Linux and macOS:

```bash
# Build the user distribution
./gradlew buildGhidraScript

# Run all verification checks
./gradlew --no-daemon clean verify
```

On Windows in PowerShell:

```powershell
# Build the user distribution
.\gradlew.bat buildGhidraScript

# Run all verification checks
.\gradlew.bat --no-daemon clean verify
```

On Windows in Git Bash, run `./gradlew.bat` with the same arguments.

The `buildGhidraScript` task creates three files in `build/ghidra-script/`:
- `Bridge.java`
- `GhidraMcp.java`
- `ghidra-bridge.jar`

## How to Add or Change an API Operation

Follow this sequence to modify the public interface:

### Step 1: Update the Domain Model

Define the service method and data types in `modules/domain`.
Keep domain interfaces independent of Ghidra APIs.

### Step 2: Implement the Ghidra Adapter

Implement the service method in `modules/adapter`.
Convert Ghidra data structures into typed domain records.
Use `GhidraSession` to manage transactions for mutation operations.

### Step 3: Register the Method in Wire

Register the new operation in `modules/wire` with `ApiRegistry`:
- Assign a public dotted name, such as `program.get`.
- Define the input and output schemas.
- Connect the handler to the domain service interface.

### Step 4: Regenerate Public Contracts

Run the contract generator task:

```bash
# Linux and macOS
./gradlew generateApiContracts

# Windows (PowerShell)
.\gradlew.bat generateApiContracts
```

This task regenerates:
- `docs/api.md`
- `docs/asyncapi.yaml`
- `docs/mcp-tools.json`

Do not edit these files by hand.
The build fails if repository files differ from the generator output.

To test function mutations in an isolated headless Ghidra project on Linux or macOS, run:

```bash
./gradlew buildGhidraScript
python3 tests/function_mutation_regression.py "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
```

On Windows in PowerShell, run:

```powershell
.\gradlew.bat buildGhidraScript
python tests/function_mutation_regression.py "$env:GHIDRA_INSTALL_DIR\support\analyzeHeadless.bat"
```

The Python script builds its own x86-64 ELF test binary and symbol map without external compilers.

## Quality Checks

To format Java and Python files in place before verification, run:

```bash
bash .github/scripts/verify-formatting.sh --fix
```

CI runs verification across Linux, macOS, and Windows on x86-64 and ARM64.
Before you submit a change, run the local lint, hygiene, formatting, and verification checks.

On Linux and macOS:

```bash
actionlint
shellcheck .github/scripts/*.sh
bash .github/scripts/verify-repository-hygiene.sh
bash .github/scripts/verify-formatting.sh
./gradlew --no-daemon clean verify
python3 tests/function_mutation_regression.py "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
python3 tests/list_scopes_and_relations_regression.py "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
python3 tests/release_archive_reproducibility.py
```

On Windows in PowerShell (run `.sh` scripts in Git Bash):

```powershell
bash .github/scripts/verify-repository-hygiene.sh
bash .github/scripts/verify-formatting.sh
.\gradlew.bat --no-daemon clean verify
python tests/function_mutation_regression.py "$env:GHIDRA_INSTALL_DIR\support\analyzeHeadless.bat"
python tests/list_scopes_and_relations_regression.py "$env:GHIDRA_INSTALL_DIR\support\analyzeHeadless.bat"
```

To check module import boundaries without a Ghidra installation, run:

```bash
./gradlew --no-daemon verifyArchitecture
```

The verification tasks check:
- **Workflows and Shell Scripts**: `actionlint` and `shellcheck` check GitHub Actions workflows, composite actions, and shell scripts.
- **Repository Hygiene**: `verify-repository-hygiene.sh` checks tracked files, duplicates, the `docs/api.md` method count, SHA-pinned GitHub Actions, URLs, and MCP tool names.
- **Formatting**: `verify-formatting.sh` checks `google-java-format` style, the 100-character Java line limit, and `ruff` rules on `tests/`.
- **Unit Tests**: `check` runs JUnit tests across all Java modules.
- **Architecture**: `verifyArchitecture` verifies that only adapter and launcher import Ghidra classes.
- **Contract Drift**: `verifyApiContracts` verifies that contracts match code.
- **MCP Documentation**: `verifyMcpDocumentation` checks `docs/mcp-tools.json`, the nine guides, and MCP Javadocs.
- **Script Validation**: `compileGeneratedScripts` verifies that generated scripts compile.
- **Distribution**: `verifyDistribution` verifies the contents of `build/ghidra-script/`.
- **Headless Regression**: `function_mutation_regression.py` and `list_scopes_and_relations_regression.py` verify function mutations, scoped list queries, and relation fields in headless Ghidra.

### Test Timeouts, Debugging, and Failure Reports

Every Gradle `Test` task sets:
- **Task timeout**: 5 minutes (`Duration.ofMinutes(5)`).
- **Method and lifecycle timeouts**: 30-second cooperative (`SAME_THREAD`) JUnit Jupiter timeouts (`junit.jupiter.execution.timeout.default=30s`, `junit.jupiter.execution.timeout.testable.method.default=30s`, and `junit.jupiter.execution.timeout.lifecycle.method.default=30s`) with thread dumps (`junit.jupiter.execution.timeout.threaddump.enabled=true`).
- **Debugger mode**: `junit.jupiter.execution.timeout.mode=disabled_on_debug` disables JUnit timeouts when you attach a debugger with `--debug-jvm` (such as `./gradlew --no-daemon :adapter:test --debug-jvm`), or when you pass `-Djunit.jupiter.execution.timeout.mode=disabled`.
- **Failure-only output and reports**: Gradle prints `FULL` exception stack traces, causes, and buffered `stdout` and `stderr` streams only when a test fails. On failure, check:
  - JUnit XML reports: `modules/**/build/test-results/test/TEST-*.xml`
  - JUnit HTML reports: `modules/**/build/reports/tests/test/index.html`
  - Headless Ghidra regression log: `build/reports/headless-regression/headless.log` (printed to `stderr` and saved on failure; uploaded in CI as `verify-test-diagnostics-<os>` and `publish-test-diagnostics`)

## Releases

The CI workflow uses release-please to manage versions and release notes.
After a push to `main` passes the `lint` and `verify` jobs, release-please creates or updates a release pull request.
The pull request updates `version.txt`, `.release-please-manifest.json`, and `CHANGELOG.md`.
Review the proposed version and notes in the pull request.
Merge the pull request into `main` to start the release.
After verification, release-please creates a `v<version>` tag and a draft GitHub release.

release-please reads Conventional Commit messages to select the version:

- `fix`: Increases the patch version, such as `1.2.1`.
- `feat`: Increases the minor version, such as `1.3.0`.
- A `!` after the type or a `BREAKING CHANGE:` footer: Increases the major version.
- Other types, such as `docs`, `ci`, and `test`: Do not start a release on their own.

The `publish` job gets the release commit without persisted credentials.
Before Gradle runs, it checks `HEAD`, the `v<version>` tag, the remote tag SHA, the draft state,
`.release-please-manifest.json`, and `version.txt`.
Next, it builds the release archive with `verify` (which runs all JUnit tests) and runs `tests/function_mutation_regression.py`.
It signs a SLSA provenance attestation for the archive.
Then it verifies non-empty files and the SHA-256 checksum, uploads two assets, and makes the draft release public:

- `ghidra-bridge-<version>.zip`: Deterministic archive with `Bridge.java`, `GhidraMcp.java`,
  `ghidra-bridge.jar`, `LICENSE`, and `README.md`.
- `ghidra-bridge-<version>.zip.sha256`: The SHA-256 checksum of the archive.

Verify a downloaded release archive with `sha256sum` and [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify):

```bash
sha256sum -c ghidra-bridge-<version>.zip.sha256
gh attestation verify ghidra-bridge-<version>.zip --repo ByteLandTechnology/ghidra-bridge
```

Gradle reads the version from `version.txt` unless you set the `releaseVersion` property.
The package script trims whitespace from `version.txt` and checks that the release version matches
`.release-please-manifest.json` and the JAR manifest.
It sets fixed file modes, UTC `1980-02-01 00:00:00` timestamps, and sorted entries for reproducible zip digests.
To build the release archive and verify archive reproducibility locally, run:

```bash
bash .github/scripts/package-release.sh
python3 tests/release_archive_reproducibility.py
```

In Settings > Actions > General, enable "Allow GitHub Actions to create and approve pull requests".
The workflow uses `GITHUB_TOKEN` by default.
Pull requests created with this token do not start CI without a new event.
For CI on release pull requests, close and reopen the pull request, or set the `RELEASE_PLEASE_TOKEN` secret to a personal access token.
Give that token Contents and Pull requests write access to this repository.
See the [release-please Action documentation](https://github.com/googleapis/release-please-action).

If the `publish` job fails, the GitHub release stays hidden as a draft.
Select "Re-run failed jobs" in GitHub Actions to repeat the checks, replace uploaded assets, and publish the draft.
