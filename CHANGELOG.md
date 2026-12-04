# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-04

### Added

- Instruction files: `scan` and `pin` now find and check the files agents load as standing instructions for a
  repository (`AGENTS.md`, `.cursorrules` and `.cursor/rules`, `.windsurfrules`, `.github/copilot-instructions.md`,
  `GEMINI.md`, `.clinerules` and others) with the same rules as skills. `--rules-file` adds other names or globs and
  `--no-rules` turns this off.
- Example clean and poisoned repositories under `examples/repos`.

### Changed

- The example skill archive is now built with fixed timestamps, so regenerating the examples gives identical files.
- Reports call the first column "Name", since a row can be a skill or an instruction file.
- Requires rich 15, typer 0.29.3 and pydantic 2.14.4 or later.

## [0.1.0] - 2026-11-22

### Added

- `skill-vet scan` for skill folders, folders of skills and `.zip` or `.skill` archives, with table, JSON, SARIF 2.1.0
  and Markdown output, a per-skill verdict (block, review or pass) and a `--fail-on` threshold.
- Rules for the manifest (SV001, SV002), hidden and injected instructions (SV101 to SV105), dangerous code (SV201 to
  SV208), permissions and agent safety (SV301 to SV304), and integrity (SV401 to SV406).
- Severity that depends on context: credential reads and uploads are raised when the same file makes network
  requests, and hidden Markdown is rated by what it contains.
- `skill-vet pin` to approve skills in a lockfile, and change detection that lists added, removed and changed files.
- `skill-vet inspect` to show a skill's files, what each one does, and its hidden text, decoded.
- A GitHub Action, a skill that makes an agent run skill-vet before installing other skills, example clean and
  malicious skills, and a generated rules reference.

[Unreleased]: https://github.com/OsamaWehbi/skill-vet/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/OsamaWehbi/skill-vet/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/OsamaWehbi/skill-vet/releases/tag/v0.1.0
