### Changed

- Updated the project template from v0.245.0 to v0.252.0: Copilot CLI and Claude Code each load each instruction file
  once, and Copilot CLI sessions here start on the long context tier, so a session no longer stops because its
  instructions exceed the model's context budget. `AGENTS.md` names the instruction files as paths, and Claude Code
  reads the test overrides through `.claude/rules/csharp-tests-overrides.md`
  ([project-template v0.252.0](https://github.com/NCodeGroup/project-template/releases/tag/v0.252.0)).
