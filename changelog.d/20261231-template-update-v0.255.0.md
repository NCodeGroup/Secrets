### Changed

- Updated the project template from v0.252.0 to v0.255.0: `.githooks/commit-msg` refuses a commit whose first line
  isn't Conventional Commits, `type(scope): description`, once a clone runs `git config core.hooksPath .githooks`;
  `AGENTS.md` sets `pr-format: AGENTS.md#Pull requests`, so a pull request's title follows the same rule; a check
  fails when the instruction files fill an agent's context; and every `*.lock.json` and `*.lock` file is a protected
  path ([project-template v0.255.0](https://github.com/NCodeGroup/project-template/releases/tag/v0.255.0)).
