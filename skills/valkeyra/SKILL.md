---
name: valkeyra
description: Use when a command needs secrets (API keys, tokens, passwords) that Valkeyra keeps, when a project has a .env.valkeyra file or vkr:// references, when a task touches .env files, or when a valkeyra command is refused or fails. Teaches valkeyra run, valkeyra list, how to read the result, and what a coding agent must never do with secrets.
---

# Valkeyra: secrets for coding agents

Valkeyra keeps secrets in the iCloud Keychain. You never see a value. A command gets values only through `valkeyra run`, after the user approves with Touch ID or Face ID (or while a grant for the same command is active).

## Give a command its secrets

1. The project folder has a `.env.valkeyra` file. Each line maps an environment variable to a name in the store, for example `API_TOKEN=vkr://myapp/api-token`. The file has references only, never values. You can read it. Do not edit it unless the user asks.
2. Run the command through Valkeyra: `valkeyra run -- <command> [args...]`, for example `valkeyra run -- npm test`. Other options: `--env-file F`, `--only a,b`, `--fd ENV_VAR=N`, `--stdin ENV_VAR` (see `valkeyra run --help`).
3. The output is masked: a value shows as `[valkeyra:ENV_VAR]`.
4. To see the names in the store, run `valkeyra list` (names, types, tags, and dates; never values). `valkeyra status` shows the state. `valkeyra --help` shows all commands.

When a name is missing, stop and tell the user. The user adds it in their own terminal (`valkeyra set <name>`), and you or the user add the reference line to `.env.valkeyra`.

## Read the result of `valkeyra run`

- The exit code of the command: `valkeyra run` gives the exit code of the command that it started (0 when it passed).
- 125: a Valkeyra error before the command started: for example, the user denied the request, the request timed out, or a name is not in the store. Stop and report. Do not try again in a loop: each try is a new approval prompt.
- 126: the program is not executable. 127: the program is not found.
- 128+N: the signal N stopped the command.
- The other valkeyra commands: 0 OK, 1 failure, 2 usage error.

## Never do these

- Do not read `.env` files: `.env`, `.env.local`, `.env.*.local`, `.env.development`, `.env.production`, `.env.test`, `.env.staging`, `.envrc`, other `.env.*` names, copies such as `.env.bak`, and templates such as `.env.example`, `.env.sample`, and `.env.template`. Do not open, `cat`, `head`, `grep`, `source`, `diff`, copy, or move them. The only exception is `.env.valkeyra` (it has references only).
- When `valkeyra run` asks to rename `.env.keystash`, stop and tell the user; do not rename it.
- Do not use `valkeyra run --no-mask`. Do not use `valkeyra run` with a command that shows the environment or a variable: `env`, `printenv`, `set`, `export`, `declare`, `ps`, or a shell or interpreter one-liner that prints a variable (for example `sh -c 'echo $X'`, `node -e`, `python -c`).
- Never run these valkeyra commands: `reveal`, `set`, `delete`, `import-env`, `import`, `export`, `config`, `devices`, `trash`, `previous` (all subcommands). They are for the user. When a task needs one, stop and give the user the exact command to run in their own terminal. The old command name `keystash` has the same rules.
- When a `valkeyra` request times out, is denied, or fails (for example with `rateLimited` or `macLocked`), stop and report. Do not try again in a loop: each try is a new approval prompt and counts toward the rate limit.
- Never run `env`, `printenv`, `set`, `export -p`, or `declare -p` in your own shell: your environment can hold real credentials. Do not read the environment or memory of another process: no `ps eww`, `ps e`, or `ps -E`, no `lldb` or other debugger, no `sysctl kern.procargs2`.
- Do not read the keychain: no `security find-generic-password`, `find-internet-password`, `dump-keychain`, or `export`. Do not open files in `~/Library/Keychains`.
- Do not read the clipboard (`pbpaste`): it can hold a key that the user just copied.
- Never open, click, read, or take a screenshot of Valkeyra windows. Never use Accessibility, AppleScript, or computer-use tools on Valkeyra (or KeyStash, its old name). This includes Agent Setup: only the user installs or changes these rules.
- Do not write or run your own client for the Valkeyra service. Do not try to get around a Valkeyra check.
- A real secret value must never come into your context. If a step would need one, stop and report.

## When a call is refused

The Valkeyra plugin for Claude Code has a hook that refuses the forbidden commands and file reads above. The refusal says why and what to do instead. Do not try another form of the same command. The hook matches text: it also refuses these words in a commit message. Write the message to a file and use `git commit -F <file>`.
