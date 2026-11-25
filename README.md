# Valkeyra agent skills

Rules for coding agents that use [Valkeyra](https://valkeyra.com), the iCloud Keychain vault for AI agents. With these rules, an agent uses secrets through `valkeyra run` and never sees a value.

This repository has three parts:

| Part | Path | For |
|---|---|---|
| Claude Code plugin `valkeyra` (marketplace `valkeyra`) | `.claude-plugin/marketplace.json`, `plugins/valkeyra/` | Claude Code: the skill and a PreToolUse hook |
| The skill in the open Agent Skills format | `skills/valkeyra/SKILL.md` | Other agents that read the open skills format |
| A short always-on block | `short-block.md` | `CLAUDE.md` or `AGENTS.md`, next to the skill |

## Install

Claude Code (in your own terminal):

```
claude plugin marketplace add tmatow4/valkeyra-skills
claude plugin install valkeyra@valkeyra
```

Then restart Claude Code. The skill is `/valkeyra:valkeyra`; Claude Code also loads it when a task needs secrets.

Other agents: install `skills/valkeyra` with the skill installer of your agent, or copy the folder into the skills folder of your agent.

The short block: a skill loads only when the agent finds it relevant. Add the text of `short-block.md` to `~/.claude/CLAUDE.md` (Claude Code) or `AGENTS.md` (other agents), so that the main rules are always in the context. `valkeyra agent-rules --short` prints the same block. The Valkeyra Mac app (Agent Setup) can add it for you, with a diff and Touch ID. Without the skill, use the full block of `valkeyra agent-rules`.

## What the hook does

The hook runs before each Bash command (also the commands of the Monitor tool) and each Read, Grep, and Glob call. It refuses a call with a reason that says why and what to do instead. It lets all other calls go on to the normal permission rules: it never approves a call.

It refuses:

- the valkeyra commands that are for the user: `reveal`, `set`, `delete`, `import-env`, `import`, `export`, `config`, `devices`, `trash`, `previous` (all subcommands), and `run --no-mask`, for `valkeyra` and the old name `keystash`, in any letter case, with a path, in quotes or with backslashes, after `VAR=value`, `sudo`, `env`, `command`, `exec`, `eval`, `time`, `timeout`, `nice`, `nohup`, `caffeinate`, or `xargs`, in `bash -c` / `sh -c` / `zsh -c`, and after `;`, `&&`, `||`, `|`, `&`, a new line, backticks, `$( )`, `( )`, and `{ ; }`;
- a valkeyra subcommand that is built at run time (`valkeyra $X`, `valkeyra $(…)`, a glob, input from `xargs`), the command in a variable (`v=valkeyra`), and any word that joins the command to other text (`git -c 'alias.k=!valkeyra' k …`). ANSI-C strings (`$'\x72eveal'`), brace expansion (`{a,b}`, `{a..e}`), and `[...]` groups with POSIX classes (`.[[:alpha:]]nv`) are decoded first;
- `valkeyra run` of a command that prints the environment or a variable: `env`, `printenv`, `set`, `export`, `declare`, `ps`, a shell with `-c`, `-s`, or no script file (also after `-o`/`-O` options), `sudo -s` / `-i`, the one-liners of `node`, `bun`, `deno`, `python`, `ruby`, `perl`, `php`, `lua`, `R`, `osascript`, `awk` with `ENVIRON`, and `jq` with `env`, and a script from input (`-`, `/dev/stdin`, `/dev/fd/*`, `<(…)`, a heredoc, or a here-string). The wrappers `xcrun` and `busybox` are looked through too;
- in the agent's own shell: `env` with no command, `printenv`, `set` with no arguments, `export -p`, `declare -p` / `-x`, `ps e…` / `ps -E`, `lldb`, `gdb`, `sysctl kern.procargs…`, `security find-generic-password` / `find-internet-password` / `dump-keychain` / `export`, `pbpaste`, `~/Library/Keychains`, AppleScript (`osascript`) that names Valkeyra, KeyStash, or the clipboard, and `open` of the Valkeyra app;
- `.env` files: `.env`, `.envrc`, and every `.env.*`, `.env-*`, and `.env_*` name (also `.env.ci`, `.env.bak`, `.env.example` and the other templates, and the old `.env.keystash`), except `.env.valkeyra`; and App Store Connect keys `AuthKey_*.p8`. In Bash, any word that names one is refused (`cat`, `source`, `.`, `cp`, `<`, `--env-file=`, `@file`), and so is a recursive search that can read one: `grep -r` / `-R` / `-d recurse`, `ack`, `git grep --no-index` / `--untracked`, and `rg` / `ag` with `--hidden`, `-u`, `--no-ignore`, or a `RIPGREP_CONFIG_PATH` in the command, on a folder that holds a `.env` file (the same rule as for Grep, below: a narrow glob or a type skips the check; a wide glob such as `*`, or only `!` globs, does not). The Read tool: the name and the target of a symlink, in any letter case. Grep: the `path`, the `glob`, and, when there is no narrow `glob` or `type`, the names in the folder (see below). Glob: a `pattern` that names these files.

It fails closed: bad input, a missing or changed `rules.json`, and every error give a refusal. The hook entry has `"onFailure": "block"`, so a crash, a timeout (10 s), or a missing `python3` also block the call.

### Decisions in the hook

- **Text matches are refused.** The hook matches words, not meaning, so it refuses `echo "valkeyra set"` and `git commit -m "… valkeyra reveal …"` too. This is the safe default: the hook cannot know if a word is a command or text. The refusal says: write the text to a file and use `git commit -F <file>`. The same applies to `.env` names: `echo .env >> .gitignore` is refused (use the editor tool to change `.gitignore`).
- **Grep with no glob.** A Grep on a folder with no `glob` (or with a wide one such as `*`) can search `.env` files. The hook lists the names in the folder (not the contents; it also looks inside symlinked folders, each real folder once, because the Grep tool docs do not say if Grep follows them; it skips `.git`, `node_modules`, `.build`, `DerivedData`, `Pods`, `.venv`, `venv`, `__pycache__`, `.next`, `target`, and Python virtual environments) and refuses the Grep when it finds a `.env` file other than `.env.valkeyra`, or an `AuthKey_*.p8` key. It also refuses when the folder is too large to check in 2 seconds (more than 50,000 names): give a `glob` or a `type`, or a narrower `path`.
- **Long brace expansions.** A word whose brace expansion (`{a,b}`, `{1..9}`) gives more than 256 words is refused: a long list can hide a `.env` name past the words that the hook checks.
- **Keychain commands.** `security find-identity` and `find-certificate` (public data, used by signing scripts) are not refused.

## Limits

- **A guard rail, not a security boundary.** The hook stops common mistakes. It matches the text of a command, so an indirect command can get past it: a script file (`valkeyra run -- ./print-env.sh`), a program that starts another program (`script`, `watch`, `npx`, `npm exec`, `su -c`, `make`), a name built from parts (`"$(printf val)keyra"`), a file read through a hard link, a copy of a whole folder that holds a `.env` file (`tar`, `cp -r`, `rsync`, `zip`), a search that another program starts (`find … -exec grep`, `xargs grep`), an `rg` config file set outside the command (`RIPGREP_CONFIG_PATH` in the environment, which can add `--hidden`), or a shell option that changes globs (`shopt -s dotglob` makes `*env` and `?env` match `.env`; by default bash globs skip names that start with a dot, so the hook checks only globs that start with `.` or `[`). A command that you start with `valkeyra run` gets the values; run only commands that you trust.
- **Rules that only the skill has.** The hook does not refuse `screencapture` (Valkeyra windows are hidden from screenshots, and the skill says never to take a screenshot of them), changes to `.env.valkeyra` (`echo … > .env.valkeyra`, or the Edit and Write tools: the skill says to change it only when the user asks), or Accessibility and computer-use tools. The Edit, Write, NotebookEdit, and MCP tools are not matched.
- **Only for the agents that load it.** The hook protects only a Claude Code session with the plugin enabled. Other agents get the skill text only, and an agent can ignore a text.
- **A malicious agent is out of scope.** The rules are for an honest agent that makes mistakes. Valkeyra itself protects your keys without these rules: values never print to a terminal, each reveal and change needs Touch ID or Face ID, and `valkeyra run` masks values in the output.
- **Requirements.** Claude Code 2.1.314 or later (tested with 2.1.317). From the Claude Code changelog: the exec form (`args`) that starts the hook is in 2.1.139 and later, so **before 2.1.139 the plugin gives no protection**; `onFailure: "block"` is in 2.1.295 and later, so before it a crash or a timeout of the hook does not block the call; the Bash hook runs for Monitor commands from 2.1.314. The hook runs `/usr/bin/python3` (standard library only, no network). On a Mac, that needs the Command Line Tools (`xcode-select --install`); without them, the hook cannot start and every Bash, Read, Grep, and Glob call is refused.
- **Your own permission rules stay.** The hook does not replace the deny rules of Agent Setup in `~/.claude/settings.json`; use both.

## Development

- `python3 -I tests/test_hook.py` runs the hook on each case of `tests/hook_cases.txt` and on the fail-closed cases (fake files with fake names in `$TMPDIR` only).
- `python3 -I tests/test_plugin_run.py` loads the plugin in a real `claude -p` session in a temporary project (stub `valkeyra` and `keystash` commands first on `PATH`), runs one refused and one allowed call, and checks that no file of your Claude Code settings changed. It uses a model and costs a small amount.
- `python3 -I scripts/build.py` copies the skill into the plugin and writes `short-block.md` from `rules.json`. `python3 -I scripts/check.py [--core <path>]` checks the copies (and, with `--core`, that `rules.json` equals the core's copy).
- `claude plugin validate plugins/valkeyra` and `claude plugin validate .` check the manifests.

The rule lists (`plugins/valkeyra/hooks/rules.json`) come from the Valkeyra core (`AgentRules`); do not edit the copy by hand.

## License

MIT. See `LICENSE`. Copyright (c) 2026 Astraen Labs LLC.
