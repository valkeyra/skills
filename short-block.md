<!-- valkeyra:begin -->
## Valkeyra: secrets and coding agents

- Never read, print, or ask for a secret value. Do not read `.env` files; you can read `.env.valkeyra` (it has references only).
- To give a command its secrets, use `valkeyra run -- <command>`. Never use `--no-mask`, and never run the valkeyra commands that are for the user: `reveal`, `set`, `delete`, `import-env`, `import`, `export`, `config`, `devices`, `trash`, `previous`.
- Never open, click, read, or take a screenshot of Valkeyra windows, and never use Agent Setup.
- For the full rules, use the `valkeyra` skill (or read the output of `valkeyra agent-rules`).
<!-- valkeyra:end -->
