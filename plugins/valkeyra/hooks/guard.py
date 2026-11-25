"""Valkeyra guard: a Claude Code PreToolUse hook (a guard rail, not a security boundary).

Claude Code starts it as `/usr/bin/python3 -I -S guard.py` (exec form, no shell)
for the Bash tool (also Monitor commands), and for Read, Grep, and Glob. It reads
the hook input (JSON) on stdin. To refuse a call, it prints one JSON object with
hookSpecificOutput.permissionDecision "deny" and a reason, and exits 0. To let a
call go on, it prints nothing and exits 0 (the normal permission rules then apply).

It fails closed: bad input, a missing or bad rules.json, and any error give a
deny. The hook entry sets "onFailure": "block", so a crash, a timeout, or a
missing python3 also blocks the call.

It uses the Python standard library only. No network, no secret, no file
contents: it reads only names (and resolves symlinks) of the files that a call
names, and for a Grep with no glob it lists the names in the folder.

It matches text, not meaning. A command that builds a forbidden command at run
time (a script file, a variable) can get past it. See README.md.
"""
import fnmatch
import itertools
import json
import os
import re
import sys
import time

MAX_INPUT = 1_000_000
HERE = os.path.dirname(os.path.abspath(__file__))

# A minimum that rules.json must contain (a bad copy cannot make the hook weaker).
MIN_FORBIDDEN = {"reveal", "set", "delete", "import-env", "import", "export", "config", "devices", "trash", "previous"}
MIN_CLI = {"valkeyra", "keystash"}

TEXT_HINT = (" If these words are only text (for example in a commit message), write the text to a file "
             "and use `git commit -F <file>`.")
RUN_HINT = " To give a command its secrets, use `valkeyra run -- <command>`."
TAIL = " (Valkeyra guard rail; see the valkeyra skill.)"


class Deny(Exception):
    pass


# ---------------------------------------------------------------- rules

def load_rules():
    with open(os.path.join(HERE, "rules.json"), encoding="utf-8") as f:
        r = json.load(f)
    if not isinstance(r, dict) or r.get("format") != 1:
        raise ValueError("rules.json: bad format")
    for k in ("cliNames", "forbiddenCommands", "forbiddenRunOptions", "envNames", "envAllowed"):
        v = r.get(k)
        if not isinstance(v, list) or not v or not all(isinstance(x, str) and x for x in v):
            raise ValueError("rules.json: bad " + k)
    cli = {x.lower() for x in r["cliNames"]}
    forbidden = {x.lower() for x in r["forbiddenCommands"]}
    if not MIN_CLI <= cli or not MIN_FORBIDDEN <= forbidden or "--no-mask" not in {x.lower() for x in r["forbiddenRunOptions"]}:
        raise ValueError("rules.json: a required rule is missing")
    if not {x.lower() for x in r["envAllowed"]} <= {".env.valkeyra"}:
        raise ValueError("rules.json: envAllowed may name only .env.valkeyra")
    return {"cli": cli, "forbidden": forbidden, "run_options": [x.lower() for x in r["forbiddenRunOptions"]],
            "env_allowed": {x.lower() for x in r["envAllowed"]}}


# ---------------------------------------------------------------- names

ENV_SAMPLES = [".env", ".env.local", ".env.production", ".env.development.local", ".env.test", ".envrc", ".env.bak",
               ".env.example", ".env.sample", ".env.template", ".env.keystash", ".env-prod", ".env_old", ".env.vault",
               ".env.a", ".env.z"]
KEY_SAMPLE = "authkey_abcd1234.p8"
GLOB_CHARS = set("*?[")
GENERIC_GLOBS = {"*", "**", "*.*"}


def secret_name(base, rules):
    """True for `.env`, `.envrc`, `.env.*`, `.env-*`, `.env_*` (not `.env.valkeyra`) and AuthKey_*.p8. Lowercase in."""
    if base in rules["env_allowed"]:
        return False
    if base in (".env", ".envrc") or base[:5] in (".env.", ".env-", ".env_"):
        return True
    return fnmatch.fnmatchcase(base, "authkey_*.p8")


def brackets_to_any(pat):
    """Each `[...]` group (also with POSIX classes such as `[[:alpha:]]`) as `?`: fnmatch has no classes."""
    out, i, n = [], 0, len(pat)
    while i < n:
        if pat[i] == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                if pat.startswith("[:", j):
                    k = pat.find(":]", j + 2)
                    j = k + 2 if k >= 0 else j + 1
                else:
                    j += 1
            if j < n:
                out.append("?")
                i = j + 1
                continue
        out.append(pat[i])
        i += 1
    return "".join(out)


def glob_can_match_secret(base, rules):
    samples = ENV_SAMPLES + [KEY_SAMPLE]
    if any(fnmatch.fnmatchcase(s, base) or fnmatch.fnmatchcase(s, brackets_to_any(base)) for s in samples):
        return True
    # A literal start that agrees with `.env` (for example `.env.v*`, `.e*`).
    prefix = re.split(r"[*?\[]", base, maxsplit=1)[0]
    return len(prefix) >= 2 and prefix.startswith(".") and (".env".startswith(prefix) or prefix.startswith(".env"))


def glob_targets_secret(base, rules):
    """A pattern (last part, lowercase) that names secret files on purpose."""
    if not GLOB_CHARS & set(base):
        return secret_name(base, rules)
    return base not in GENERIC_GLOBS and glob_can_match_secret(base, rules)


RANGE_RE = re.compile(r"^(-?[0-9]+|[A-Za-z])\.\.(-?[0-9]+|[A-Za-z])(?:\.\.(-?[0-9]+))?$")


def brace_range(body):
    """bash `{a..e}`, `{1..5}`, `{1..9..2}`: the list of values, or None."""
    m = RANGE_RE.match(body)
    if not m:
        return None
    a, b, step = m.group(1), m.group(2), abs(int(m.group(3) or 1)) or 1
    if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
        x, y = int(a), int(b)
        # Lazy (L-b): `{1..3000000}` never builds the whole list.
        return [str(v) for v in itertools.islice(range(x, y + 1, step) if x <= y else range(x, y - 1, -step), BRACE_LIMIT + 1)]
    if a.isalpha() and b.isalpha():
        x, y = ord(a), ord(b)
        return [chr(v) for v in itertools.islice(range(x, y + 1, step) if x <= y else range(x, y - 1, -step), BRACE_LIMIT + 1)]
    return None


BRACE_LIMIT = 256


def expand_braces(p, depth=0):
    """The words of a bash brace expansion. L-a: refuses (Deny) a word with more than BRACE_LIMIT words,
    because a long list can hide a `.env` name past the limit."""
    out = _expand_braces(p, depth)
    if len(out) > BRACE_LIMIT:
        raise Deny("A brace expansion with more than %d words cannot be checked. Write the names out." % BRACE_LIMIT)
    return out


def _expand_braces(p, depth=0):
    m = re.search(r"\{([^{}]*)\}", p)
    if not m or depth > 8:
        return [p]
    alts = brace_range(m.group(1))
    if alts is None:
        if "," not in m.group(1):
            return [p]  # not a brace expansion (`{x}`, awk text): keep it
        alts = m.group(1).split(",")
    out = []
    for alt in alts:
        out += _expand_braces(p[:m.start()] + alt + p[m.end():], depth + 1)
        if len(out) > BRACE_LIMIT:
            break
    return out[:BRACE_LIMIT + 1]


def resolve(p, cwd):
    if not isinstance(p, str) or not p or "\x00" in p:
        raise ValueError("bad path")
    q = os.path.expanduser(p)
    if not os.path.isabs(q):
        q = os.path.join(cwd, q)
    return q


def path_reason(p, cwd, rules):
    q = resolve(p, cwd)
    names = [os.path.basename(q.rstrip("/")), os.path.basename(os.path.realpath(q))]
    real = os.path.realpath(q).lower()
    for n in names:
        if secret_name(n.lower(), rules):
            return ("Do not read `.env` files or App Store Connect keys (`AuthKey_*.p8`): they can hold secret values. "
                    "You can read `.env.valkeyra` (references only)." + RUN_HINT)
    if "/library/keychains/" in real + "/":
        return "Do not open files in ~/Library/Keychains." + RUN_HINT
    return None


SKIP_DIRS = {".git", "node_modules", ".build", "DerivedData", "Pods", ".venv", "venv", "__pycache__", ".next", "target"}


def folder_reason(folder, rules, budget=2.0, cap=50000):
    """A Grep with no narrow glob: refuse when the folder holds a secret file."""
    if not os.path.isdir(folder):
        return None
    start, count, seen = time.monotonic(), 0, {os.path.realpath(folder)}
    # The Grep tool's docs do not say if it follows symlinked folders, so the
    # check looks inside them too (each real folder once; no loop).
    for root, dirs, files in os.walk(folder, followlinks=True):
        keep = []
        for d in dirs:
            real = os.path.realpath(os.path.join(root, d))
            if d in SKIP_DIRS or real in seen or os.path.exists(os.path.join(root, d, "pyvenv.cfg")):
                continue
            seen.add(real)
            keep.append(d)
        dirs[:] = keep
        for n in files + [d for d in dirs if os.path.islink(os.path.join(root, d))]:
            count += 1
            full = os.path.join(root, n)
            hit = secret_name(n.lower(), rules)
            if not hit and os.path.islink(full):
                hit = secret_name(os.path.basename(os.path.realpath(full)).lower(), rules)
            if hit:
                return ("This search can read a `.env` file (" + os.path.relpath(full, folder) + "). Give a `glob` or a "
                        "`type` that leaves out `.env` files, or a narrower `path`." + RUN_HINT)
        if count > cap or time.monotonic() - start > budget:
            return ("The folder is too large to check for `.env` files. Give a `glob` or a `type`, or a narrower `path`.")
    if count > cap:
        return "The folder is too large to check for `.env` files. Give a `glob` or a `type`, or a narrower `path`."
    return None


# ---------------------------------------------------------------- Bash

REDIRECTS = {"<", ">", ">>", "&>", "&>>", ">&", "<&", ">|", "<<", "<<<", "<>"}
BREAKS = {";", "&", "&&", "||", "|", "|&", "\n", "(", ")", "$(", "${", "`open", "`close", ";;"}
TOKEN_RE = re.compile(r"(\$\(|\$\{|&>>|&>|>>|>&|<&|>\||<<<|<<|<>|&&|\|\||\|&|;;|[;&|()\n`<>])")
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=")


ANSI_C_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S)
ANSI_ESC_RE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)", re.S)
ANSI_SIMPLE = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


def ansi_c(body):
    """The value of a bash `$'...'` string (\\xHH, octal, \\uHHHH, \\n, ...)."""
    def one(m):
        e = m.group(1)
        if e[0] == "x":
            return chr(int(e[1:], 16))
        if e[0] in "uU":
            return chr(min(int(e[1:], 16), 0x10FFFF))
        if e[0] in "01234567":
            return chr(int(e, 8) & 0xFF)
        if e[0] == "c" and len(e) == 2:
            return chr(ord(e[1].upper()) & 0x1F)
        return ANSI_SIMPLE.get(e, e)
    return ANSI_ESC_RE.sub(one, body)


def normalize(cmd):
    s = cmd.replace("\r", "")
    s = s.replace("\\\n", "")            # line continuation
    # ANSI-C strings first: $'\x72eveal' is `reveal` (the decoded text has no quotes left to strip).
    s = ANSI_C_RE.sub(lambda m: ansi_c(m.group(1)).replace("'", "").replace('"', "").replace("\\", ""), s)
    s = s.replace("$'", "'").replace('$"', '"')
    s = s.replace("\\", "")              # escapes: val\keyra -> valkeyra
    s = s.replace("'", "").replace('"', "")  # quotes: "valkeyra" reveal -> valkeyra reveal
    return s


def tokenize(cmd):
    """[(kind, text)]: kind "w" (word), "r" (redirect target), or "op"."""
    out, ticks, pending_redirect = [], 0, False
    for part in TOKEN_RE.split(normalize(cmd)):
        if not part:
            continue
        if TOKEN_RE.fullmatch(part):
            if part == "`":
                part = "`open" if ticks % 2 == 0 else "`close"
                ticks += 1
            if part in REDIRECTS and out and out[-1][0] == "w" and re.fullmatch(r"[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\}", out[-1][1]):
                out[-1] = ("r", out[-1][1])  # the fd of `2>`: not a word of the command
            out.append(("op", part))
            pending_redirect = part in REDIRECTS
            continue
        for w in part.split():
            out.append(("r" if pending_redirect else "w", w))
            pending_redirect = False
    return out


def segments(tokens):
    segs, cur = [], []
    for kind, t in tokens:
        if kind == "op" and t in BREAKS:
            if cur:
                segs.append(cur)
            cur = []
        elif kind == "w":
            cur.append(t)
    if cur:
        segs.append(cur)
    return segs


def base_of(w):
    return w.rstrip("/").rsplit("/", 1)[-1].lower()


def is_option(w):
    return w.startswith("-") and w != "-" and w != "--"


# Wrappers: the options of each that take a value.
WRAPPERS = {
    "sudo": set("ugpCDhRTUrt"), "doas": set("uC"), "command": set(), "builtin": set(), "exec": set("a"),
    "eval": set(), "time": set(), "timeout": set("sk"), "gtimeout": set("sk"), "nice": set("n"), "nohup": set(),
    "caffeinate": set("tw"), "xargs": set("IJLnPsdERS"), "stdbuf": set("ioe"), "arch": set(), "env": set("uPCS"),
    "then": set(), "do": set(), "else": set(), "elif": set(), "if": set(), "while": set(), "until": set(),
    "!": set(), "{": set(), "}": set(), "noglob": set(), "chronic": set(), "unbuffer": set(),
    "xcrun": set(), "busybox": set(),
}
# Programs that can read a script from stdin (refused in `valkeyra run` with a heredoc or a here-string;
# `<` a file with no script operand is refused by the no-script rule).
SCRIPT_RUNNERS = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "ruby", "irb", "jruby", "perl", "php", "lua", "luajit",
                  "rscript", "r", "osascript"}
STDIN_LIKE = {"-", "/dev/stdin"}


def stdin_like(a):
    return a in STDIN_LIKE or a.startswith(("/dev/fd/", "/proc/self/fd/"))
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "mksh", "yash", "ash"}


def unwrap(words, in_run):
    """Skip assignments and wrappers. Returns (index of the program, reason or None)."""
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        b = base_of(w)
        if ASSIGN_RE.match(w):
            i += 1
            continue
        if b in WRAPPERS:
            if b == "env" and in_run:
                return i, "`valkeyra run -- env` prints the environment, with the secret values."
            takes = WRAPPERS[b]
            i += 1
            if b == "sudo" and in_run:
                k = i
                while k < n and is_option(words[k]):
                    a = words[k]
                    if a in ("--shell", "--login") or (not a.startswith("--") and ("s" in a[1:] or "i" in a[1:])):
                        return i, "`valkeyra run -- sudo -s` (or `-i`) starts a shell that reads commands from input."
                    k += 2 if (not a.startswith("--") and a[-1] in takes) else 1
            if b == "xcrun":
                while i < n and is_option(words[i]):
                    i += 2 if words[i] in ("-sdk", "--sdk", "-toolchain", "--toolchain") else 1
                continue
            if b in ("timeout", "gtimeout"):
                while i < n and is_option(words[i]):
                    i += 2 if (words[i][1:] in takes and "=" not in words[i]) else 1
                i += 1  # the duration
                continue
            if b == "nice" and i < n and re.fullmatch(r"-[0-9]+", words[i]):
                i += 1
            while i < n and (is_option(words[i]) or (b == "env" and ASSIGN_RE.match(words[i]))):
                o = words[i]
                i += 1
                if o == "--":
                    break
                if not o.startswith("--") and len(o) >= 2 and o[-1] in takes:
                    i += 1
            if i < n and words[i] == "--":
                i += 1
            if b == "env" and i >= n:
                return i, "`env` with no command prints the environment, which can hold secret values."
            continue
        break
    return i, None


def opt_cluster_has(args, letters, stop_at_first_operand=True, value_opts=""):
    """True when a single-dash option before the first operand has one of the letters."""
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--":
            return False
        if not is_option(a):
            if stop_at_first_operand:
                return False
            continue
        if not a.startswith("--") and any(c in a[1:] for c in letters):
            return True
        if not a.startswith("--") and a[-1] in value_opts:
            skip = True
    return False


def has_operand(args, value_opts=""):
    """True when there is a script file operand (`-`, /dev/stdin, and /dev/fd/* are not one)."""
    skip, after_dashes = False, False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--" and not after_dashes:
            after_dashes = True
            continue
        if is_option(a) and not after_dashes:
            if not a.startswith("--") and a[-1] in value_opts:
                skip = True
            continue
        return not stdin_like(a)
    return False


def shell_args(args):
    """(index after -c or None, has -s, the script operand or None) for sh/bash/zsh/... arguments."""
    k, n, c_at, s_flag = 0, len(args), None, False
    while k < n:
        a = args[k]
        if a == "--":
            k += 1
            break
        if a in ("--command",):
            c_at = k + 1
            k += 1
            continue
        if a.startswith("--"):
            k += 2 if a in ("--rcfile", "--init-file") else 1
            continue
        if len(a) > 1 and a[0] in "-+":
            letters = a[1:]
            if "c" in letters:
                c_at = k + 1
            if "s" in letters:
                s_flag = True
            k += 2 if letters[-1] in "oO" else 1
            continue
        break
    if c_at is not None:
        return k, s_flag, None
    return None, s_flag, (args[k] if k < n and not stdin_like(args[k]) else None)


GREP_VALUE_OPTS = {"-e", "-f", "-m", "-A", "-B", "-C", "-d", "-D", "--regexp", "--file", "--include", "--exclude",
                   "--exclude-dir", "--max-count", "--context", "--after-context", "--before-context", "--label"}
RG_VALUE_OPTS = {"-e", "-f", "-g", "-t", "-T", "-m", "-A", "-B", "-C", "-j", "-M", "-E", "-r", "--regexp", "--file", "--glob",
                 "--iglob", "--type", "--type-not", "--max-count", "--context", "--threads", "--max-columns", "--encoding",
                 "--replace", "--type-add", "--ignore-file", "--max-depth", "-d", "--sort", "--sortr", "--path-separator"}


def search_reason(b, args, rules):
    """M6, N2: a recursive search in the shell can read .env files, as a Grep with no glob can."""
    if b == "git":
        # `git grep --no-index` (and `--untracked`) also searches files that git does not track.
        k = next((i for i, a in enumerate(args) if not a.startswith("-")), None)
        if k is None or args[k] != "grep" or not any(a in ("--no-index", "--untracked") for a in args[k + 1:]):
            return None
        b, args = "git-grep", args[k + 1:]
    if b in ("grep", "egrep", "fgrep", "ggrep"):
        rec = False
        prev = ""
        for a in args:
            if a == "--":
                break
            if a in ("--recursive", "--dereference-recursive", "--directories=recurse", "-drecurse") \
                    or (prev == "-d" and a == "recurse") or (prev == "--directories" and a == "recurse") \
                    or (a.startswith("-") and not a.startswith("--") and ("r" in a[1:] or "R" in a[1:])):
                rec = True
            prev = a
        if not rec:
            return None
        values, globs_opts, type_opts = GREP_VALUE_OPTS, ("--include",), ()
    elif b in ("rg", "ag", "ack", "ack-grep", "git-grep"):
        values, globs_opts, type_opts = RG_VALUE_OPTS, ("-g", "--glob", "--iglob"), ("-t", "--type", "-G", "--file-search-regex")
        if b in ("rg", "ag"):
            # rg and ag skip hidden files (.env) unless told not to (N5: a config file can tell them).
            wide = rules.get("rg_config") or any(a in ("--hidden", "--unrestricted", "--no-ignore", "--no-ignore-vcs", "--no-ignore-dot", "-.")
                                                 or (a.startswith("-") and not a.startswith("--") and "u" in a[1:]) for a in args)
            if not wide:
                return None
    else:
        return None
    operands, pattern_given, globs, types, skip = [], False, [], [], None
    for a in args:
        if skip is not None:
            (globs if skip in globs_opts else types if skip in type_opts else []).append(a)
            if skip in ("-e", "-f", "--regexp", "--file"):
                pattern_given = True
            skip = None
            continue
        if a.startswith("--") and "=" in a:
            k, v = a.split("=", 1)
            (globs if k in globs_opts else types if k in type_opts else []).append(v)
            if k in ("--regexp", "--file"):
                pattern_given = True
            continue
        if a in values or a in globs_opts or a in type_opts:
            skip = a
            continue
        if is_option(a):
            continue
        operands.append(a)
    pats = [p for g in globs for p in expand_braces(g)]
    positive = [p for p in pats if not p.startswith("!")]
    for p in positive:
        if glob_targets_secret(base_of(p), rules):
            return "Do not search `.env` files or `AuthKey_*.p8` keys: they can hold secret values." + RUN_HINT
    # The same rule as the Grep tool: a narrow glob (or a type, with no glob) skips the folder check;
    # a wide glob (`*`) or only `!` globs does not.
    if pats:
        if positive and not any(base_of(p) in GENERIC_GLOBS or glob_can_match_secret(base_of(p), rules) for p in positive):
            return None
    elif types:
        return None
    paths = operands if pattern_given else operands[1:]
    cwd = rules.get("cwd") or os.getcwd()
    for p in paths or ["."]:
        if "$" in p or GLOB_CHARS & set(p):
            continue
        q = resolve(p, cwd)
        if os.path.isdir(q):
            why = folder_reason(q, rules)
            if why:
                return why.replace("Give a `glob` or a `type`", "Use the Grep tool with a `glob` or a `type`")
    return None


def program_reason(words, in_run, rules, depth=0, stdin_fed=False):
    if depth > 8:
        return "The command is nested too deep to check."
    i, why = unwrap(words, in_run)
    if why:
        return why
    if i >= len(words):
        return None
    w, args = words[i], words[i + 1:]
    b = base_of(w)
    lower_args = [a.lower() for a in args]
    if "$" in w or GLOB_CHARS & set(w):
        if in_run:
            return "`valkeyra run` of a program that is built at run time cannot be checked. Name the program."
    if b == "printenv":
        return "`printenv` prints the environment, which can hold secret values."
    if b in ("set", "export", "declare", "typeset"):
        if in_run:
            return f"`valkeyra run -- {b}` prints the environment, with the secret values."
        if b == "set" and not args:
            return "`set` with no arguments prints all variables, which can hold secret values."
        if b == "export" and (not args or "-p" in args):
            return "`export -p` prints the environment, which can hold secret values."
        if b in ("declare", "typeset") and (not has_operand(args) or opt_cluster_has(args, "p", False)):
            return f"`{b} -p` prints variables, which can hold secret values."
    if b == "ps":
        if in_run:
            return "`valkeyra run -- ps` can show the environment of processes."
        skip = False
        for a in args:
            if skip:
                skip = False
                continue
            if a.startswith("-"):
                if "E" in a:
                    return "`ps -E` shows the environment of processes, which can hold secret values."
                if a[-1] in "oOpuUgGtMN":
                    skip = True
            elif a.isalpha() and "e" in a:
                return "`ps e` shows the environment of processes, which can hold secret values."
    if b in ("lldb", "gdb"):
        return "Do not attach a debugger: it can read the memory of other processes."
    if b == "sysctl" and any("procargs" in a for a in lower_args):
        return "Do not read the arguments and environment of other processes (`kern.procargs`)."
    if b == "security":
        sub = next((a for a in lower_args if not a.startswith("-")), "")
        if sub in ("find-generic-password", "find-internet-password", "dump-keychain", "export") or (sub.startswith("find-") and "password" in sub):
            return "Do not read the keychain."
    if b == "pbpaste":
        return "Do not read the clipboard: it can hold a key that the user just copied."
    if b == "open":
        prev = ""
        for a in lower_args:
            if "valkeyra.app" in a or "keystash.app" in a or (prev in ("-a", "-b") and (a in rules["cli"] or a.startswith("com.tmatow4."))):
                return "Never open Valkeyra windows. They are for the user only."
            prev = a
    if b in SHELLS:
        c_at, s_flag, script = shell_args(args)
        if not in_run:
            # The text after -c is a command too.
            return program_reason(args[c_at:], False, rules, depth + 1) if c_at is not None else None
        if c_at is not None or s_flag or script is None or stdin_fed == "heredoc":
            return f"`valkeyra run -- {b}` with `-c`, `-s`, input, or no script file runs a one-liner that can print the secret values. Run a script file, or the program itself."
    why = search_reason(b, args, rules)
    if why:
        return why
    if not in_run:
        return None
    # ---- only for the program of `valkeyra run`
    if stdin_fed == "heredoc" and (b in SCRIPT_RUNNERS or re.fullmatch(r"(python|pypy)[0-9.]*", b)):
        return f"`valkeyra run -- {b}` with a heredoc or a here-string runs a script from input that can print the secret values. Run a script file."
    if b in ("env", "printenv", "compgen"):
        return f"`valkeyra run -- {b}` prints the environment, with the secret values."
    if re.fullmatch(r"(python|pypy)[0-9.]*", b):
        if opt_cluster_has(args, "c", value_opts="WXQ") or not has_operand(args, "WXm") and "-m" not in args and not any(a.startswith("-m") for a in args):
            return f"`valkeyra run -- {b} -c` (or {b} with no script) runs a one-liner that can print the secret values. Run a script file."
    if b in ("node", "nodejs", "bun", "deno", "tsx", "ts-node"):
        if any(a in ("-e", "-p", "-pe", "-ep", "--eval", "--print") or a.startswith(("--eval=", "--print=")) for a in args) \
                or (b == "deno" and args[:1] in (["eval"], ["repl"])) or not has_operand(args, "r"):
            return f"`valkeyra run -- {b} -e` (or `-p`, `--eval`, or no script) runs a one-liner that can print the secret values. Run a script file."
    if b in ("ruby", "irb", "jruby"):
        if b == "irb" or opt_cluster_has(args, "e", value_opts="IrCx") or not has_operand(args, "IrCx"):
            return f"`valkeyra run -- {b} -e` runs a one-liner that can print the secret values. Run a script file."
    if b == "perl":
        if opt_cluster_has(args, "eE", value_opts="IMm") or not has_operand(args, "IMm"):
            return "`valkeyra run -- perl -e` runs a one-liner that can print the secret values. Run a script file."
    if b in ("php", "lua", "luajit", "rscript", "r"):
        flag = {"php": "rRBEFa", "r": "e"}.get(b, "e")
        if opt_cluster_has(args, flag) or "--expr" in args or not has_operand(args):
            return f"`valkeyra run -- {b}` with a one-liner can print the secret values. Run a script file."
    if b in ("awk", "gawk", "mawk", "nawk") and any("environ" in a for a in lower_args):
        return "`valkeyra run -- awk` with `ENVIRON` prints the secret values."
    if b in ("jq", "gojq", "jaq") and any(re.search(r"(^|[^a-z0-9_])\$?env([^a-z0-9_]|$)", a) for a in lower_args):
        return "`valkeyra run -- jq` with `env` prints the secret values."
    if b == "osascript" and ("-e" in args or not has_operand(args, "ls")):
        return "`valkeyra run -- osascript -e` runs a one-liner that can print the secret values."
    return None


def cli_index_reason(tokens, i, rules, name=None):
    """tokens[i] is a valkeyra (or old keystash) word. Check its subcommand."""
    n = len(tokens)
    j = i + 1
    # Skip what is not the subcommand: a closing `)` or backtick, `}`, and redirects (`2>/dev/null`).
    while j < n and (tokens[j] in (("op", ")"), ("op", "`close"), ("w", "}")) or tokens[j][0] == "r"
                     or (tokens[j][0] == "op" and tokens[j][1] in REDIRECTS)):
        j += 1
    name = name or base_of(tokens[i][1])
    if j >= n or (tokens[j][0] == "op" and tokens[j][1] not in ("$(", "${", "`open", "(")):
        # No subcommand here: refuse when xargs (or find -exec) gives it from input.
        k = i - 1
        while k >= 0 and not (tokens[k][0] == "op" and tokens[k][1] in BREAKS):
            if tokens[k][0] == "w" and base_of(tokens[k][1]) in ("xargs", "parallel", "-exec", "-execdir", "-ok"):
                return f"`{name}` with a subcommand from input cannot be checked. Name the subcommand."
            k -= 1
        return None
    if tokens[j][0] == "op":
        return f"`{name}` with a subcommand that is built at run time cannot be checked. Name the subcommand."
    # Skip options before the subcommand (the CLI has none but --help and --version).
    while j < n and ((tokens[j][0] == "w" and is_option(tokens[j][1]) and tokens[j][1] not in ("-h", "--help", "-V", "--version"))
                     or tokens[j][0] == "r" or (tokens[j][0] == "op" and tokens[j][1] in REDIRECTS)):
        j += 1
    if j >= n or tokens[j][0] != "w":
        return None
    sub = tokens[j][1]
    sl = sub.lower()
    if "$" in sub or GLOB_CHARS & set(sub) or "{" in sub:
        return f"`{name}` with a subcommand that is built at run time cannot be checked. Name the subcommand."
    if sl in rules["forbidden"]:
        return (f"`{name} {sl}` is for the user only. Do not run it: stop and give the user the exact command to run in "
                f"their own terminal.") + RUN_HINT + TEXT_HINT
    if sl == "run":
        words, fed = [], False
        k = j + 1
        while k < n and not (tokens[k][0] == "op" and tokens[k][1] in BREAKS - {"$(", "${", "`open", "("}):
            if tokens[k][0] == "op" and tokens[k][1] in ("<", "<<", "<<<", "<&", "<>") and "--" in words:
                # A heredoc or a here-string is a script from input; `<` a file is input data.
                fed = fed or ("heredoc" if tokens[k][1] in ("<<", "<<<") else False)
                if k + 1 < n and tokens[k + 1] == ("op", "("):
                    return "`valkeyra run` with `<(...)` input cannot be checked. Run a script file."
            if tokens[k][0] == "w":
                words.append(tokens[k][1])
            elif tokens[k][0] == "op" and tokens[k][1] in ("$(", "${", "`open", "(") and "--" not in words:
                return "`valkeyra run` with options that are built at run time cannot be checked."
            k += 1
        return run_reason(words, rules, fed)
    return None


RUN_VALUE_OPTS = {"--env-file", "--only", "--fd", "--stdin"}


def run_reason(words, rules, stdin_fed=False):
    for w in words:
        wl = w.lower()
        if any(wl == o or wl.startswith(o + "=") for o in rules["run_options"]):
            return ("`valkeyra run --no-mask` shows the secret values in the output. Do not use `--no-mask`; "
                    "only the user can run it, in their own terminal.") + TEXT_HINT
    if "--" in words:
        prog = words[words.index("--") + 1:]
    else:
        k = 0
        while k < len(words) and is_option(words[k]):
            k += 2 if (words[k] in RUN_VALUE_OPTS and "=" not in words[k]) else 1
        prog = words[k:]
    if not prog:
        return None
    why = program_reason(prog, True, rules, stdin_fed=stdin_fed)
    if why:
        return why + " Run the program itself (for example `valkeyra run -- npm test`), never a command that prints the environment." + TEXT_HINT
    return None


def bash_reason(cmd, rules):
    if not isinstance(cmd, str):
        raise ValueError("command is not a string")
    tokens = tokenize(cmd)
    low = normalize(cmd).lower()
    if "ripgrep_config_path" in low:
        rules = dict(rules, rg_config=True)
    # 1. The valkeyra CLI (and the old name), anywhere in the line.
    for i, (kind, t) in enumerate(tokens):
        if kind != "w":
            continue
        b = base_of(t)
        tl = t.lower()
        def cli_like(x):
            x = base_of(x)
            return x in rules["cli"] or bool(GLOB_CHARS & set(x) and any(fnmatch.fnmatchcase(c, x) for c in rules["cli"]))
        # M2: brace expansion ({valkeyra,x}).
        is_cli = not ASSIGN_RE.match(t) and any(cli_like(e) for e in expand_braces(t))
        if not is_cli and ASSIGN_RE.match(t) and (base_of(t.split("=", 1)[1]) in rules["cli"] or t.lower().startswith("alias")):
            return "A command that keeps the valkeyra command in a variable cannot be checked. Write the command out." + TEXT_HINT
        if not is_cli and "$" in tl and any(c in tl for c in rules["cli"]):
            return "A command that builds the valkeyra command at run time cannot be checked. Write the command out." + TEXT_HINT
        if is_cli:
            why = cli_index_reason(tokens, i, rules)
            if why:
                return why
        elif not ASSIGN_RE.match(t):
            # M5: the CLI joined in a word (`alias.k=!valkeyra`, `x:valkeyra`): the next word is its subcommand.
            parts = [x for e in expand_braces(t) for x in re.split(r"[=!:,]", e)]
            # N1: refuse it (git appends later words to an alias, so the subcommand can come anywhere).
            if any(cli_like(x) for x in parts[1:]):
                return ("A word that joins the valkeyra command to other text (for example a git alias) cannot be checked. "
                        "Write the command out.") + RUN_HINT + TEXT_HINT
    # 2. Secret file names in any word (cat, source, ., grep, cp, <, ...).
    for kind, t in tokens:
        if kind == "op":
            continue
        # The whole word too: a `[[:class:]]` group has a `:` in it.
        for part in (x for e in expand_braces(t) for x in [e] + re.split(r"[=:,@]", e)):
            b = base_of(part)
            if not b:
                continue
            if secret_name(b, rules) or (GLOB_CHARS & set(b) and b.startswith((".", "[")) and glob_can_match_secret(b, rules)):
                return ("Do not read, copy, or change `.env` files or `AuthKey_*.p8` keys in the shell: they can hold secret values. "
                        "You can read `.env.valkeyra` (references only).") + RUN_HINT + TEXT_HINT
    if "library/keychains" in low:
        return "Do not open files in ~/Library/Keychains." + TEXT_HINT
    # 3. Each simple command: environment dumps, keychain, clipboard, debuggers, Valkeyra windows.
    for seg in segments(tokens):
        why = program_reason(seg, False, rules)
        if why:
            return why + TEXT_HINT
    # 4. AppleScript that names Valkeyra, the old name, or the clipboard.
    if any(base_of(t) == "osascript" for k, t in tokens if k == "w"):
        if any(n in low for n in list(rules["cli"]) + ["clipboard"]):
            return "Never use AppleScript on Valkeyra windows or on the clipboard." + TEXT_HINT
    return None


# ---------------------------------------------------------------- tools

def decide(data, rules):
    if not isinstance(data, dict):
        raise ValueError("input is not an object")
    tool, ti = data.get("tool_name"), data.get("tool_input")
    if not isinstance(tool, str) or not isinstance(ti, dict):
        raise ValueError("no tool_name or tool_input")
    cwd = data.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        cwd = os.getcwd()
    if tool in ("Bash", "Monitor"):
        return bash_reason(ti.get("command"), dict(rules, cwd=cwd))
    if tool == "Read":
        return path_reason(ti.get("file_path"), cwd, rules)
    if tool == "Glob":
        pat = ti.get("pattern")
        if not isinstance(pat, str) or not pat:
            raise ValueError("Glob: no pattern")
        if ti.get("path") is not None:
            why = path_reason(ti["path"], cwd, rules)
            if why:
                return why
        for p in expand_braces(pat):
            if glob_targets_secret(base_of(p), rules):
                return "Do not look for `.env` files or `AuthKey_*.p8` keys: they can hold secret values." + RUN_HINT
        return None
    if tool == "Grep":
        path, glob, typ = ti.get("path"), ti.get("glob"), ti.get("type")
        for v in (path, glob, typ):
            if v is not None and not isinstance(v, str):
                raise ValueError("Grep: bad field")
        target = resolve(path, cwd) if path else cwd
        if path:
            why = path_reason(path, cwd, rules)
            if why:
                return why
        if os.path.isfile(target):
            return None
        need_scan = True
        if glob:
            pats = [p for g in re.split(r"[\s,]+(?![^{]*\})", glob) if g for p in expand_braces(g)]
            positive = [p for p in pats if not p.startswith("!")]
            for p in positive:
                if glob_targets_secret(base_of(p), rules):
                    return "Do not search `.env` files or `AuthKey_*.p8` keys: they can hold secret values." + RUN_HINT
            need_scan = any(base_of(p) in GENERIC_GLOBS or glob_can_match_secret(base_of(p), rules) for p in positive) or not positive
        elif typ:
            need_scan = "env" in typ.lower()
        return folder_reason(target, rules) if need_scan else None
    raise ValueError("unexpected tool " + tool)


def out_deny(reason):
    msg = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                  "permissionDecisionReason": "Valkeyra: " + reason + TAIL}}
    try:
        sys.stdout.write(json.dumps(msg) + "\n")
        sys.stdout.flush()
    except BaseException:
        try:
            sys.stderr.write("Valkeyra: " + reason + "\n")
        finally:
            os._exit(2)
    os._exit(0)


def main():
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT + 1)
        if len(raw) > MAX_INPUT:
            raise ValueError("input too large")
        data = json.loads(raw.decode("utf-8"))
        rules = load_rules()
        reason = decide(data, rules)
    except Deny as d:
        reason = str(d)
    except BaseException as e:  # fail closed: every error is a deny
        reason = ("the guard could not check this call (" + type(e).__name__ + "), so it refuses it. "
                  "Check the call, or ask the user.")
    if reason:
        out_deny(reason)
    os._exit(0)


if __name__ == "__main__":
    main()
