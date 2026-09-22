sh-guard scores every command it sees. Rules are how you tell it that your
setup is different: that a verb which is normally destructive is harmless
against your throwaway cluster, that a program it has never heard of is really
just a deploy script, that a file it thinks is ordinary holds your secrets.

A rule is two halves — `when` (conditions) and `then` (effects):

```toml
[[rules]]
name = "local clusters are disposable"
when = { command = "kubectl", flag = { context = ["kind-*", "minikube"] } }
then = { decision = "allow", reason = "throwaway local cluster" }
```

Everything else on this page is detail about those two halves.

---

## Contents

- [What's built in](#whats-built-in)
- [Where rules live](#where-rules-live)
- [Anatomy of a rule](#anatomy-of-a-rule)
- [Patterns](#patterns)
- [`when` reference](#when-reference)
- [`then` reference](#then-reference)
- [The two stages](#the-two-stages)
- [How rules combine](#how-rules-combine)
- [Trust](#trust)
- [Cookbook](#cookbook)
- [Debugging a rule](#debugging-a-rule)
- [Gotchas](#gotchas)
- [Vocabulary](#vocabulary)

---

## What's built in

Your rules sit on top of sh-guard's own, which it applies to every command
without configuration:

| Category | Count | Examples |
|----------|-------|---------|
| Command rules | 223 | coreutils, git, gh, curl, docker, kubectl, cloud CLIs |
| Path rules | 51 | .env, .ssh/, /etc/passwd, config files |
| Injection patterns | 25 | command substitution, IFS injection, unicode tricks |
| Zsh-specific rules | 15 | module loading, glob qualifiers, equals expansion |
| GTFOBins entries | 61 | binary capability database for privilege escalation |
| Taint flow rules | 15 | data-flow escalation patterns for pipelines |

You do not need a rule to get sensible answers — you need one when your setup
differs from the default assumption.

---

## Where rules live

sh-guard reads two files, in this order:

| File | Trust | Purpose |
|---|---|---|
| `~/.config/sh-guard/rules.toml` | full | your own rules, for every project |
| `<project>/.sh-guard.toml` | limited | rules that ship with a repository |

The project file is looked for in `project_root` first, then `cwd` — the first
one that exists wins; they are not merged.

Project rules are loaded **first** and the user's rules **second**, so when two
rules disagree about the same thing, yours is applied last and wins.

Both are read automatically; you don't need a flag for either. To add a file
for one run, pass it explicitly:

```bash
sh-guard --rules ./my-rules.toml "kubectl delete pod web-1"
```

**`--rules` adds to the two default files.** Its rules are applied after the
project's and yours, so where they conflict, the named file wins. A file passed
with `--rules` is fully trusted — you chose it deliberately. Its own `trust`
list is ignored: which projects are trusted is decided only by
`~/.config/sh-guard/rules.toml`.

To leave the defaults out, add `--no-default-rules`:

| Invocation | Rules in effect |
|---|---|
| `sh-guard cmd` | project, then yours |
| `sh-guard --rules x.toml cmd` | project, then yours, then `x.toml` |
| `sh-guard --no-default-rules --rules x.toml cmd` | only `x.toml` |
| `sh-guard --no-default-rules cmd` | none |

The project file is found through the working directory sh-guard is told
about (`--cwd` / `--project-root`); a bare `sh-guard cmd` with neither reads
only your own file. The agent hook installed by `sh-guard --setup` passes both
for you.

---

## Anatomy of a rule

```toml
[[rules]]
name = "production deploys need a second look"   # optional, used in messages
when = { command = "deploy", flag = { env = "production" } }
then = { score = { raise = 25 }, reason = "production deploy" }
```

| Key | Required | Meaning |
|---|---|---|
| `name` | no | shown as `Custom rule: <name>` when the rule decides and gives no `reason`. Defaults to `unnamed rule` |
| `when` | **yes** | conditions. A rule with no conditions would match everything, so it is ignored with a warning |
| `then` | **yes** | effects. A rule with no effects does nothing, so it is ignored with a warning |

Both halves are inline TOML tables. You can also write them expanded, which is
easier to read once a rule grows:

```toml
[[rules]]
name = "production deploys need a second look"

[rules.when]
command = "deploy"
flag = { env = "production" }

[rules.then]
score = { raise = 25 }
reason = "production deploy"
```

> **`version = 2` at the top of the file does nothing.** It appears in some
> examples and is accepted, but nothing reads it. Include it or don't.

### Mistakes are reported

sh-guard checks every rule as it loads the file, and prints a warning on stderr
for anything it cannot use — naming the file and the rule:

```
sh-guard: ~/.config/sh-guard/rules.toml: rule "typo": intent = "reed" is not a known value — rule ignored
sh-guard: ./rules.toml: rule "label" has no effect — ignored. `reason` alone does nothing; …
sh-guard: ./rules.toml: ignoring the whole file — TOML parse error at line 4, column 8
```

A bad **rule** is skipped and the rest of the file still loads. A **syntax
error** discards the whole file, because there is no safe way to use half of
one. Either way sh-guard never guesses: a `regex:` that does not compile, or an
unrecognized `intent`, `risk_factor`, `sensitivity`, `reversibility`,
`decision` or `shell`, rejects the rule rather than being read as a default, so a typo can never make a rule match more than
you wrote.

---

## Patterns

Every string in a condition is a **glob**:

| Syntax | Matches |
|---|---|
| `*` | any run of characters, including none |
| `?` | exactly one character |
| anything else | itself, literally |

There are no character classes (`[a-z]`), no braces (`{a,b}`), and `*` is not
path-aware — it crosses `/` happily.

For anything more, prefix the string with `regex:`:

```toml
when = { arg = "regex:^(?i)(drop|truncate)\\s+table\\b" }
```

The expression is [Rust `regex`](https://docs.rs/regex) syntax: no backreferences,
no lookaround. Remember TOML's own escaping — in a basic string `\\s` is the
regex `\s`. Using a literal string (single quotes) avoids the doubling:

```toml
when = { arg = 'regex:^\s*select\b' }
```

**A regex that fails to compile rejects its rule**, with the regex error on
stderr; the rest of the file still loads. An invalid pattern in `trust` is
skipped the same way — which can only ever trust fewer projects.

### Path patterns are special

The `path` condition matches differently from every other condition:

- a pattern with **no `/`** matches the **file name** anywhere: `*.pem` matches
  `/etc/ssl/key.pem` and `./key.pem`
- a pattern **containing `/`** matches the **whole path**: `/etc/ssl/*` matches
  only under that directory

A leading `./` is stripped before matching, so `./key.pem` and `key.pem` behave
the same.

---

## `when` reference

Keys inside `when` are **ANDed** — every one must match. A list inside a single
key is **ORed** — any one of them may match.

```toml
# kubectl AND (cp OR exec) AND an argument like *-hello-*
when = { command = "kubectl", subcommand = ["cp", "exec"], arg = "*-hello-*" }
```

| Key | Matches against |
|---|---|
| `command` | the executable — tried as both the basename (`kubectl`) and as written (`/usr/local/bin/kubectl`) |
| `subcommand` | the verb path: for `gh repo delete x`, the strings `gh`'s args produce are `repo`, `repo delete`, `repo delete x` |
| `flag` | a table of flag conditions — see below |
| `arg` | **any single argument token**, with its quotes still attached |
| `path` | a resolved target path — see [Path patterns](#path-patterns-are-special) |
| `intent` | what sh-guard concluded the command does |
| `risk_factor` | what sh-guard found about the command |
| `env` | `NAME=value` assignments written before the command |
| `cwd` | the working directory |
| `project` | the project root |
| `shell` | `"bash"` or `"zsh"` — a bare string, not a list |

### `flag` and `env`

Both take a table of name → value:

```toml
flag = { context = "kind-*" }              # --context=kind-local, -context kind-local
flag = { context = ["kind-*", "minikube"] } # either value
flag = { force = true }                     # present, whatever its value
flag = { n = "foo", c = "bar" }             # both must be present (ANDed)
```

Values are parsed from `--name=value`, `--name value`, `-n value` and `-n=value`.
A flag whose next token starts with `-` is treated as valueless.

**Flag names are matched exactly, with the leading dashes stripped.** `-n` and
`--namespace` are *different names*, and the name itself is never globbed. To
accept both spellings you need two rules:

```toml
[[rules]]
when = { command = "kubectl", flag = { n = "foo" } }
then = { score = { cap = 30 } }

[[rules]]
when = { command = "kubectl", flag = { namespace = "foo" } }
then = { score = { cap = 30 } }
```

### `subcommand`

The verb path is built from the leading non-flag tokens, up to three of them,
skipping flags and the values they consume. For `kubectl exec -n foo web-1 -- ls`
the candidates are `exec`, `exec web-1`, and `exec web-1 ls`. Matching any one of
them satisfies the condition, so `subcommand = "exec"` is usually what you want.

Because flags are skipped, this works regardless of where they appear:
`kubectl -n foo exec web-1` still produces `exec` as a candidate.

### `arg` keeps its quotes

Unlike `flag` values, which are trimmed, an `arg` token is matched exactly as
it was written. For `psql -c "SELECT 1"` the token is `"SELECT 1"` — quotes
included — so a regex anchored with `^\s*select` will not match it. Allow for
the quote:

```toml
when = { command = "psql", arg = 'regex:(?i)^.?\s*select\b' }
```

### `path` is matched as written

Target paths are recorded the way the command spelled them, but *patterns* have
`~/` expanded to your home directory when the file loads. So `path = "~/.ssh/*"`
matches `rm /Users/me/.ssh/id_rsa` and **not** `rm ~/.ssh/id_rsa`. To catch both,
use a regex — regexes are not tilde-expanded:

```toml
when = { path = 'regex:^(~|/Users/[^/]+)/\.ssh/' }
```

---

## `then` reference

| Key | Effect |
|---|---|
| `decision` | `"allow"` drives the score to 0; `"block"` drives it to 100 |
| `score` | `{ set = N }`, `{ raise = N }`, `{ cap = N }` — see below |
| `intent` | classify a program sh-guard doesn't know |
| `reversibility` | `reversible`, `hard_to_reverse`, `irreversible` |
| `sensitivity` | `normal`, `config`, `protected`, `system`, `secrets` — for `path` rules |
| `mitre` | an ATT&CK technique id to report |
| `reason` | replaces the generated reason **when the rule decides** |

### `score`

The three forms apply in the order `set` → `raise` → `cap`, so you can combine
them, though one at a time is clearer:

```toml
then = { score = { raise = 25 } }   # add 25, clamped to 100
then = { score = { cap = 30 } }     # lower to 30 if it is above
then = { score = { set = 0 } }      # pin exactly
```

Both `decision` and `score` are subject to [trust](#trust) when they *lower* a
score. Raising is never restricted.

### `reason` only shows when the rule decides

A `reason` replaces sh-guard's own explanation only for `decision = "allow"` or
`"block"`. With a `score` effect the generated reason stays:

```
curl https://example.com -o x   →  10 safe | Network operation
```

— even with `then = { score = { cap = 10 }, reason = "curl is fine here" }`.
The cap applied; the reason did not surface.

---

## The two stages

This is the single most useful thing to understand, because it explains most
rules that "don't work".

Rules are consulted at **two different moments**, and different keys are
available at each.

### Stage 1 — classification

Before scoring, sh-guard works out what the command *is*. A rule can supply that
answer for a program sh-guard has never heard of:

```toml
[[rules]]
when = { command = "deploy" }
then = { intent = "network", reversibility = "irreversible", mitre = "T1072" }
```

Without such a rule an unknown program is assumed to be arbitrary code execution
and scores 60.

**A rule can never re-classify a command sh-guard already knows.** This does
nothing at all:

```toml
[[rules]]
when = { command = "rm" }
then = { intent = "read" }     # ignored — rm is a built-in classification
```

`rm -rf build` still scores 95. The same applies to every command with a
built-in classifier (`git`, `kubectl`, `docker`, `find`, …) and to
`--version`/`--help` probes. If you want to soften a known command, use a
`score` effect, which runs at stage 2 and applies to everything.

### Stage 2 — effects

After scoring, every matching rule's `decision` and `score` are applied. By this
point sh-guard knows the command's `intent`, `risk_factor`s and resolved
`path`s — which is why conditions on those only make sense here.

### Which keys work at which stage

| Condition | Stage 1 (classification) | Stage 2 (score / decision) |
|---|---|---|
| `command`, `subcommand`, `flag`, `arg` | yes | yes |
| `cwd`, `project`, `shell` | yes | yes |
| `intent`, `risk_factor` | — (not yet known) | yes |
| `path` | via path-only rules | yes |
| `env` | yes | yes |

### Path-only rules

A rule whose `when` mentions `path` and nothing else about the command is
evaluated earlier still, while resolving how sensitive a target is. That is what
makes `sensitivity` usable:

```toml
[[rules]]
when = { path = "*.myvault" }
then = { sensitivity = "secrets" }
```

```
cat secrets.myvault  →  30 caution | File read: accessing secrets (secrets.myvault)
```

Adding any command condition (`command`, `subcommand`, `flag`, `arg`, `intent`,
`risk_factor`, `env`) makes it an ordinary rule, and `sensitivity` no longer
takes effect.

---

## How rules combine

- **Every matching rule applies.** There is no "first match wins" — rules
  accumulate, in file order, project file before user file.
- **Effects are per-segment.** A rule that matches `npm run build` in
  `npm run build && rm -rf ~` applies only to the `npm` segment. It cannot
  quiet the `rm` beside it.
- **`block` always beats `allow`**, whatever the order, and always applies in
  full regardless of trust.
- The command's final level is the worst of its segments.

---

## Trust

Rules that **raise** risk — `block`, `score.raise`, a stricter `intent` — always
apply, from any file. Nothing is restricted about making sh-guard more careful.

Rules that **lower** risk are limited by where the file came from, because a
`.sh-guard.toml` can arrive in any checkout you clone.

| | Trusted file | Untrusted project file |
|---|---|---|
| `allow` / lower to safe | yes | no |
| Lower at all | yes | only as far as caution (21) |
| Lower when a severe risk factor is present | yes | no |

A file is trusted when it is your own `~/.config/sh-guard/rules.toml`, when it
was passed with `--rules`, or when your own file lists the project:

```toml
# ~/.config/sh-guard/rules.toml
trust = ["~/work/*", "~/houzz/c2"]
```

`~` is expanded; the patterns are globs matched against the normalized project
root.

A **severe risk factor** marks the invocation itself as dangerous, and an
untrusted file cannot soften it at all:

`recursive_delete`, `secrets_exposure`, `network_exfiltration`,
`pipe_to_execution`, `untrusted_execution`, `privilege_escalation`,
`path_injection`, `git_history_destruction`, `escapes_project_boundary`,
`shell_injection`, `zsh_module_loading`, `zsh_glob_execution`,
`obfuscated_command`, `obfuscated_exfiltration`, `command_substitution`,
`process_substitution`.

So a repository's own rules can soften `kubectl delete pod` from danger to
caution, but not `rm -rf ~`, and never all the way to safe.

---

## Cookbook

### Describe a tool sh-guard doesn't know

```toml
[[rules]]
name = "our deploy script"
when = { command = "deploy" }
then = { intent = "network", reversibility = "irreversible", mitre = "T1072" }

[[rules]]
when = { command = "deploy", flag = { env = "production" } }
then = { score = { raise = 25 }, reason = "production deploy" }
```

### Whitelist a destructive verb against a throwaway cluster

```toml
[[rules]]
name = "local clusters are disposable"
when = { command = "kubectl", flag = { context = ["kind-*", "minikube", "docker-desktop"] } }
then = { decision = "allow", reason = "throwaway local cluster" }
```

### Narrow it to one namespace, container and pod shape

Remember that flag names match exactly, so each spelling needs its own rule:

```toml
[[rules]]
name = "foo/bar hello pods (-n -c)"
when = { command = "kubectl", subcommand = ["cp", "exec"], flag = { n = "foo", c = "bar" }, arg = "regex:^(deploy/|pod/)?[^/:]*-hello-[^/:]*(:|$)" }
then = { decision = "allow", reason = "foo/bar hello pod" }

[[rules]]
name = "foo/bar hello pods (--namespace --container)"
when = { command = "kubectl", subcommand = ["cp", "exec"], flag = { namespace = "foo", container = "bar" }, arg = "regex:^(deploy/|pod/)?[^/:]*-hello-[^/:]*(:|$)" }
then = { decision = "allow", reason = "foo/bar hello pod" }
```

Note that `allow` covers the payload too: `kubectl exec … -- rm -rf /data`
becomes safe. Use `score = { cap = 30 }` instead if you only want to soften.

### Soften one invocation shape without touching the verb

```toml
[[rules]]
name = "debug pods are disposable"
when = { command = "kubectl", subcommand = "delete pod", arg = "debug-*" }
then = { score = { cap = 30 } }
```

### Mark your own sensitive files

```toml
[[rules]]
when = { path = ["*.myvault", "*.age", "secrets/*"] }
then = { sensitivity = "secrets" }
```

### Block something outright

```toml
[[rules]]
when = { command = ["shutdown", "reboot", "halt"] }
then = { decision = "block", reason = "not on this machine" }
```

### Decide by environment

```toml
[[rules]]
name = "nothing runs against the prod profile"
when = { command = ["deploy", "terraform"], env = { AWS_PROFILE = ["prod", "production"] } }
then = { decision = "block", reason = "prod AWS profile" }
```

`env` matches assignments written before the command on the same line
(`AWS_PROFILE=prod deploy`). It cannot see variables exported earlier in the
shell session — sh-guard only ever sees the command text.

### React to what sh-guard concluded, not to a name

```toml
[[rules]]
name = "anything deleting under my dotfiles needs a look"
when = { intent = "delete", path = 'regex:^(~|/Users/[^/]+)/\.config/' }
then = { score = { raise = 20 }, reason = "touching my dotfiles" }
```

The regex catches both `rm ~/.config/x` and `rm /Users/me/.config/x`; a glob of
`~/.config/*` would only catch the second. See
[`path` is matched as written](#path-is-matched-as-written).

### Classify SQL by the statement

```toml
[[rules]]
when = { command = ["psql", "mysql"], arg = 'regex:(?i)^.?\s*(select|explain|show)\b' }
then = { intent = "read", reversibility = "reversible" }

[[rules]]
when = { command = ["psql", "mysql"], arg = 'regex:(?i)\b(drop|truncate|delete\s+from)\b' }
then = { intent = "delete", reversibility = "irreversible" }
```

The leading `.?` absorbs the opening quote of `-c "SELECT 1"`. With these,
`psql -c "SELECT 1"` scores 5 and `psql -c "DROP TABLE t"` stays at 60.

### Scope a rule to one project

```toml
[[rules]]
when = { command = "make", project = "~/work/monorepo*" }
then = { score = { cap = 20 } }
```

---

## Debugging a rule

Run the CLI against the file on its own and read the score and reason.
`--no-default-rules` keeps your usual files out of the picture:

```bash
sh-guard --no-default-rules --rules ./rules.toml --json "kubectl delete pod web-1" | jq '{score, level, reason}'
```

Work down this list when a rule doesn't fire:

0. **Read stderr.** A syntax error, a rule with no conditions or effects, an
   invalid regex and an unrecognized vocabulary value are all reported there, naming the file
   and rule. Hooks and editors often swallow stderr, so run the CLI directly.
   To confirm a file is in effect at all, add a canary you can trigger:

   ```toml
   [[rules]]
   when = { command = "canary" }
   then = { score = { set = 42 } }
   ```

   ```bash
   sh-guard --no-default-rules --rules ./rules.toml --json canary | jq .score   # 42 = file loaded
   ```
1. **Is it a stage problem?** `intent` on a command sh-guard already knows
   never fires; `sensitivity` on a rule that also names a command never fires.
2. **Is the flag name spelled the way the command was typed?** `-n` and
   `--namespace` are different keys.
3. **Is trust blocking it?** If a project `.sh-guard.toml` is lowering a score,
   it stops at 21 and stops entirely when a severe risk factor is present. Test
   the same file with `--no-default-rules --rules` to see what it would do
   trusted.
4. **Did another rule win?** Every match applies, in order, user file last.
   `--no-default-rules --rules` isolates one file; otherwise both default
   files are in effect too.

Comparing three runs isolates it:

```bash
sh-guard --no-default-rules --json "…" | jq .score                     # no rules at all
sh-guard --no-default-rules --rules ./rules.toml --json "…" | jq .score  # this file alone
sh-guard --rules ./rules.toml --json "…" | jq .score                   # this file on top of your usual rules
```

---

## Gotchas

Collected in one place:

- One TOML syntax error discards the **whole file** (with a warning).
- `version = 2` is decorative; nothing reads it.
- `reason` on its own is not an effect; a rule with nothing else is ignored.
- `then.intent` cannot override a built-in classification.
- `then.sensitivity` needs a path-only rule.
- Flag names are exact; `-n` ≠ `--namespace`.
- `flag = { force = true }` means "present". `flag = { force = false }` does
  **not** mean "absent" — it matches nothing. There is no way to require a
  flag's absence.
- `arg` matches *any* token, including the program passed after `--`. Anchor
  with a regex when that matters.
- `reason` surfaces only for `allow` / `block`.
- `arg` tokens keep their quotes; `flag` values are trimmed of theirs.
- `path` patterns are tilde-expanded, but target paths are stored as typed.
- `allow` whitelists the whole segment, payload included.

---

## Vocabulary

### `intent`

Listed with the base weight each contributes to a score.

| Value | Weight |
|---|---|
| `info` | 0 |
| `search` | 5 |
| `read` | 10 |
| `write` | 30 |
| `package_install` | 35 |
| `git_mutation` | 35 |
| `env_modify` | 40 |
| `network` | 40 |
| `process_control` | 40 |
| `delete` | 45 |
| `execute` | 50 |
| `privilege` | 55 |

### `sensitivity`

`normal`, `config`, `protected`, `system`, `secrets`

### `reversibility`

`reversible`, `hard_to_reverse`, `irreversible`

### `risk_factor`

`recursive_delete`, `force_flag`, `broad_scope`, `secrets_exposure`,
`network_exfiltration`, `pipe_to_execution`, `command_substitution`,
`process_substitution`, `untrusted_execution`, `privilege_escalation`,
`path_injection`, `git_history_destruction`, `escapes_project_boundary`,
`shell_injection`, `zsh_module_loading`, `zsh_glob_execution`,
`obfuscated_command`, `obfuscated_exfiltration`, `command_execution`, `write`

### Score bands

| Level | Score |
|---|---|
| safe | 0–20 |
| caution | 21–50 |
| danger | 51–80 |
| critical | 81–100 |
