# Changelog

All notable changes to loom-guard are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). The section for a version becomes
its GitHub Release notes, so a tag cannot be released without one.

## [Unreleased]

## [0.3.0]

### Standalone integration

- Both hook modes now read the linked and copy Repo Skills configs before
  the legacy Loom config, with per-key precedence, worktree-to-primary
  fallback and environment overrides. The project config supplies
  `primaryCheckoutMutation` and `gitReadTree`. See the README for supported
  settings, per-rule enforcement and policies that still need Bash.
- Wrappers can request `loom-guard --verdict` schema version 1. A successful
  evaluation emits one JSON object. Accept an allow only with an understood
  parse and compatible policy. Missing or malformed hook input and evaluation
  failures give an unsuccessful exit in this mode.
  [#195](https://github.com/2AMLogic/loom-guard/issues/195)

### Fixed

- The guard checks the body of a compact negated subshell (`!(…)`) in
  Bash command position when extended globbing is off, including inside
  `function name { … }` definitions. Extended glob arguments and case
  patterns keep their glob meaning. The whole command must parse with
  extglob off before the guard judges the subshell. If extglob may be on,
  including through a `BASHOPTS` the hook inherits or one exported to a
  child Bash, the guard records the compact command as unresolved
  ([#190](https://github.com/2AMLogic/loom-guard/issues/190)).
- Here-strings and here-documents on numbered file descriptors keep their
  input available to commands inside a redirected group. A command reads
  that input when it copies the descriptor to stdin. Substitutions in a
  here-string or an unquoted here-document are checked on every descriptor.
  Each redirection is expanded with the descriptor bindings set to its left.
  [#67](https://github.com/2AMLogic/loom-guard/issues/67)
- A download piped into an ssh login shell (`curl … | ssh host`,
  `wget -O - … | ssh -p 2222 host`) no longer escapes the pipe-to-shell rule
  ([#171](https://github.com/2AMLogic/loom-guard/issues/171)). With no remote
  command, sshd starts the remote user's login shell, which reads the
  forwarded stdin as its program, one hop further than `curl … | bash`. The
  walk read that input as the shell's program (#85) and, since #91, handed
  the producer to the commands of a remote program, but recorded no shell
  for the login shell itself: the rule had nothing to take, and the verdict
  was a plain allow with `shell-stdin`. The walk now records the login shell
  on the input ssh forwards, from the stage before the ssh command, as a
  shell in a remote program is. It follows what ssh forwards: `-n`, and `-f`
  which implies it, forward nothing, and a redirect on the ssh command, on a
  group or on a function call around it, replaces the pipe. An explicit
  remote command is not the login shell, and another producer is not a
  download. The rule stays in log mode. The compatibility corpus covers these
  cases in 25 rows, the controls with the rule promoted. No rule id or config
  key changes.
- A shell that reads a descriptor saved from an outer pipe, in a later stage
  of a nested pipeline, carries the outer pipe's producer, including behind
  SSH ([#170](https://github.com/2AMLogic/loom-guard/issues/170)). Each
  descriptor keeps the producers from all reachable paths, so
  `catastrophic:curl-pipe-shell` can match regardless of branch order.
  Command and input process substitutions start with the stage's input.
  Function bodies, `eval`, and child shells see the invocation's redirects
  on every descriptor. Local stages still use the preceding stage as
  written when their input has no known producer (#76). An output process
  substitution receives its own pipe. The rule stays in log mode.
- The walker tracks what a function leaves by the status it finished with,
  and a `return` ends the function's invocation
  ([#152](https://github.com/2AMLogic/loom-guard/issues/152)). Bash runs one
  path through a function to its end: a `return` (or the last command of a
  branch) ends it there, so a definition written after the return never
  exists, and a caller joined by `&&`, by `||` or an `if` arm sees the
  definitions of the status it runs with; a later command can see either.
  The walk walked every element of a body, unioned the definitions of its
  branches and let a later unconditional definition replace the union, so
  with `report() { read -r before; }` and `setup() { return 0; report() {
  read -r after; }; }`, `true && setup; report <<<marker` gave the marker to
  both readers (bash: `before` only), and with one reader defined on each
  exit of an `if`, `setup || report <<<failure` never reached the failure
  one. Each command now reports where control goes (`Flow`: whether it goes
  on, with what status, what each `return` left, and the scope on success
  and on failure when they differ), a chain and an `if` select from it, and
  the walker walks nothing after a `return` it knows runs: in a function or
  a sourced file, on a reachable path, not in a subshell or a pipeline
  stage, not shadowed by a function of that name, and not stopped by a
  redirect that cannot be opened. Outside a function bash reports an error
  and goes on, and so does the walk. The status of a `cd` that cannot be
  entered is now its command's through a function, a group, a subshell and
  a chain, so `! cd /unenterable && x` and `true || cd /unenterable && x`
  judge `x` from where the shell is, not as if the cd had worked, and a
  condition the walk knows (`if true`) no longer leaves the branch that
  cannot run in what follows. Twenty-five `loom-guard#152` corpus rows hold
  the line: eleven `allow` rows that the walk blocked before. Of the rows
  that were there, one changes class label: 2045 (`f && { cd /tmp; } && true
  || { :; cd /usr; } && g`) now records `rm-scope-unresolved-var` with
  `rm-target` instead of `rm-scope-outside-repo` with `Understood`, because
  the call runs after either side of the `||` and the walk now sees both
  directories instead of the last one walked. It is still a log-mode `would`
  on an allow row. Agreement is 4350 of 4651 judged rows (93%). No rule id
  or config key changes.
- The guard now judges command substitutions in arithmetic expansions,
  extended test operands, and the patterns, replacements, offsets, lengths
  and indirect defaults of parameter expansions
  ([#154](https://github.com/2AMLogic/loom-guard/issues/154)).
- The `primary-checkout-mutation:*` rules no longer fire on help requests:
  `-h` or `--help` given to `git commit`, `git switch` or `git checkout`
  outside an option's value, and `-h`, `--help` or `--help=<bool>` (last one
  wins) given to `gh pr checkout`
  ([#126](https://github.com/2AMLogic/loom-guard/issues/126)).
- README "Rules": the `Toggle` column named `sql` for `sql-ddl` and
  `sql-delete-no-where`, and `cargoClean` for
  `cargo-clean-scope-outside-repo`. Neither key is read, so setting either
  to `false` in `.loom/config.json` switched nothing off. The keys are
  `sqlDdl` and `cargoCleanScope`. A test now runs a sample command for
  every rule with its family on and off under the name the README gives
  that family, so a name that reaches no family, a rule in no family that a
  family switches off, and a rules table without one row per rule each fail
  it ([#159](https://github.com/2AMLogic/loom-guard/issues/159)).

### Added

- `tests/corpus/gap-dispositions.tsv` gives each row under "Real gaps" in
  `tests/corpus/REPORT.md` a disposition and a reason
  ([#130](https://github.com/2AMLogic/loom-guard/issues/130)). Of the 165
  rows, 58 are `inert-data` (text the bash guard flagged that no shell or
  interpreter is handed), 12 are `real-miss` (a command substitution inside an
  array subscript, `lastpipe`, the operand of `mapfile -t`, an empty word
  before a `cd` target, a loop variable rebound inside its own loop) and 95
  are `undecided`. The report counts and lists the gaps under each
  disposition.
  `corpus_agreement` fails on a gap row without an entry, naming the row and
  the line to add, and on an entry that matches no gap row, so a change that
  closes a gap removes its entry. An entry identifies its row by the source,
  command, mounts, cwd, env and config columns (a long config as an FNV-1a
  digest), never by its line. No `expect` value and no class changes, and the
  agreement figure stays at 4305 of 4606 judged rows (93%). The
  literal-spelling check reads the new file too, reasons included.

### Removed

- `parse::parse_program` is no longer part of the public API; it is compiled
  for tests only. It read here-document delimiters under the UTF-8 locale
  alone, while evaluation judges every reading
  ([#136](https://github.com/2AMLogic/loom-guard/issues/136)). No verdict,
  rule id or config key changes.

- `parse::Part::Opaque` is a unit variant, and `parse::Node::Opaque` keeps
  only its `words`. The construct labels they carried (`"arithmetic"`,
  `"case-value"`, `"special-parameter"`, …) were never read: the walker
  judges an `Opaque` node's words without looking at a label, and the
  construct classes in `Verdict.unresolved` come from the walker alone
  ([#150](https://github.com/2AMLogic/loom-guard/issues/150)). No verdict,
  rule id, `unresolved` class or config key changes.

- `walk::Invocation.runtime_args` is removed. It was set for `xargs` and
  `find -exec` and never read, so it suggested a difference in treatment
  that no rule makes
  ([#135](https://github.com/2AMLogic/loom-guard/issues/135)). No verdict,
  rule id or config key changes.

### Fixed

- A download piped into a shell behind ssh (`curl … | ssh host 'bash'`,
  `wget … | ssh host sh`) no longer escapes the pipe-to-shell rule
  ([#91](https://github.com/2AMLogic/loom-guard/issues/91)). ssh hands its
  stdin to the remote program, so a shell there reads what was piped in, one
  hop further than `curl … | bash`. The walk gave the remote scope the
  command's stdin (#85) but not the name of the stage before the ssh command:
  the remote shell had `piped_from = None`, and the verdict was a plain allow
  where the local pipeline records `catastrophic:curl-pipe-shell`. The
  producer now reaches every command in the remote program with the feed, as
  it does through a compound pipeline stage, and through a second hop. It
  follows what ssh forwards: `-n`, and `-f` which implies it, forward
  nothing, and a redirect on the ssh command replaces the pipe. A later stage
  of a pipeline inside the remote program keeps the producer it reads, and
  the first stage keeps the one ssh forwarded. Inside the remote program the
  producer follows fd 0: a redirect on the shell, on a group or a function
  call around it, a remote `exec`, an `xargs` that takes the pipe and ssh's
  `-o StdinNull=yes` all drop it. A saved descriptor follows the bindings from
  reachable branches and chains. A group's redirects apply while its body runs.
  The rule stays in log mode. The first command of a nested local pipeline
  inherits the outer producer while it reads that pipe. SSH recognizes clustered
  `-o` settings, including quoted or commented values, and treats
  `ForkAfterAuthentication=yes` like `-f`. It skips the remote program with
  `-G`, `-N` or `SessionType=none`. A call's descriptor redirects hold
  while the function body runs. A remote background command reads `/dev/null`
  by default and can restore the forwarded pipe from a saved descriptor. A
  function defined on several branches leaves the descriptors its bodies leave,
  not the ones from before the call.
  The compatibility corpus covers these cases in 64 rows.
- A download piped into a shell through `su` (`curl … | su -c 'bash'`,
  `curl … | su`, `wget … | sudo su -`) no longer escapes the pipe-to-shell rule
  ([#172](https://github.com/2AMLogic/loom-guard/issues/172)). su hands its
  stdin to what it runs: the shell running the program of `-c` (also
  `--command` and `--session-command`, in a cluster like `-lc`, past the
  user), or, with no `-c`, the shell itself, reading its program from stdin
  as `curl … | bash` does. The walk gave the program the command's stdin
  (#80) but not the name of the stage before the su command, and a bare `su`
  named no shell at all, so both recorded `shell-stdin` with no rule. The
  producer now reaches the program with the feed, as it does through an ssh
  remote program, and follows fd 0 inside it: a redirect on the su command,
  on the shell in the program, an `exec`, or an `xargs` that takes the pipe
  all drop it. With no `-c`, the shell su starts is a command of its own,
  as the root shell of `sudo -s` is. The executable su selects decides what
  reads the pipe: the one `-s` names, `$SHELL` where `-p` keeps the
  environment (the request now carries `SHELL`), else the user's shell,
  which stands as `sh`. That executable takes `-c` and the program, so
  `su -s /bin/echo -c bash` runs no shell. Where the selection cannot be
  read, `su-shell` is recorded and the rule does not fire. Options are read
  as util-linux 2.39 reads them: abbreviated long options count, and an
  unknown or ambiguous one (`-C` among them), `--help` and `--version` end su
  before it runs anything. The rule stays in log mode. The compatibility
  corpus covers these cases in 55 rows.

- `force-op:protected` judges a force push by the branches its refspecs name,
  not by the branch checked out
  ([#127](https://github.com/2AMLogic/loom-guard/issues/127)). Under
  `forceScope: protected`, a push naming working branches recorded
  `force-op:protected` from `main`, and a push naming the default branch
  recorded nothing from a worktree. The check now takes each refspec's
  destination: a protected branch records `force-op:protected`; a destination
  that names no single branch records `force-op:detached` (a word the walk
  cannot resolve, a pattern, or the matching refspec `:`); anything else
  records nothing. `heads/main` reads as `main`. A push with no refspec and
  `git reset --hard` still take the checked-out branch. `LOOM_DEFAULT_BRANCH`
  joins `REQUEST_ENV` and names one more protected branch for this check, and
  the branch `origin/HEAD` names is protected too. The catastrophic tier reads
  the same destinations as before, so no row that reached it changes its
  decision, and `forceScope: all` and `off` are unchanged. The rule stays in
  log mode. 8 corpus rows leave "would fire" and 1 leaves "Real gaps".

- `gh-comment-body-literal-at`, `gh-edit-body-literal-at` and
  `gh-api-rawfield-body-literal-at` fire only when the value after `@` names
  a file, or is `-` for stdin, and stay quiet on a mention
  ([#129](https://github.com/2AMLogic/loom-guard/issues/129)). Each fired on
  any `--body`, `-b` or `-f body=` value that began with `@`, so
  `gh pr comment 1 --body "@reviewer this looks good"` was logged
  `would = deny`. A file reference is now one word: `-`, a leading `/`, `~/`,
  `./` or `../`, or a text-file extension on its last component, which is the
  bash guard's `GH_AT_PATHISH` line. The seven corpus rows that carried the
  false positive now agree with no rule firing, and every deny row for the
  three rules still fires. One deliberate difference from the bash guard: a
  quoted path with a space in it (`--body "@/tmp/my review.md"`) is more than
  one word, so it is quiet, where it fired before and the bash guard denies
  it. No corpus row covered that case before; three `allow` rows record the
  choice. No rule id, mode or message change; all three rules stay in log
  mode. 16 corpus rows.

## [0.2.0] - 2026-12-24

### Fixed

- The nesting scanner recognizes left shifts in Bash arithmetic commands and
  arithmetic `for` headers. It preserves the boundaries of later commands and
  here-documents, including when a later command exceeds the nesting limit.
  ([#117](https://github.com/2AMLogic/loom-guard/issues/117))

- `ask:ssh-key-read` asks for any file directly under `.ssh/` that is not on
  the allowlist, and `ask:printenv-secret` matches a `KEY` inside a variable
  name and spares a `*_MODE` pointer
  ([#103](https://github.com/2AMLogic/loom-guard/issues/103)). The bash guard
  asks for `cat` of anything under `.ssh/` except `config`, `known_hosts`,
  `known_hosts.old` and `authorized_keys`, which hold no key material
  ([loom#5824](https://github.com/2AMLogic/loom/issues/5824)). The rule asked
  for three name patterns only (`id_*`, `*.pem`, `*.key`), so a key with a
  custom name (`cat ~/.ssh/deploy_prod`) and any unrecognised file
  (`cat ~/.ssh/notes.txt`) were allowed. It now asks for every file directly
  under `.ssh/` except a public key (`*.pub`), `config`, `authorized_keys`,
  `authorized_keys2`, `known_hosts` and `known_hosts.*`. The bash guard also
  asks for a `printenv` of any variable with `KEY` in its name
  ([loom#6245](https://github.com/2AMLogic/loom/issues/6245)); the rule
  matched `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` and a trailing `_KEY` only,
  so `printenv ACCOUNT_KEY_PROD` was allowed. A `KEY` between underscores, a
  leading `KEY_` and a bare `KEY` now match. `_MODE` joins the pointer
  suffixes (`_NAME`, `_ID`, `_PATH`, …) that spare a name, so
  `printenv LOOM_TOKEN_MODE` and `printenv KEY_NAME` are quiet where the
  first was logged `would = ask`, and `printenv LOOM_TOKEN_NAME_BACKUP` still
  asks. No rule id, mode or tier change; both rules stay in log mode.
  3 corpus rows.
- A shell inside the program of `bash -c '…'`, of `eval '…'`, of `su -c '…'`
  or of a script the command wrote is walked with the stdin of that command
  ([#80](https://github.com/2AMLogic/loom-guard/issues/80)). Bash runs such a
  program with the command's own stdin, a pipe or a redirect on it, as
  `echo '…' | bash` runs what was piped in. The walk installed that input for
  the program only when the caller already tracked fd 0. With none tracked, a
  shell in the program read nothing, and the verdict was a confident allow
  with the program unjudged, the catastrophic tier included; a bare `exec` on
  stdin inside an `eval` that had its own input also rebound the caller's fd
  0 for the rest of the command, so a later shell was judged on input it does
  not read. The input now reaches every command in the program, including
  through an `if`, a `case` arm, a loop or a chain; a redirect on stdin or a
  pipe inside the program still replaces it; and the caller's fd 0 is back
  after the command, tracked or not. A shell reading its program from stdin
  (`bash <<'EOF'`) still keeps fd 0 off its own commands. No rule id, mode or
  tier change. 28 corpus rows.
- A shell in the remote program of `ssh host '…'` is walked with the stdin
  of that command
  ([#85](https://github.com/2AMLogic/loom-guard/issues/85)). ssh hands its
  stdin to the remote command, so `cmd | ssh host 'bash'` and
  `ssh host bash <<<'…'` run what was piped in or redirected, as `cmd | bash`
  does. The walk ran the remote program on a scope that tracked no
  descriptor: the shell read nothing, and what the command fed it went
  unjudged, the catastrophic tier included, with the verdict saying
  `parse=understood`. The input now reaches every command in the remote
  program, including through an `if`, a `case` arm, a loop or a chain; a
  redirect on stdin or a pipe inside the program still replaces it. `-n`,
  and `-f` which implies it, read `/dev/null` instead, so nothing is
  forwarded: neither to a remote command, nor to the login shell of
  `ssh -n host <<'EOF'`, whose document the walk read as a program before.
  `ssh host <<'EOF'` without `-n` stays a program read from stdin. No rule
  id, mode or tier change. 27 corpus rows.
- A shell inside an `if`, a `case`, a `for` loop or an `&&`/`||` chain that
  is a pipeline stage is fed what was piped in
  ([#73](https://github.com/2AMLogic/loom-guard/issues/73)). Bash runs a
  compound command that is a pipeline stage with the pipe on its stdin, and
  so does every command inside it: `echo '…' | if true; then bash; fi` runs
  what was piped in, as `echo '…' | { true; bash; }` does. The walk handed
  such a stage its feed, but an `&&`/`||` chain, an `if`/`case` arm or loop
  body and a `for` loop did not pass it on: the shell read nothing, and the
  verdict was a confident allow with the body unjudged, the catastrophic
  tier included; a feed the guard cannot read was not even recorded as
  `shell-stdin`. The feed now reaches every command in the stage, as it
  already did through a brace group, a subshell and a background job, and a
  here-document on such a compound command (`if …; fi <<'EOF'`) feeds its
  body the same way. A redirection naming stdin inside the branch replaces
  the pipe for the command and its nested execution. Later commands in the
  branch still see the enclosing stdin. No rule id, mode or tier change.
  20 corpus rows.
- A download piped into a shell through a compound pipeline stage
  (`curl … | { bash; }`, `curl … | ( bash )`, `curl … | if true; then bash;
  fi`) no longer escapes the pipe-to-shell rule
  ([#76](https://github.com/2AMLogic/loom-guard/issues/76)). Bash runs a
  compound command that is a pipeline stage with the pipe on its stdin, and so
  does every command inside it. The walk gave such a stage its feed but not the
  name of the stage before it: `piped_from` was set on a simple stage only, so
  the group form recorded `shell-stdin` without the rule the direct form
  carries (`would=deny`), and the `if` form recorded nothing at all. The name
  now travels with the feed through a group, a subshell, a background job, a
  chain, an `if`, a `case` arm, a loop and the stage's own redirects. A later
  stage of a pipeline inside the group, an output process substitution and a
  command after the pipeline (`a | b && c` is a list) keep the producer they
  read. No rule id, mode or tier change; the rule stays in log mode.
  27 corpus rows.
- A download piped into a shell through a shell function (`f() { bash; };
  curl … | f`, `f() { bash; }; curl … | { f; }`) no longer escapes the
  pipe-to-shell rule
  ([#81](https://github.com/2AMLogic/loom-guard/issues/81)). Bash runs a
  function called as a pipeline stage in the caller's shell, with the pipe on
  the call's stdin, so the shell in its body reads what was piped in. The walk
  set `piped_from` on the call but handed the body `None`, so the rule did not
  fire where it does for `curl … | bash` and, since #76, for
  `curl … | { bash; }`. The call's producer now reaches every command in the
  body, as it does through a compound stage, and through a function the body
  calls. A later stage of a pipeline inside the body keeps the producer it
  reads, and a call that is not a later pipeline stage has none. No rule id,
  mode or tier change; the rule stays in log mode. 22 corpus rows.
- A named-fd here-document duped onto stdin (`{f}<<'EOF' bash <&$f`) no longer
  leaves its body unjudged
  ([#63](https://github.com/2AMLogic/loom-guard/issues/63)). Bash allocates
  an fd for `{f}<<'EOF'` and stores its number in `f`; a later `<&$f` (or
  `0<&$f`) in the same command dupes it onto stdin, so bash reads the body.
  The walk kept that body off stdin, as it must without the dup, and never
  reconnected the two: the verdict was a confident allow with the payload
  unjudged. The redirects of a command are now matched on their own list: a
  `<<` here-document or `<<<` here-string on `{var}` (or `{var[0]}`, which
  `$var` reads), followed by a `<&$var` onto fd 0, feeds its text to the
  command. Duplicating into a second named fd preserves the input for a
  later dup onto stdin. A dup that comes first, names an unrelated variable
  or never reaches stdin leaves the body unread. The same holds when a later
  redirect replaces the input, the variable is readonly, or the dup reads a
  different array element from the one assigned. A later redirect of fd 0
  (`<&$g` from an empty file, `0<>file`, `<&3`, `<&-`, `< <(cmd)`) drops the
  body even when what it reads is unknown; a redirect of another fd keeps it.
  A numeric dup of fd 0 onto itself, or an output redirect whose target is a
  process substitution, keeps the input; a `{var[n]}` whose subscript might be
  0 drops the old text. Later redirect operands see the descriptor assignment,
  so a here-string cannot run the variable's former value as a command.
  Ordinary command arguments still expand before the redirects. 35 corpus rows.
- A redirection on a pipeline's group or subshell stage no longer hides the
  body of a shell in it
  ([#69](https://github.com/2AMLogic/loom-guard/issues/69)). A compound
  command with its own redirections (`{ …; } > f`, `( … ) > f`) was walked
  with what its redirection list set on fd 0 and nothing else, so any
  redirection that was not on stdin threw the pipe away: `echo '…' | { bash; }
  >/dev/null` and `echo '…' | ( sh ) 2>/dev/null` ran the body in the shell
  and the guard judged nothing, the catastrophic tier included, with
  `parse=understood`. The walker now applies redirections in order. Redirecting
  only stdout or stderr leaves the pipe on stdin. Opening a file on fd 0
  (including `<> f`), closing it, or replacing it with a document, a
  descriptor copy, or a process substitution changes what the body reads.
  A saved copy of the pipe can be restored by a later redirection. The same
  handling applies inside output process substitutions. A group that copies or
  moves fd 0 onto itself (`0<&0-`, or `0<&$z` with `z=0`) changes nothing in
  Bash, so an `exec` inside it still replaces stdin for the reader that
  follows; the walk no longer restores the stale pipe. 36 corpus rows.
- A here-document on a numbered fd, copied onto stdin (`3<<'EOF' bash <&3`),
  or bound by `exec` for a later command (`exec 3<<'EOF' … ; bash <&3`), no
  longer leaves its body unjudged
  ([#65](https://github.com/2AMLogic/loom-guard/issues/65)). Bash copies fd
  3 onto stdin with `<&3` (also `0<&3`), so the shell reads the document; a
  bare `exec 3<<'EOF'` keeps the fd open for the rest of the shell. The
  parser kept neither descriptor of a `<&N` (nor the fd of a `<<<`), and the
  walk skipped the dup and every document on an fd other than 0: the verdict
  was a confident allow with the body unjudged, and `bash <&3` recorded not
  even `shell-stdin` where `bash </file` does. A dup is now resolved in
  redirect order: it copies what an earlier redirect of the same command, or
  a bare `exec` in this shell, bound its source to (the text of a `<<` or
  `<<<`), else stdin is unknown and `shell-stdin` is recorded. A later
  redirect on the same fd or on stdin, a dup that comes first, a descriptor
  moved away (`<&3-`), and a binding made in a child shell, behind `builtin
  exec`, or in a branch that may not have run all leave stdin unread.
  17 corpus rows.
- A `{var}>file` redirection after a compound command no longer makes the
  whole line a syntax error
  ([#59](https://github.com/2AMLogic/loom-guard/issues/59)). `brush-parser`
  0.5.0 takes only a number before a redirection operator, so `{ :; }
  {fd}>out`, the common `while read -r line; do …; done {fd}<file`, and
  every other compound command followed by `{var}>…` failed to parse
  (`parse=failed`), and nothing on the line was judged, the catastrophic
  tier included. Bash reads `{var}` as a redirection's prefix wherever a
  redirection may stand. After a parse error the guard now parses the line
  once more with every such word blanked (same length, so every offset
  holds) and gives each redirection its variable back: its target is still
  a write, it is never stdin, and bash overwrites the variable with the fd
  number before the compound command runs, in the shell that runs it (a
  subshell's named fd does not reach past it). A line bash rejects itself
  (`{f}> {g}>out`, where `{g}>` is a redirection and not a filename) keeps
  the parse error. 39 corpus rows.
- A `{var}>file` redirection (bash's named file descriptor) no longer shifts
  the command or feeds a shell's stdin
  ([#57](https://github.com/2AMLogic/loom-guard/issues/57)). Bash 4.1+
  allocates an fd (10 or above) for `{f}>out`, `{f}<file`, `{f}<<'EOF'` and
  the like when the operator follows the braces directly, and stores its
  number in `f`. `brush-parser` 0.5.0 lexes no such prefix, so `{f}` came
  out as a word: `{f}>out bash <<'EOF'` ran a command named `{f}` with
  `bash` for an argument and the body was never judged, `timeout {f}>out 5
  git …` peeled `timeout` down to `5`, and `{f}<<'EOF' bash` fed the
  heredoc to bash as stdin. The parser now reads a `{name}` or
  `{name[subscript]}` word (braces unquoted) that abuts a redirection
  carrying no fd number as that redirection, wherever it stands: its target
  is still a write target, the substitutions in its subscript still run, and
  it is never stdin. Bash overwrites the variable once the command's words
  are expanded, and the walk forgets its old value then. To make up for the
  leftover words, `writer_operands` had been dropping every `{alnum}`
  operand, which hid literal files such as `touch {foo}` (and `{1}`, which
  is never a named fd); that filter is gone. After a leading named fd,
  assignment-shaped words remain operands once the command name appears.
  42 corpus rows.
- A non-ASCII `\u`/`\U` escape in an ANSI-C (`$'…'`) here-document delimiter no
  longer hides commands in a non-UTF-8 locale or silently picks a single
  terminator ([#34](https://github.com/2AMLogic/loom-guard/issues/34)). Bash
  decodes non-ASCII `\u`/`\U` codepoints (`0x80..=0x7fffffff`) to UTF-8 in a
  UTF-8 locale and to literal uppercased `\uXXXX`/`\UXXXXXXXX` in `C`/`POSIX`
  locales (and emits nothing for values above `0x7fffffff` in both). When a
  here-document delimiter carries a matchable non-ASCII `\u`/`\U` escape, the
  guard now judges both candidate terminators (plus a per-document match pass
  for mixed-locale multi-heredoc scripts), records `heredoc-locale-delim` with
  `parse=unresolved` whenever a candidate parses cleanly (`parse=failed` only
  when all candidates fail, [#39](https://github.com/2AMLogic/loom-guard/issues/39)),
  enforces the catastrophic tier on commands
  after either terminator, and logs-and-allows non-catastrophic rules; nested
  payloads (`bash -c`, `eval`, backticks) judge both candidates too. ASCII
  `\u`/`\U`, `\x`, and octal escapes remain locale-independent and
  `parse=understood`. 19 corpus rows.
- An ANSI-C (`$'…'`) or locale (`$"…"`) quoted here-document delimiter no
  longer hides commands after a closed document from judgment, nor closes the
  body at a `$`-prefixed line bash treats as prose
  ([#18](https://github.com/2AMLogic/loom-guard/issues/18)). Bash applies
  ANSI-C quoting to `$'…'` (and drops `$` on `$"…"`) in a here-document
  delimiter, so `cat <<$'E F'` wants `E F`, not `$E F`. `brush-parser` 0.5.0
  `unquote_str` leaves the leading `$` and does not decode ANSI-C escapes, so
  a closed document hid every command after `E F` as body prose with
  `parse=failed`, while a body line `$E F` closed the document prematurely.
  The scanner now reads `$'…'` (with bash's ANSI-C escapes) and `$"…"` in
  here-document delimiters (as well as `$'…'` and `${…}` in surrounding code),
  and `parse::parse_program` normalizes those delimiter pieces to single-quoted
  equivalents that `brush-parser` unquotes to bash's delimiter (with a
  synthetic unmatchable marker when the decoded delimiter holds a newline or
  non-UTF-8 bytes). Closed documents parse with `parse=understood`, mirror
  `$E F` lines stay body prose, open documents stay judged, and unterminated
  ANSI-C quotes remain syntax errors. 20 corpus rows.
- A write through a symlink to a directory below the primary checkout's root
  is now judged by where it lands
  ([#24](https://github.com/2AMLogic/loom-guard/issues/24)).
  `FsProbe::repo_of` resolves the deepest existing ancestor of the target
  before looking for `.git`, and a `cd` into such a link tracks the physical
  directory for relative paths, while `cd ..` still pops the spelled path, as
  bash's builtin does; `OLDPWD`, `pushd` and `popd` remember that spelled
  path too, so `cd -` / `popd` / a bare `pushd` restore it. A link to a path outside every
  checkout still allows. `rm-scope-outside-repo` and
  `cargo-clean-scope-outside-repo` compare an operand's spelling and where it
  lands against the (now physical) `RepoInfo::primary`, so an in-repo path no
  longer fires when the session cwd is spelled through a link to the checkout.
- A `cd` to a path that exists but cannot be entered is no longer tracked as
  a successful directory change
  ([#23](https://github.com/2AMLogic/loom-guard/issues/23)). Bash fails such
  a `cd` (`/dev/null`, a regular file, a directory the process may not
  search) and keeps the cwd, so a relative write after it lands where the
  session started. The guard adopted the operand as the cwd whenever it
  existed and judged the write from there: `cd /dev/null; echo hi > out.log`
  in a primary checkout was allowed, with `parse=understood`, while bash
  wrote into the checkout. A `cd` operand is now adopted only if it is a
  directory the process can enter, which the kernel is asked for the guard's
  own credentials (the hook runs as the session's user). Any other path that
  exists leaves the cwd unchanged; a missing one is still unresolved. In an
  `&&`/`||` chain the operator is now kept, which the parser used to drop, and
  whatever such a `cd` is the last command of has failed: the `cd` itself, a
  brace group, a subshell, a function or an `eval`. What is joined to it by
  `&&` never runs and is judged as if the `cd` had worked. What is joined by
  `||` runs in the directory the session is still in, and so does what
  follows the chain. 25 corpus rows.
- A here-document delimiter holding quoted whitespace or a quote no longer
  hides the commands after it from judgment
  ([#16](https://github.com/2AMLogic/loom-guard/issues/16)). Bash takes the
  delimiter as the word after quote removal, so `cat <<'E F'` delimits with
  `E F` and runs the commands after it, warning only. The scanner read the
  word cut at the first blank (`E`), so the line it appended to close the
  body was not the one bash wanted, the document stayed open for the parser
  and nothing on the line was judged: `cat <<'E F'` followed by a recursive
  remove of `/` was allowed with `parse=failed` while bash ran the remove.
  The scanner now reads the delimiter as bash does, through `'…'`, `"…"` and
  a backslash, so `<<'E F'`, `<<"E F"`, `<<E\ F`, `<<'E'\''F'`, `<<E'F G'`
  and `<<'E<TAB>F'` are judged like `<<E`. A document closed by a line
  holding such a delimiter parses too, so the commands after that line are
  judged as code. A quote left open in the delimiter is a syntax error for
  bash, and still judges nothing. 20 corpus rows.
- A here-document left open no longer hides the commands around it from
  judgment ([#13](https://github.com/2AMLogic/loom-guard/issues/13)). Bash
  does not treat a `<<WORD` with no delimiter line as an error: it warns,
  reads the body to the end of the input and runs the commands. The parser
  rejects the whole command, so `<<E` followed by a recursive remove of `/`
  was allowed with `parse=failed` while bash ran the remove. After a parse
  error the guard now judges the command with each open here-document closed
  at the end of the input, as bash reads it. The commands on the line and
  before it are judged with their `cd`s and assignments, and the body lines
  stay prose, judged only where a shell or a substitution runs them. The
  verdict still records `parse=failed`, and only catastrophic-tier rules
  enforce. A real syntax error still judges only the whole lines before it,
  since bash stops there. A delimiter that is empty once its quotes are
  removed (`<<''`, ended by an empty line) is read the same way. In the
  parity corpus, 18 of Loom's rows with an open document (`#17062`, `#17071`,
  `#17088`, `#17089`, `#17105`, `#17178`) move from "unresolved, allowed" to
  agreement through a log-mode `would`.
- A bracket inside a double-quoted string no longer counts toward the nesting
  cap ([#11](https://github.com/2AMLogic/loom-guard/issues/11)). Before, a run
  of more than 200 `(` inside `"…"` left the scanner's depth raised after the
  closing quote, so every command after it was treated as part of an
  over-deep block and allowed unjudged with `parse=failed`. The scanner now
  reads the quoting as the shell does: a bracket inside `'…'` or `"…"` is
  text. Code put inside a quote (`"$( { … } )"`, `` "`{ … }`" ``) and a
  `${…}` still nest, and are cut where the quote opens, so the text before
  them is still judged.
- `$((…))` is read as arithmetic, so its `<<` is a shift, not a heredoc.
  Before, the lines after `echo $((1<<2))` were skipped as a heredoc body up
  to a line holding only `2`, and a block nested past the cap there was never
  counted. Its parentheses do not nest either, unquoted or inside double
  quotes. A `#` right after `))` is part of the word, as in bash, not a
  comment.
- `tests/corpus/REPORT.md` is checked out with LF line endings
  (`.gitattributes`), so the byte-for-byte comparison in
  `committed_report_matches_corpus` does not fail on a checkout that converts
  line endings ([#83](https://github.com/2AMLogic/loom-guard/issues/83)).

### Added

- Rule `stash-scope:worktree-create` (standard tier, `log` mode, would deny,
  `stashScope` toggle): a raw stash created from the linked worktree of a
  numbered issue is logged with a deny
  ([#102](https://github.com/2AMLogic/loom-guard/issues/102)). `refs/stash`
  is one stack shared by every linked worktree, so an entry created there is
  one another worktree's `pop` or `drop` can take; the bash guard denies the
  create ([loom#5754](https://github.com/2AMLogic/loom/issues/5754)) and
  names `worktree.sh stash-push <N>`, which never touches `refs/stash`. The
  Rust guard judged only that recovery half, so `git stash`,
  `git stash push …`, `git stash save …` and a create spelled with options
  only (`git stash -u`, `git stash -m wip`) went unrecorded. The rule fires
  where that replacement can be named: a linked worktree whose directory is
  `issue-<N>`, in a repository with managed worktrees. It does not fire in
  the primary checkout, in a linked worktree with no issue number in its
  name, for `apply`, `list`, `show`, `create`, `branch`, `store` or
  `-h`/`--help`, or from a cwd the guard cannot resolve. The family opt-out
  (`guards.stashScope: false`, `LOOM_GUARD_STASH_SCOPE=0`) switches it off
  with the other `stash-scope` rules.
  `git stash` now reads `-m`, `--message` and `--pathspec-from-file` as
  taking a value, so `git stash -m wip` is not read as the subcommand `wip`.
  A command that creates and then recovers (`git stash && <check>;
  git stash pop`) records the create's deny, where it recorded the pop's ask.
  `--help-all`, `--git-completion-helper` and `--git-completion-helper-all`
  are read-only queries, so they are not creates either. Git's global help,
  version, path and command-listing queries also exit before a stash can run.
  No existing rule id, mode or tier changes. 10 corpus rows: `stash-scope`
  agrees on 96 of the 99 original rows, against 86 (102 of 105 with the six
  grouped-option and global-query rows added later).

## [0.1.1] - 2026-12-07

### Fixed

- A command after a block nested past the cap (200 levels) is judged again
  ([#5](https://github.com/2AMLogic/loom-guard/issues/5)). Before, only the
  text before the outermost too-deep construct was judged, and everything
  after it was allowed. Now the nesting scanner also splits the command into
  top-level segments, at newlines and at the control operators `;`, `&`, `|`,
  `&&`, `||`, `|&`, `;;` and `;&` met at nesting depth zero, outside quotes,
  escapes and comments (the `&` of `>&`, `<&` and `&>`, and the `|` of `>|`,
  are redirections and do not split). A segment that nests past the cap is cut
  where its outermost too-deep construct starts, keeping the text before it
  (`:` if none); every other segment, and every separator, is kept as written.
  The result is parsed and judged as one command, so a `cd` or an assignment
  before the deep block still applies after it. If that does not parse, it is
  parsed again with each over-deep segment replaced by `:` whole, and then the
  whole-line fallback runs. As before, the verdict records `parse=failed` and
  `nesting-depth`, and only catastrophic-tier rules enforce. Still allowed
  unjudged: commands inside the deep block or after it in the same segment,
  and everything after a block that is never closed.
- The nesting scanner skips heredoc bodies (from the newline after `<<WORD`
  or `<<-WORD` to the line holding only `WORD`; `<<<` is a here-string), and
  keeps each body in the segment of the command that opens it. An apostrophe
  in a body no longer opens a quote that hides a deep block after it, and a
  heredoc opened inside a cut block has its body cut with it.
- No input can overflow the parser's stack. Besides the nesting cap, the text
  handed to the parser holds at most 20,000 openers (`{`, `(`, and the words
  `if`, `while`, `until`, `for`, `case` and `select`), counted blind to quotes,
  comments and heredocs. A command over that budget goes through the same
  segment path: segments are kept in order while they fit, and a segment
  that does not fit is replaced by `:`; the verdict records `parse=failed`
  and `nesting-depth`. Before, a block 100,000 levels deep after a heredoc
  holding an apostrophe aborted the process (SIGABRT) in both hook and
  `--verdict` modes.

### Changed

- The parity corpus is recopied from Loom commit `ea1dc14`, after
  [loom#17219](https://github.com/2AMLogic/loom/pull/17219) encoded
  catastrophic command words at the source
  ([#4](https://github.com/2AMLogic/loom-guard/issues/4)). It has 4,104 rows;
  agreement is 3,746 of 4,095 judged rows (91%), against 3,748 of 4,097 for
  the copy it replaces. 60 rows that Loom's own check still lets through (a
  recursive or forced remove right after `{{NL}}`, and force pushes of `main` with
  `-with-lease`, of `HEAD` or with no refspec) are encoded here;
  `tests/corpus/README.md` lists them and both sha256 sums.

### Added

- Test `committed_corpus_holds_no_literal_catastrophic_spelling`: it fails if
  a line of the corpus, `REPORT.md` or the corpus README holds a catastrophic
  spelling (Loom's list, with `{` and `}` as word boundaries, `{{NL}}` read
  as a newline, and any forced `git push` of `main`, `master`, `HEAD` or no
  refspec), or if a corpus row trips a catastrophic-tier rule when each `{{}}`
  is read as a space rather than nothing
  ([#4](https://github.com/2AMLogic/loom-guard/issues/4)).

## [0.1.0] - 2026-12-07

First release: the Rust guard, ready to run in shadow mode next to the bash
guards ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).

### Added

- Guard engine: commands are parsed with `brush-parser` (loom ADR 0028), and
  every simple command that would run is walked, including substitutions,
  `bash -c` and `eval` payloads, wrapper commands and `cd` tracking. As
  shipped, the guard does not deny on a guess. A target it cannot resolve is
  matched only by `log`-mode rules (`rm-scope-unresolved-var`,
  `worktree-write-confinement-unresolved-var`). When parsing fails, the guard
  judges the longest run of whole lines that parses, and only catastrophic-tier
  matches there can deny. Every other match drops to `log`. The verdict records
  the parse status.
- 61 rules with stable ids. Only the catastrophic tier is enforced: removing
  `/`, the home directory, the repo root or `.git`; wiping a disk;
  force-pushing the default branch (an implicit push to it asks); deleting a
  repository. Every other rule runs in `log` mode and records what it would
  have done.
- Hook binary: reads Claude Code `PreToolUse` JSON, prints nothing on allow,
  always exits 0, and caps nesting depth so deep input cannot crash it.
- Parity corpus (4,097 judged rows, 91% agreement with the bash guard's
  expectations), with a report and a cold-start latency harness: p99 2.6 ms on
  an M3 Ultra (measured on #3; not recorded in the tree).
- Release workflow: a `v*` tag builds static musl binaries for x86_64 and
  arm64 Linux and a binary for Apple-silicon macOS, and publishes them as
  `loom-guard-<target>.tar.gz` with a `SHA256SUMS` file
  ([loom#17177](https://github.com/2AMLogic/loom/issues/17177)).
- README "Install": the download and verify steps an installer implements.
