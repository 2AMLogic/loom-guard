# Guard parity corpus

`guard-engine-compat-corpus.tsv` is the bash guard's parity corpus, copied
from `2AMLogic/loom` `tests/hooks/fixtures/guard-engine-compat-corpus.tsv`,
with one local change: 60 rows that still held a catastrophic command, or
a recursive or forced remove, literally have its command word or flag split
with `{{}}`, as this repo's rules require. `{{}}` decodes to nothing, so
every decoded command is unchanged.

- Source: loom commit `ea1dc147506404e5db32afb73c264ee5dc736123` (`main`
  after [loom#17219](https://github.com/2AMLogic/loom/pull/17219), which
  encodes catastrophic command words at the source).
- sha256 of the source file at that commit:
  `14cbd31cc9e5c038417d07d4fac14bae84d8213d18891ff1ff40290404575e70`; of this
  file as copied, before the `loom-guard#13` rows were appended (its first
  4,131 lines):
  `54f06416c93b16c2f3b0ba6c2181d3f9fa74311bee51539ee83dec7821dfa00e`.
- The 60 rows are lines 189, 317, 352, 682, 693, 708, 725, 730, 737, 750,
  853–862, 895, 1034, 1089, 1161–1165, 1169, 1258, 1261, 1271, 2217, 2291,
  2361–2363, 2365, 2369–2374, 2377, 2379, 2393, 2395–2397, 2402, 2420, 3544,
  3604, 3644, 3822, 3878, 3880, 3884 and 4112. Loom's own check
  (`GC_FORBIDDEN_RAW` / `GC_FORBIDDEN_RE` in `tests/hooks/lib/guard-corpus.sh`)
  lets them through for two reasons. Its regex does not count `}` as a word
  boundary, so a remove right after a `{{NL}}` token is missed. And its list
  names force pushes only to `origin main` and `origin master`, so a
  force-with-lease push to `main` and a force push of `HEAD` or with no
  refspec are missed. Here `r{{}}m` and `--for{{}}ce` break them (in any
  column, notes included). When Loom encodes them too, recopy and drop this
  item.
- 4,104 data rows from Loom, then this repo's own at the end: 28 with source
  `loom-guard#13` ([loom-guard#13](https://github.com/2AMLogic/loom-guard/issues/13)),
  a here-document left open, which bash runs with a warning; 20 with
  source `loom-guard#16`
  ([loom-guard#16](https://github.com/2AMLogic/loom-guard/issues/16)), a
  delimiter holding quoted whitespace or a quote, which bash reads as the
  word after quote removal; 20 with source `loom-guard#18`
  ([loom-guard#18](https://github.com/2AMLogic/loom-guard/issues/18)), an
  ANSI-C (`$'…'`) or locale (`$"…"`) quoted delimiter in closed, mirror and
  open here-documents; 23 with source `loom-guard#34`
  ([loom-guard#34](https://github.com/2AMLogic/loom-guard/issues/34)), a
  non-ASCII `\u`/`\U` escape in an ANSI-C here-document delimiter, which bash
  decodes to UTF-8 in a UTF-8 locale and literal uppercased `\uXXXX`/`\UXXXXXXXX`
  in C/POSIX locales; and 25 with source `loom-guard#23`
  ([loom-guard#23](https://github.com/2AMLogic/loom-guard/issues/23)), a
  `cd` to a path that exists but cannot be entered (`/dev/null`, a file),
  which bash fails, keeping the cwd, and 9 with source `loom-guard#25`
  ([loom-guard#25](https://github.com/2AMLogic/loom-guard/issues/25)), a
  relative write after a `cd` that fails in a chain (a missing operand) or
  with `HOME=`/`OLDPWD=` on it. They are not in Loom's file. The
  columns, the `{{…}}` encoding and the status values are described in
  `tests/hooks/lib/guard-corpus.sh` in Loom; this file's header points there.

The eight `loom-guard#117` rows exercise standalone arithmetic commands and
arithmetic `for` headers before an ANSI-C quoted here-document. Each form
has a left-shift case and a control. Four rows end in the encoded catastrophic
command and expect its deny. The other four end in a read of a fixture
variable, which records in log mode whether the walker reached the last line.

The sixteen `loom-guard#129` rows hold the line between a file reference and
a mention after `@` in a `gh` body (`--body`, `-b` and `-f body=`), for each
of `gh-comment-body-literal-at`, `gh-edit-body-literal-at` and
`gh-api-rawfield-body-literal-at`. A file reference is one word: `-`, a
leading `/`, `~/`, `./` or `../`, or a text-file extension on its last
component. Four of the deny rows lead with a path and carry no text-file
extension, because every Loom deny row that leads with a path ends in `.md`
or `.txt` and so cannot tell a prefix from an extension. Three allow rows
hold a quoted path with a space in it (`--body "@/tmp/my review.md"`), which
the bash guard denies: here it is more than one word, so it is prose.

The 135 `loom-guard#146` rows carry Loom's disk-wide `find` rule
([loom#17847](https://github.com/2AMLogic/loom/issues/17847), on Loom's
`main` as `44239a897`) for the consumers that do not run Loom's workflow
hook. A `find` that starts at `/` or the home directory with no `-maxdepth`
of 6 or less and no `-prune` records `loom:disk-wide-find`, which ships in
`log` mode, so its 73 deny rows agree by `would`. Loom's own matching and
non-matching cases are all here. The expression is read as `find` reads it: a
predicate's operand or an `-exec` command's argument is neither a request for
help nor a bound. `-help` and `-version` stay quiet (`find` prints and exits,
so there is no walk), as does `-files0-from` (the start paths are in a file),
and a relative start path under `-execdir` or `-okdir` (the matched entry's
directory is unknown). A leading comma names a start path. A literal
`+` belongs to the child command unless it terminates a batch with `{} +`.
A `..` in a start path uses the physical parent of the directory it leaves.
This also applies to `cd -P`, `env -C`, and `sudo --chdir`. A bare start
symlink counts if `find` follows it, and a trailing slash enters the linked
directory under any link-following mode.
`$PWD` keeps the spelling bash gives it, links included, and a child shell
expands its program with the assignments its launcher gave it. Values
affected by `env -u` or `env -i` are unknown unless supplied again.
Loom judges the start path as written. Here the walker can also resolve a
tracked variable naming `/` or home, a `-maxdepth` held in a variable, and a
relative or missing start path after a `cd` to `/` or home. A command in an `ssh` remote shell walks another host's disk, and is
allowed here as Loom allows it.

After a chain whose `cd` has a missing target (`loom-guard#25`), the cwd is
either the entry directory or the target, because something the walk cannot see
may create it. A command that runs later is judged from both (`loom-guard#30`):
a relative write fires if either directory is denied, and is allowed only when
both are permitted. Row 3089 (`cd /tmp/p && g(){ echo x > "$1.gds"; }; g a`,
from Loom) carries its log-mode `would=deny` again.

Catastrophic commands stay encoded (`{{}}` splits a token, `{{NL}}` is a
newline, `{{REPO}}` the fixture's primary checkout, and so on);
`tests/support/corpus_decode.rs` decodes them at run time, for `tests/corpus.rs`
and the latency example (`examples/latency.rs`) alike. Never add a decoded row
to this directory.

`tests/corpus.rs` runs every row through `evaluate_with` against a simulated
fixture (no filesystem access) and classifies the result. `REPORT.md` is that
classification; regenerate it with:

```sh
UPDATE_CORPUS_REPORT=1 cargo test --test corpus
```

`corpus_agreement` (in `tests/corpus.rs`) renders the report once. Under
`UPDATE_CORPUS_REPORT` it writes that report to `REPORT.md` before running the
guard assertions, so the regenerated report is available if an assertion
fails. In the default mode, a stale report fails the test with the first
differing lines and the regeneration command.

The same test fails if an enforced (non-log) rule blocks a row the bash guard
allows (excluding `status=open-bug` rows), if agreement drops below the floor
in `tests/corpus.rs`, or if `gap-dispositions.tsv` is not in step with the
gaps (next section). It does not require 100%: the bash guard is wrong on
some rows, and some differences are by design (see `REPORT.md`).

## Gap dispositions

`gap-dispositions.tsv` says what each row under "Real gaps" in `REPORT.md` is.
A row is there when the Rust guard allows a row that expects ask or deny with
everything understood and no rule firing (`gap: missed`), when it enforces on
an allow row, or when it enforces at another strength (`classify` in
`tests/corpus.rs`). The report counts the gaps under each disposition and
lists them with their reason, so a reader can tell how much protection is
actually missing; a new miss is a line with a reason, not one more row in a
long list.

A data line is a disposition, the six columns that identify the corpus row
(`source`, `command`, `mounts`, `cwd`, `env`, `config`) and a short reason.
Lines that start with `#` are comments. The other columns are copied from the
corpus row byte for byte, so a row with one of the harness's mark bytes keeps
it. A `config` longer than 120 characters is written as `fnv1a:` and the 16
hex digits of its FNV-1a digest (the longest runs to 1,897). No line number is
in the key, so rows can be added to the corpus; rows that differ only in
`cwd`, `env` or `config` have different keys, and one entry covers identical
rows. `expect` values are not edited, and the agreement figure is computed as
before.

A reason says what bash does and what the walker does, in one line: for a
`real-miss`, the shape that defeats the walker.

When to use each disposition:

- `inert-data`: the words the bash guard flagged are data, and the parse
  shows that no shell or interpreter is handed them: a quoted (or
  expansion-free) here-document body or here-string that `cat`, `tee` or `gh`
  reads; a quoted `echo`, `printf` or `grep` argument; the arguments of a
  command that does not exist. Text that a shell or a program may read as code
  is not `inert-data`, even when a quote inside makes it harmless: `eval`,
  `bash -c`, `bash` on a pipe, `psql`, a repository script.
- `real-miss`: the Rust guard should fire here and does not. The rule exists
  and a shape defeats it: a command substitution inside an array subscript,
  `lastpipe`, the operand of `mapfile -t`, an empty word before a `cd`
  target, a loop variable rebound inside its own loop. Each one is input for
  its own issue; changing a rule to close it is out of this file's scope.
- `undecided`: anything that needs a decision. In practice: bash fails closed
  where the guard resolves the target and allows (two assignments to one name,
  a loop variable, a `cd` it cannot resolve); a policy the guard does not have
  (judging a function body that is never called, a here-document for an
  unknown command); a wrong-strength row; a row that depends on the bash
  harness or fixture. Use it whenever in doubt.

Classify conservatively. `corpus_agreement` fails on a gap row without an
entry, naming the row and the line to add, and on an entry that matches no gap
row, naming the entry. **A change that closes a gap removes its entry**: the
second check exists so that a stale line cannot keep reporting a gap that is
gone. After editing the file, regenerate `REPORT.md` with the command above.

`committed_corpus_holds_no_literal_catastrophic_spelling` (in
`tests/corpus.rs`) keeps this directory clean. It fails if a line of the
corpus, `REPORT.md`, `gap-dispositions.tsv` or this file holds a catastrophic
spelling, or if a corpus row trips a catastrophic-tier rule when each `{{}}`
is read as a space instead of nothing. That includes a reason: describe a
command in words (a forced remove, a bucket removal), never by its spelling.
The spellings are Loom's list with both gaps above
closed: `{{NL}}` and `{{TAB}}` are read as a newline and a tab, `{` and `}`
count as word boundaries, and any `git … push` with `--force` (with or
without `-with-lease`) or `-f` counts when it names `main`, `master` or
`HEAD`, or no refspec. `REPORT.md` quotes each command as encoded in the
corpus, never decoded, so it stays clean when the corpus is.
