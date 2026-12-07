# Guard parity corpus

`guard-engine-compat-corpus.tsv` is the bash guard's parity corpus, copied
from `2AMLogic/loom` `tests/hooks/fixtures/guard-engine-compat-corpus.tsv`,
with two local changes. 113 rows that held a literal catastrophic spelling (a
remote-repo delete in prose, or a recursive rm of `/`, `~` or `$HOME`) have it
split with `{{}}`, as this repo's rules require; `{{}}` decodes to nothing, so
every decoded command is unchanged. And the last section (`source =
`loom-guard#N`) holds the rows for this repo's own issues, which loom's copy
does not have; carry it across a refresh.

- Source: the working tree of loom branch `feature/17177-guard-corpus`
  (worktree `epic-17177-corpus`), uncommitted at copy time, on base commit
  `e40c00e3f88b778a57149673fc855a0dd7121a99`. That branch adds the harvested
  rows (a harvest over the bash guard's own regression tests) and the
  `{{GONE}}` and `{{HOME}}` tokens. When it lands in loom, refresh this copy
  from the merged commit and update this note.
- sha256 of the source file as copied:
  `1e8de69956e9627bdba66ddec243425f10fe2c513d55558756bdf16ed5073991`;
  of this copy with both changes:
  `9778aa901553ce11793537ed2345807987df6aae44c112fd73c7d6ef79cb5d86`. The same
  encoding is being applied upstream; once it lands, recopy and drop this
  note.
- 4,112 data rows, the last 6 of them local. The columns, the `{{…}}`
  encoding and the status values are described in the file's own header.

Catastrophic commands stay encoded (`{{}}` splits a token, `{{NL}}` is a
newline, `{{REPO}}` the fixture's primary checkout, and so on); `tests/corpus.rs`
decodes them at run time. Never add a decoded row to this directory.

`tests/corpus.rs` runs every row through `evaluate_with` against a simulated
fixture (no filesystem access) and classifies the result. `REPORT.md` is that
classification; regenerate it with:

```sh
UPDATE_CORPUS_REPORT=1 cargo test --test corpus
```

The test fails only if an enforced (non-log) rule blocks a row the bash guard
allows (excluding `status=open-bug` rows), or if agreement drops below the
floor in `tests/corpus.rs`. It does not require 100%: the bash guard is wrong
on some rows, and some differences are by design (see `REPORT.md`).
