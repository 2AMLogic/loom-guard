# Guard parity corpus

`guard-engine-compat-corpus.tsv` is the bash guard's parity corpus, copied
from `2AMLogic/loom` `tests/hooks/fixtures/guard-engine-compat-corpus.tsv`,
with one local change: 22 rows that still held a catastrophic command
literally have its command word or flag split with `{{}}`, as this repo's
rules require. `{{}}` decodes to nothing, so every decoded command is
unchanged.

- Source: loom commit `ea1dc147506404e5db32afb73c264ee5dc736123` (`main`
  after [loom#17219](https://github.com/2AMLogic/loom/pull/17219), which
  encodes every catastrophic command word at the source).
- sha256 of the source file at that commit:
  `14cbd31cc9e5c038417d07d4fac14bae84d8213d18891ff1ff40290404575e70`; of this
  encoded copy:
  `13a25f0f88ea8f9d1cc346b55c551fb33cef46b173430dd65d20ec5698d26672`.
- The 22 rows (lines 189, 317, 682, 725, 853–856, 860, 861, 1089,
  1161–1164, 3544, 3604, 3644, 3822, 3878, 3880 and 4112) are ones Loom's
  own check (`GC_FORBIDDEN_RAW` / `GC_FORBIDDEN_RE` in
  `tests/hooks/lib/guard-corpus.sh`) lets through: a recursive remove of `/`
  right after a `{{NL}}` token (the check does not count `}` as a word
  boundary), a force-with-lease push to `main`, and force pushes of `HEAD` or
  with no refspec. Here `r{{}}m` and `--for{{}}ce` break them. When Loom encodes them
  too, recopy and drop this item.
- 4,104 data rows. The columns, the `{{…}}` encoding and the status values are
  described in `tests/hooks/lib/guard-corpus.sh` in Loom; this file's header
  points there.

Catastrophic commands stay encoded (`{{}}` splits a token, `{{NL}}` is a
newline, `{{REPO}}` the fixture's primary checkout, and so on); `tests/corpus.rs`
decodes them at run time. Never add a decoded row to this directory.

`tests/corpus.rs` runs every row through `evaluate_with` against a simulated
fixture (no filesystem access) and classifies the result. `REPORT.md` is that
classification; regenerate it with:

```sh
UPDATE_CORPUS_REPORT=1 cargo test --test corpus
```

The agreement test fails only if an enforced (non-log) rule blocks a row the
bash guard allows (excluding `status=open-bug` rows), or if agreement drops
below the floor in `tests/corpus.rs`. It does not require 100%: the bash guard
is wrong on some rows, and some differences are by design (see `REPORT.md`).

`committed_corpus_holds_no_literal_catastrophic_spelling` (in
`tests/corpus.rs`) keeps this directory clean. It fails if a line of the
corpus, `REPORT.md` or this file matches Loom's list of catastrophic
spellings, or if a row still trips a catastrophic-tier rule when each `{{}}`
is read as a space instead of nothing (so the phrase is there without a
break).
