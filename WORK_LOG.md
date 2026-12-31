# Work Log

Chronological record of merged PRs and closed issues, maintained by the Guide role.

<!-- Maintained automatically by the Guide triage agent. Manual edits are fine but may be overwritten. -->

## Archives

_None yet._

## Entries

### 2026-12-31

- **PR #209**: Narrow Stdin::join to two inputs
- **PR #208**: Share one parity corpus TSV reader between the test and latency benchmark
- **PR #207**: Build normalized paths in the output buffer
- **Issue #189** (closed): Narrow Stdin::join to its two-input contract
- **Issue #192** (closed): Share one parity corpus TSV reader between the test and latency benchmark
- **Issue #204** (closed): Build normalized paths without a temporary component vector

### 2026-12-30

- **PR #205**: Carry resolved rules through hit collection
- **PR #202**: Apply only the last env -C against env's starting cwd
- **PR #193**: Judge a compact `!(cmd)` as a negated subshell
- **Issue #160** (closed): Carry resolved rules through hit collection
- **Issue #200** (closed): Repeated env -C chains directories: wrong verdicts and quadratic time in peel_env
- **Issue #190** (closed): `!(cmd)` with no space is allowed, so catastrophic-tier rules miss a negated subshell

### 2026-12-29

- **PR #199**: Rewrite env -S in linear time in peel_env (#198)
- **PR #196**: Judge literal env -S commands and record unresolved command lookups
- **PR #186**: Read builtin options correctly when read, mapfile and readarray assign a variable
- **PR #176**: fix: keep the producer of a saved pipe through a call that redirects fd 0
- **Issue #198** (closed): Bound the env -S rewrite loop in peel_env (quadratic on repeated -S)
- **Issue #194** (closed): Judge literal `env -S` commands and document unresolved command lookups
- **Issue #182** (closed): Read builtin options correctly when read, mapfile and readarray assign a variable
- **Issue #169** (closed): pipe-to-shell: a function call that redirects fd 0 drops the producer of a saved descriptor

### 2026-12-28

- **PR #71**: fix: carry a here-string's fd and judge a here-document on any fd
- **PR #180**: refactor: reuse production heredoc normalization in UTF-8 parser tests
- **PR #178**: fix: keep the producer on a descriptor a later pipeline stage reads
- **PR #177**: fix: fire the pipe-to-shell rule through su
- **PR #175**: fix: fire the pipe-to-shell rule for a download piped into an ssh login shell
- **PR #174**: refactor: drop two ignored parameters from private rule helpers
- **PR #94**: fix: fire the pipe-to-shell rule through an ssh remote program
- **Issue #67** (closed): A numbered here-string loses its fd, and a here-document on one skips its body
- **Issue #179** (closed): Reuse production here-document normalization in UTF-8 parser tests
- **Issue #170** (closed): pipe-to-shell: a later stage of a nested pipeline loses the producer of a saved descriptor
- **Issue #172** (closed): pipe-to-shell: curl piped into su -c 'bash' does not fire
- **Issue #112** (closed): SSH options are parsed after the destination, so a flag in the remote command fires the pipe-to-shell rule
- **Issue #171** (closed): pipe-to-shell: curl piped into ssh with no remote command does not fire
- **Issue #173** (closed): Remove two ignored parameters from private rule helpers (is_repo_destruction glob, write_target inv)
- **Issue #91** (closed): A download piped into a shell behind ssh does not fire the pipe-to-shell rule

### 2026-12-27

- **PR #167**: fix: track a function's definitions by the status it finished with
- **PR #166**: fix: judge substitutions in arithmetic, tests and parameter expansions
- **Issue #152** (closed): Track function definitions separately on return and fallthrough by exit status
- **Issue #154** (closed): A command substitution inside `$(( ))`, `[[ ]]` or `${x%…}` is never judged

### 2026-12-26

- **PR #165**: test: resolve each corpus gap disposition once in the report renderer
- **PR #163**: Test each rule's family against the toggle that reaches it and the README
- **PR #161**: refactor: remove the write-only Invocation.runtime_args field
- **PR #157**: Validate corpus gap dispositions in one pass over the outcomes
- **PR #155**: refactor: drop the unread construct labels from opaque parse nodes
- **PR #153**: Build the corpus disposition key once per entry lookup
- **PR #149**: Use the common fd 0 self-copy path for literal redirects
- **Issue #162** (closed): Resolve each gap disposition once when rendering the corpus report
- **Issue #159** (closed): Test that each rule's family entry matches the toggle that really applies and the README
- **Issue #135** (closed): Remove the write-only Invocation.runtime_args field
- **Issue #134** (closed): Remove the unread Rule.family column from the rule table
- **Issue #156** (closed): Validate corpus gap dispositions in one pass over the outcomes
- **Issue #150** (closed): Drop the unread construct labels on Part::Opaque and Node::Opaque
- **Issue #151** (closed): Build the corpus disposition key once per entry lookup
- **Issue #148** (closed): Use the common fd 0 self-copy path for literal redirects

### 2026-12-25

- **PR #144**: Do not fire primary-checkout rules on help requests
- **PR #142**: Replace walk::Target with its path
- **Issue #138** (closed): Replace walk::Target with its path: the raw field is never read
- **Issue #126** (closed): Primary-checkout rules fire on help requests such as gh pr checkout --help and git commit -h
- **PR #141**: Make the single-reading parse_program entry point test-only
- **PR #139**: fix: fire the gh @path rules on a file reference, not on a mention
- **PR #137**: test: give each corpus gap a disposition and a reason
- **PR #132**: fix: judge a protected force push by the branch it names
- **Issue #136** (closed): Make the single-reading parse_program entry point test-only
- **Issue #129** (closed): The --body @path rules fire on a comment that starts with an @mention
- **Issue #130** (closed): Classify the 166 corpus gaps so real misses are separate from inert-text differences
- **Issue #127** (closed): force-op:protected judges the checked-out branch, not the branch a force push names

### 2026-12-24

- **PR #124**: chore: release 0.2.0

### 2026-12-23

- **Issue #114** (closed): Drop the unused musl-tools install from native release builds
- **PR #121**: chore: drop musl-tools from native Linux release builds

### 2026-12-21

- **Issue #117** (closed): Nesting scanner: << in a standalone arithmetic command (( … )) is read as a here-document and hides the lines after it
- **PR #119**: fix: recognize arithmetic commands in the nesting scanner
- **Issue #116** (closed): README rig table says 58 rules; the Rules table and src/rules.rs both have 62
- **PR #118**: fix: correct the README rig row's rule count and test it
- **PR #115**: docs: write the roadmap
- **Issue #111** (closed): Evaluate the parity corpus once per test run
- **PR #113**: test: check the corpus report freshness in corpus_agreement

### 2026-12-20

- **Issue #107** (closed): Share corpus token decoding between parity tests and latency benchmark
- **PR #109**: refactor: share the corpus token decoder between test and benchmark

### 2026-12-19

- **Issue #102** (closed): Deny raw git stash creation inside issue-<N> linked worktrees
- **PR #105**: feat: record a raw stash create in an issue worktree with a deny
- **PR #104**: fix: widen the .ssh read and printenv secret rules to bash parity
- **Issue #103** (closed): Align ask:ssh-key-read and ask:printenv-secret with bash-guard parity corpus
- **PR #74**: fix: keep a pipeline's stdin through a redirected group or subshell
- **PR #62**: fix: judge substitutions in a heredoc on an explicit nonzero fd
- **Issue #69** (closed): A redirection on a pipeline's group or subshell stage drops the piped stdin, so the body is never judged
- **Issue #60** (closed): Substitutions in an explicit-fd heredoc body (cmd 3<<EOF) are never judged

### 2026-12-17

- **PR #98**: Bump Repo Skills 0.27.17 -> 0.29.20

### 2026-12-16

- **PR #90**: fix: check out tests/corpus/REPORT.md with LF line endings
- **Issue #83** (closed): Nothing fails when tests/corpus/REPORT.md goes stale, so its agreement and gap counts drift silently
- **PR #87**: fix: walk an inline program with the stdin of its command
- **Issue #80** (closed): A shell inside an inline program (bash -c or eval) is walked without the command's stdin
- **PR #89**: test: fail when the committed corpus REPORT.md is stale
- **Issue #84** (closed): Nothing fails when the committed corpus REPORT.md drifts from the corpus
- **PR #92**: fix: walk an ssh remote program with the stdin of its command
- **Issue #85** (closed): A remote program in ssh host '...' is walked without the command's stdin
- **PR #86**: fix: fire the pipe-to-shell rule through a shell function
- **Issue #81** (closed): A producer piped into a shell function does not reach the shell in its body
- **PR #77**: fix: feed a shell inside an if, case, for or &&/|| pipeline stage
- **PR #79**: fix: fire the pipe-to-shell rule through a compound pipeline stage
- **PR #66**: fix: judge the body of a named-fd heredoc duped onto stdin
- **Issue #73** (closed): An if, case, for or &&/|| chain as a pipeline stage drops the piped stdin, so its body is never judged
- **Issue #76** (closed): curl-pipe-shell does not fire through a compound pipeline stage, even a plain brace group
- **Issue #63** (closed): A named-fd heredoc duped onto stdin (`{f}<<'EOF' bash <&$f`) leaves the body unjudged
- **PR #70**: fix: judge a here-document on a numbered fd copied onto stdin
- **PR #68**: fix: parse a {var} redirection after a compound command
- **Issue #72** (closed): A here-string on a non-zero fd (`bash 3<<<'…'`) is judged as stdin: a confident deny on a body bash never reads
- **Issue #65** (closed): A here-document on a numbered fd duped onto stdin (bash 3<<'EOF' <&3) leaves the body unjudged
- **Issue #59** (closed): A {var} redirect after a compound command is a parse error, so nothing on that line is judged
- **PR #61**: fix: read {var}>file as a named-fd redirection, not a word
- **Issue #57** (closed): Handle bash {varname} named-fd redirections in parser, walker, and writer_operands

### 2026-12-15

- **PR #56**: fix: name every file a script-less sed -i '' edit rewrites
- **Issue #53** (closed): sed -i '' with no script and two or more operands names only the last (GNU rewrites them all)
- **PR #55**: fix: read sed -l N as an argument and BSD -I as in-place
- **Issue #50** (closed): sed option scanner: -l/--line-length argument becomes a write target, and BSD -I is not read as in-place
- **PR #51**: fix: restore the write target of a script-less sed -i '' edit
- **Issue #49** (closed): sed -i '' <file> with no script option loses its write target (GNU reads the empty word as the script, not the suffix)
- **PR #47**: fix: parse sed -i options so only file operands are write targets
- **Issue #44** (closed): Parse sed/gsed -i script options accurately so attached scripts fire write confinement and separate -e/-f arguments do not false-fire
- **PR #46**: fix: count process substitutions as operands in cp/mv write checks
- **Issue #45** (closed): Keep process-substitution operands in cp/mv/install/ln/rsync arity checks so cp <(cmd) dest fires write confinement

### 2026-12-11

- **Issue #38** (closed): Nested ambiguous here-document candidates multiply per nesting level: a crafted 8-level command costs 8.5 ms, over the 5 ms p99 budget
- **Issue #37** (closed): Either here-document candidate is gated on a locale variable appearing in the text, not on a locale change between the documents, so the catastrophic tier can deny a reading no locale produces
- **Issue #39** (closed): Locale-dependent heredoc delimiter reports parse=failed at the top level but parse=unresolved in a nested payload
- **PR #41**: fix: report parse=unresolved for top-level ambiguous heredocs
- **PR #36**: fix: judge both locales for non-ASCII \u/\U heredoc delimiters
- **Issue #34** (closed): Locale-dependent $'\uXXXX' here-document delimiter: bash keeps the literal escape in a non-UTF-8 locale, so a closed document still hides commands
- **PR #33**: fix: decode ANSI-C and locale quotes in here-document delimiters
- **Issue #18** (closed): ANSI-C quoted here-document delimiter ($'E F') hides the commands after a closed document
- **Issue #30** (closed): A relative write after a failed-cd chain is unjudged: track corpus row 3089's lost fire
- **PR #31**: fix: judge a relative write after a failed-cd chain from both directories
- **Issue #24** (closed): worktree-write-confinement allows a write through a symlink to a directory below the primary checkout's root
- **PR #27**: fix: judge a write through a symlink by where it lands
- **Issue #25** (closed): A relative write after a failed cd into the primary checkout: a missing target in a chain, and HOME= on the cd
- **PR #28**: fix: judge a relative write after a failed cd from where bash runs it

### 2026-12-10

- **Issue #23** (closed): A ;-joined cd to a path that exists but cannot be entered is tracked as a successful directory change (cd /dev/null; echo hi > out.log is allowed; bash writes the session's directory)
- **PR #26**: fix: keep the cwd when a cd cannot enter its target

### 2026-12-08

- **PR #21**: docs(readme): add 2AM Logic Rig sibling table
- **Issue #16** (closed): Here-document delimiter with quoted whitespace still hides the commands after it
- **PR #19**: fix: read a here-document delimiter through its quotes
- **PR #15**: fix: judge a command with an open here-document as bash reads it
- **Issue #13** (closed): Unterminated heredoc on a line hides the commands after it from judgment

### 2026-12-07

- **Issue #11** (closed): Nesting scanner: unmatched ( inside double quotes hides the commands after it
- **PR #12**: fix: count only code toward the nesting cap inside quotes
- **Issue #5** (closed): Judge top-level segments after an over-deep block instead of allowing the whole command
- **Issue #4** (closed): Re-copy the parity corpus from loom once it is encoded at the source (11 literal rows)
- **PR #10**: Recopy the parity corpus and judge segments past the nesting cap (0.1.1)
- **PR #7**: README: require exactly one SHA256SUMS line before verifying
- **PR #6**: Release v0.1.0
- **PR #3**: Rust guard core: parser adapter, scoped walk, rule table, corpus report
- **PR #2**: Release pipeline: static musl and macOS binaries with SHA256SUMS
- **PR #1**: chore(loom): Install Loom 0.20.104
