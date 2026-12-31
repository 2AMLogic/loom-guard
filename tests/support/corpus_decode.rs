//! The parity corpus format: its TSV rows ([`rows`]) and their `{{NAME}}`
//! tokens ([`decode`], Loom's `gc_decode`), shared by the parity test
//! (`tests/corpus.rs`) and the latency example (`examples/latency.rs`). Both
//! read the same committed rows, so a change to the columns or the grammar
//! lands here once.
//!
//! For [`decode`], each caller supplies where the fixture-path tokens
//! (`PLAIN`, `REPO`, `WT`, `PEER`, `OUT`, `GONE`, `HOME`) resolve: the test
//! against the fixture tree it simulates, the example against the one it
//! builds on disk. Every other token decodes the same for both.

/// One data row of the corpus, its fields borrowed from the text and still
/// encoded. A field the line is too short to hold is empty, except
/// `cmd_raw`.
// The latency example reads only some of the columns.
#[allow(dead_code)]
pub struct Row<'a> {
    /// The physical line number in the file, from 1.
    pub line: usize,
    pub expect: &'a str,
    pub area: &'a str,
    /// `None` when the line has no command column, which is not the same as
    /// an empty command.
    pub cmd_raw: Option<&'a str>,
    pub mounts: &'a str,
    pub cwd: &'a str,
    pub env: &'a str,
    pub status: &'a str,
    pub source: &'a str,
    pub config: &'a str,
}

/// The data rows of the corpus `text`, in file order: every line that is
/// neither blank nor a `#` comment.
pub fn rows(text: &str) -> impl Iterator<Item = Row<'_>> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|(n, line)| {
            // Columns by position. The ninth (notes) and any after the tenth
            // are not read.
            let mut f = line.split('\t');
            let expect = f.next().unwrap_or("");
            let area = f.next().unwrap_or("");
            let cmd_raw = f.next();
            let mut next = || f.next().unwrap_or("");
            let [mounts, cwd, env, status, source, _notes, config] =
                std::array::from_fn(|_| next());
            Row {
                line: n + 1,
                expect,
                area,
                cmd_raw,
                mounts,
                cwd,
                env,
                status,
                source,
                config,
            }
        })
}

/// Decodes `s`, with `fixture` resolving a fixture-path token to its path.
/// `None` on an unknown token, a bad `X:` byte or a token left open.
///
/// With `keep_empty`, the empty token `{{}}` decodes to a space instead of
/// nothing: a hard break between words. A row that still trips a
/// catastrophic-tier rule this way holds the phrase literally, with no break
/// in it.
pub fn decode(
    s: &str,
    fixture: impl Fn(&str) -> Option<String>,
    keep_empty: bool,
) -> Option<String> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("{{") {
        out.extend_from_slice(&rest.as_bytes()[..i]);
        rest = &rest[i + 2..];
        while let Some(r) = rest.strip_prefix('{') {
            out.push(b'{');
            rest = r;
        }
        let j = rest.find("}}")?;
        let tok = &rest[..j];
        rest = &rest[j + 2..];
        match tok {
            "" if keep_empty => out.push(b' '),
            "" => {}
            "NL" => out.push(b'\n'),
            "TAB" => out.push(b'\t'),
            "LB" => out.extend_from_slice(b"{{"),
            t if t.starts_with("X:") && t.len() == 4 => {
                out.push(u8::from_str_radix(&t[2..], 16).ok()?)
            }
            t => out.extend_from_slice(fixture(t)?.as_bytes()),
        }
    }
    out.extend_from_slice(rest.as_bytes());
    Some(String::from_utf8_lossy(&out).into_owned())
}
