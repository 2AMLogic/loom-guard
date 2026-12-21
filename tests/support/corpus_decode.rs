//! `gc_decode`: the `{{NAME}}` tokens of the parity corpus, shared by the
//! parity test (`tests/corpus.rs`) and the latency example
//! (`examples/latency.rs`). Both read the same committed rows, so a change to
//! the grammar lands here once.
//!
//! Each caller supplies where the fixture-path tokens (`PLAIN`, `REPO`, `WT`,
//! `PEER`, `OUT`, `GONE`, `HOME`) resolve: the test against the fixture tree
//! it simulates, the example against the one it builds on disk. Every other
//! token decodes the same for both.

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
