//! GNU find's argument boundaries, shared by the walker and the disk-wide rule.

use crate::walk::Arg;

pub(crate) struct FindArgs<'a> {
    pub starts: &'a [Arg],
    pub expression: &'a [Arg],
    pub follow_start_links: bool,
}

/// Read global options and split start paths from the expression. A comma is
/// a path until the expression begins. `-D help` exits before any walk.
pub(crate) fn split_args(mut args: &[Arg]) -> Option<FindArgs<'_>> {
    let mut follow_start_links = false;
    while let Some(option) = args.first().and_then(Arg::as_str) {
        match option {
            "-H" | "-L" | "-P" => {
                // The last flag wins. For a start path, -H and -L agree.
                follow_start_links = option != "-P";
                args = &args[1..];
            }
            "-D" => {
                if args.get(1)?.is("help") {
                    return None;
                }
                args = &args[2..];
            }
            t if t.starts_with("-O") => args = &args[1..],
            "--" => {
                args = &args[1..];
                break;
            }
            _ => break,
        }
    }
    let at = args
        .iter()
        .position(|a| a.is_option() || a.is("(") || a.is("!"));
    let (starts, expression) = args.split_at(at.unwrap_or(args.len()));
    Some(FindArgs {
        starts,
        expression,
        follow_start_links,
    })
}

/// Each expression word with its operands. A child command's operands are
/// its argv, excluding the terminator. Only the non-interactive actions
/// accept `{} +` as an alternative to `;`.
pub(crate) fn terms(mut expr: &[Arg]) -> impl Iterator<Item = (Option<&str>, &[Arg])> {
    std::iter::from_fn(move || {
        let (word, rest) = expr.split_first()?;
        let name = word.as_str();
        let (operands, next) = match name {
            Some("-exec" | "-execdir" | "-ok" | "-okdir") => {
                let batch = matches!(name, Some("-exec" | "-execdir"));
                let end = (0..rest.len()).find(|&i| {
                    rest[i].is(";") || (batch && rest[i].is("+") && i > 0 && rest[i - 1].is("{}"))
                });
                match end {
                    Some(i) => (&rest[..i], &rest[i + 1..]),
                    None => (rest, &[][..]),
                }
            }
            _ => rest.split_at(name.map_or(0, operand_count).min(rest.len())),
        };
        expr = next;
        Some((name, operands))
    })
}

/// How many operands follow a GNU `find` test, action or option.
fn operand_count(p: &str) -> usize {
    match p {
        "-fprintf" => 2,
        "-amin" | "-anewer" | "-atime" | "-cmin" | "-cnewer" | "-context" | "-ctime" | "-fls"
        | "-files0-from" | "-fprint" | "-fprint0" | "-fstype" | "-gid" | "-group" | "-ilname"
        | "-iname" | "-inum" | "-ipath" | "-iregex" | "-iwholename" | "-links" | "-lname"
        | "-maxdepth" | "-mindepth" | "-mmin" | "-mtime" | "-name" | "-newer" | "-path"
        | "-perm" | "-printf" | "-regex" | "-regextype" | "-samefile" | "-size" | "-type"
        | "-uid" | "-used" | "-user" | "-wholename" | "-xtype" => 1,
        // `-newerXY reference`.
        _ => usize::from(p.len() == "-newerXY".len() && p.starts_with("-newer")),
    }
}
