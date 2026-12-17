//! libuci merges duplicate declarations. Inspect the canonical source
//! first, then require agreement with the actual cursor on every section,
//! scalar and list. Only the cursor supplies generated anonymous names.
use super::*;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    process::Command,
};
use uci::Value;

const CONFIG: &str = "/etc/config/passwall2";
const DELTA: &str = "/tmp/.uci/passwall2";
const LIMIT: usize = 1 << 20;
const CURSOR: &str = r#"
import { cursor } from 'uci';
let name='passwall2';
function clean() {
 let changes=cursor().changes(name);
 if (type(changes)!='object') exit(2);
 if (length(keys(changes))) { print('pending'); exit(0); }
}
clean();
let c=cursor();
if (!c.load(name)) exit(2);
let rows=[];
c.foreach(name,null,function(s){
 let pairs=[];
 for (let k in keys(s)) {
   if (substr(k,0,1)!='.') push(pairs,[k,s[k]]);
 }
 push(rows,[s['.anonymous'],{kind:s['.type'],id:s['.name'],options:pairs}]);
});
clean();
printf('%J',rows);
"#;

pub(super) struct Raw {
    pub(super) kind: String,
    pub(super) id: Option<String>,
    pub(super) options: BTreeMap<String, Value>,
}

// Accept one canonical declaration per line. Quoted newlines and apostrophe
// escapes in normal UCI output are data, never directives or shell syntax.
fn statement(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Parsed<Vec<String>> {
    let mut fields = Vec::new();
    while let Some(&next) = chars.peek() {
        match next {
            '\n' => {
                chars.next();
                break;
            }
            ' ' | '\t' | '\r' => {
                chars.next();
                continue;
            }
            '#' => {
                chars.find(|&c| c == '\n');
                break;
            }
            _ => {}
        }
        if fields.len() == 3 {
            return Err(Malformed);
        }
        let mut value = String::new();
        let mut quote = None;
        while let Some(&c) = chars.peek() {
            if quote.is_none() && matches!(c, ' ' | '\t' | '\n' | '\r' | '#') {
                break;
            }
            chars.next();
            if quote == Some(c) {
                quote = None;
            } else if quote.is_none() && matches!(c, '\'' | '"') {
                quote = Some(c);
            } else if c == '\\' && quote != Some('\'') {
                let escaped = chars.next().ok_or(Malformed)?;
                if matches!(escaped, '\r' | '\n') {
                    return Err(Malformed);
                }
                value.push(escaped);
            } else if quote.is_none() && c == ';' {
                return Err(Malformed);
            } else {
                value.push(c);
            }
            if value.len() > 131072 {
                return Err(Limit);
            }
        }
        if quote.is_some() {
            return Err(Malformed);
        }
        fields.push(value);
    }
    Ok(fields)
}

pub(super) fn parse(text: &[u8]) -> Parsed<Vec<Raw>> {
    if text.len() > LIMIT {
        return Err(Limit);
    }
    if text.contains(&0) {
        return Err(Malformed);
    }
    let mut chars = std::str::from_utf8(text)
        .map_err(|_| Malformed)?
        .chars()
        .peekable();
    let mut rows: Vec<Raw> = vec![];
    let mut ids = BTreeSet::new();
    let mut globals = BTreeSet::new();
    let mut remaining = 32768usize;
    while chars.peek().is_some() {
        let fields = statement(&mut chars)?;
        if fields.is_empty() {
            continue;
        }
        remaining = remaining.checked_sub(1).ok_or(Limit)?;
        match fields.as_slice() {
            [cmd, kind, ..] if cmd == "config" => {
                if rows.len() >= 4096 {
                    return Err(Limit);
                }
                let id = fields.get(2).cloned();
                if kind.is_empty()
                    || kind.len() > 128
                    || !kind
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                    || id.as_ref().is_some_and(|s| {
                        s.is_empty()
                            || s.len() > 64
                            || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    })
                {
                    return Err(Malformed);
                }
                if id.as_ref().is_some_and(|s| !ids.insert(s.clone()))
                    || kind.starts_with("global") && !globals.insert(kind.clone())
                {
                    return Err(Duplicate);
                }
                rows.push(Raw {
                    kind: kind.clone(),
                    id,
                    options: BTreeMap::new(),
                });
            }
            [cmd, key, val] if cmd == "option" || cmd == "list" => {
                let row = rows.last_mut().ok_or(Malformed)?;
                if key.is_empty()
                    || key.len() > 128
                    || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    return Err(Malformed);
                }
                if cmd == "option" {
                    if row
                        .options
                        .insert(key.clone(), Value::Scalar(val.clone()))
                        .is_some()
                    {
                        return Err(Duplicate);
                    }
                } else {
                    let Value::List(items) = row
                        .options
                        .entry(key.clone())
                        .or_insert_with(|| Value::List(vec![]))
                    else {
                        return Err(Duplicate);
                    };
                    if items.len() >= 1024 {
                        return Err(Limit);
                    }
                    items.push(val.clone());
                }
                if row.options.len() > 2048 {
                    return Err(Limit);
                }
            }
            _ => return Err(Malformed),
        }
    }
    if rows.is_empty() {
        return Err(Malformed);
    }
    Ok(rows)
}

pub(super) fn sections(raw: Vec<Raw>, bytes: &[u8]) -> Parsed<Vec<Section>> {
    let rows: Vec<(bool, uci::Row)> = serde_json::from_slice(bytes).map_err(|_| Malformed)?;
    if rows.len() != raw.len()
        || rows
            .iter()
            .zip(&raw)
            .any(|((anon, _), r)| *anon != r.id.is_none())
    {
        return Err(Malformed);
    }
    let sections = Snapshot::sections(rows.into_iter().map(|(_, row)| row).collect())?;
    for (r, s) in raw.into_iter().zip(&sections) {
        if r.kind != s.kind || r.id.is_some_and(|id| id != s.id) || r.options != s.options {
            return Err(Malformed);
        }
    }
    Ok(sections)
}

// Root-owned ordinary config and path only. Never follow a symlink,
// block opening a pipe, or pass source data to a command argument.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct File {
    pub(super) bytes: Vec<u8>,
    pub(super) stamp: (u64, u64, i64, i64),
}
pub(super) enum Fault {
    Source,
    Stale,
    Missing,
    Pending,
    Invalid(ImportError),
}
pub(super) fn file() -> Result<File, Fault> {
    for dir in ["/etc", "/etc/config"] {
        let m = fs::symlink_metadata(dir).map_err(|_| Fault::Source)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(Fault::Source);
        }
    }
    match fs::symlink_metadata(DELTA) {
        Ok(m) if !m.is_file() || m.len() != 0 => return Err(Fault::Pending),
        Ok(_) => (),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(_) => return Err(Fault::Source),
    }
    regular(CONFIG, LIMIT)
}
fn regular(path: &str, limit: usize) -> Result<File, Fault> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                Fault::Missing
            } else {
                Fault::Source
            }
        })?;
    let meta = f.metadata().map_err(|_| Fault::Source)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o7022 != 0 || meta.nlink() != 1 {
        return Err(Fault::Source);
    }
    if meta.len() > limit as u64 {
        return Err(Fault::Invalid(Limit));
    }
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Fault::Source)?;
    if bytes.len() as u64 != meta.len() {
        return Err(Fault::Stale);
    }
    Ok(File {
        bytes,
        stamp: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
    })
}
pub(super) fn generated(key: &proxy::Generated) -> Result<File, Fault> {
    let mut path = std::path::PathBuf::from("/");
    for component in ["tmp", "etc", "passwall2"]
        .into_iter()
        .chain(key.is_primary().then_some("acl"))
    {
        path.push(component);
        let m = fs::symlink_metadata(&path).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                Fault::Missing
            } else {
                Fault::Source
            }
        })?;
        if !m.is_dir()
            || m.uid() != 0
            || (m.mode() & 0o022 != 0 && !(component == "tmp" && m.mode() & 0o1000 != 0))
        {
            return Err(Fault::Source);
        }
    }
    regular(
        key.path(),
        if key.is_primary() { 2 << 20 } else { 128 << 10 },
    )
}
pub(super) fn profiles(
    doc: &Document,
    tags: &Tags,
    fragment: Option<&Fragment>,
    aliases: &Tags,
    mut read: impl FnMut(&proxy::Generated) -> Result<File, Fault>,
) -> (Routing, ProxyPaths) {
    use ProxyPaths as P;
    let disabled = !doc.listeners.iter().any(|l| l.enabled);
    let primary = proxy::Generated::primary();
    let first = match read(&primary) {
        Ok(file) => file,
        Err(err) => {
            let (route, paths) = match err {
                Fault::Missing => (Routing::Missing, P::Missing),
                Fault::Invalid(_) => (Routing::Unsupported, P::Unsupported),
                _ => (Routing::Unavailable, P::Unavailable),
            };
            return (route, if disabled { P::Disabled } else { paths });
        }
    };
    let routing = parity::compare(doc, tags, fragment, &first.bytes);
    let paths = if disabled {
        P::Disabled
    } else {
        match routing {
            Routing::Matched => proxy::check(doc, aliases, &first.bytes, &mut read),
            Routing::Different => P::Different,
            _ => P::Unsupported,
        }
    };
    // Bracket all secondary reads with the same primary snapshot used
    // for the independent ordered route comparison.
    if read(&primary).is_ok_and(|after| after == first) {
        (routing, paths)
    } else {
        (
            Routing::Unavailable,
            if disabled {
                P::Disabled
            } else {
                P::Unavailable
            },
        )
    }
}
pub(super) fn load() -> Result<(File, Vec<Section>), Fault> {
    let before = file()?;
    let raw = parse(&before.bytes).map_err(Fault::Invalid)?;
    let mut cmd = Command::new("/usr/bin/ucode");
    cmd.env_clear().current_dir("/").args(["-e", CURSOR]);
    let result = crate::transaction::exchange_limited(cmd, b"", Duration::from_secs(3), 4 << 20);
    if file()? != before {
        return Err(Fault::Stale);
    }
    let bytes = result.map_err(|_| Fault::Source)?;
    if bytes == b"pending" {
        return Err(Fault::Pending);
    }
    let rows = sections(raw, &bytes).map_err(Fault::Invalid)?;
    Ok((before, rows))
}
fn capture(rev: u64) -> Result<Report, Fault> {
    let (before, rows) = load()?;
    let report = Report::inspect_paths(
        rev,
        rows,
        |doc, tags, fragment, aliases| {
            let (r, p) = profiles(doc, tags, fragment, aliases, generated);
            (r, owners::read(doc), p)
        },
        bypass::read,
    );
    if report.state == State::Observed && file()? != before {
        return Err(Fault::Stale);
    }
    Ok(report)
}
pub(super) fn read(rev: u64) -> Report {
    match capture(rev) {
        Ok(report) => report,
        Err(Fault::Missing) => Report::empty(rev, State::Missing, Reason::None),
        Err(Fault::Pending) => Report::empty(rev, State::Pending, Reason::None),
        Err(Fault::Invalid(e)) => {
            let mut r = Report::empty(rev, State::Invalid, Reason::Syntax);
            r.failed(e);
            r
        }
        Err(Fault::Stale) => Report::empty(rev, State::Unavailable, Reason::Stale),
        Err(Fault::Source) => Report::empty(rev, State::Unavailable, Reason::Source),
    }
}
