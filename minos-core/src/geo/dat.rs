//! Strict subset of Xray common/geodata/geodat.proto. Tags are all
//! single-byte. Unknown or reordered category headers can change fast
//! lookup behavior, so never skip unrecognized wire fields.
use super::{Counts, Error, Required, Result};
use crate::model::{domain_regexp, hostname};
use std::collections::BTreeSet;

pub(super) const ATTRIBUTES: usize = 16;
const MAX_FILE: usize = 32 << 20;
const MAX_CATEGORIES: usize = 8192;
const MAX_RECORDS: usize = 2_000_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Ip,
    Site,
}

struct Wire<'a>(&'a [u8]);
impl<'a> Wire<'a> {
    fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self.0.split_first().ok_or(Error::Invalid)?;
        self.0 = rest;
        Ok(first)
    }
    fn number(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..=63).step_by(7) {
            let b = self.byte()?;
            if (shift == 63 && b > 1) || (shift > 0 && b == 0) {
                return Err(Error::Invalid);
            }
            value |= u64::from(b & 127) << shift;
            if b < 128 {
                return Ok(value);
            }
        }
        Err(Error::Invalid)
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = usize::try_from(self.number()?).map_err(|_| Error::Invalid)?;
        let (part, rest) = self.0.split_at_checked(n).ok_or(Error::Invalid)?;
        self.0 = rest;
        Ok(part)
    }
    fn text(&mut self) -> Result<&'a str> {
        std::str::from_utf8(self.bytes()?).map_err(|_| Error::Invalid)
    }
}

pub(super) fn label(name: &str, ip: bool) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-!".contains(&b) || (ip && b == b'@'))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

fn cidr(mut r: Wire<'_>) -> Result<()> {
    let mut address = None;
    let mut prefix = None;
    while !r.0.is_empty() {
        match r.byte()? {
            10 if address.is_none() => address = Some(r.bytes()?),
            16 if prefix.is_none() => prefix = Some(r.number()?),
            _ => return Err(Error::Invalid),
        }
    }
    let ip = address.ok_or(Error::Invalid)?;
    let prefix = prefix.unwrap_or(0);
    if !matches!(ip.len(), 4 | 16) || prefix > (ip.len() * 8) as u64 {
        return Err(Error::Invalid);
    }
    let mut bytes = [0; 16];
    bytes[..ip.len()].copy_from_slice(ip);
    if u128::from_be_bytes(bytes).trailing_zeros() < 128 - prefix as u32 {
        return Err(Error::Invalid);
    }
    Ok(())
}

// Xray tests attribute presence. The optional oneof has a boolean or
// a signed int64, whose negative values occupy ten varint bytes.
fn attribute(mut r: Wire<'_>) -> Result<&str> {
    let mut key = None;
    let mut value = false;
    while !r.0.is_empty() {
        match r.byte()? {
            10 if key.is_none() => key = Some(r.text()?),
            16 if !value && r.number()? <= 1 => value = true,
            24 if !value => {
                r.number()?;
                value = true;
            }
            _ => return Err(Error::Invalid),
        }
    }
    let key = key.ok_or(Error::Invalid)?;
    label(key, false)?;
    Ok(key)
}

struct Budget {
    regex_bytes: usize,
    comparisons: usize,
}
fn domain(mut r: Wire<'_>, pending: &mut Vec<Vec<String>>, budget: &mut Budget) -> Result<()> {
    let mut kind = None;
    let mut name = None;
    let mut keys = [""; ATTRIBUTES];
    let mut n = 0;
    while !r.0.is_empty() {
        match r.byte()? {
            8 if kind.is_none() => kind = Some(r.number()?),
            18 if name.is_none() => name = Some(r.text()?),
            26 => {
                if n == ATTRIBUTES {
                    return Err(Error::Limit);
                }
                let key = attribute(Wire(r.bytes()?))?;
                if keys[..n].iter().any(|k| key.eq_ignore_ascii_case(k)) {
                    return Err(Error::Invalid);
                }
                keys[n] = key;
                n += 1;
            }
            _ => return Err(Error::Invalid),
        }
    }
    let name = name.ok_or(Error::Invalid)?;
    let valid = match kind.unwrap_or(0) {
        0 => {
            !name.is_empty()
                && name.len() <= 256
                && !name.chars().any(|c| c.is_control() || c.is_whitespace())
        }
        1 => {
            budget.regex_bytes = budget
                .regex_bytes
                // Include a minimum parser cost for tiny expressions.
                .checked_sub(name.len().max(32))
                .ok_or(Error::Limit)?;
            domain_regexp(name)
        }
        2 | 3 => hostname(name),
        _ => false,
    };
    if !valid {
        return Err(Error::Invalid);
    }

    // Each configured conjunction must hold within a single record.
    // Charge even empty attribute sets to cap hostile selector products.
    let mut i = 0;
    while i < pending.len() {
        let wanted = &pending[i];
        let cost = n.max(1) * wanted.len().max(1);
        budget.comparisons = budget.comparisons.checked_sub(cost).ok_or(Error::Limit)?;
        if wanted.iter().all(|key| keys[..n].contains(&key.as_str())) {
            pending.swap_remove(i);
        } else {
            i += 1;
        }
    }
    Ok(())
}

pub(super) fn read<'a>(
    bytes: &'a [u8],
    kind: Kind,
    required: &mut Required,
) -> Result<(Counts, BTreeSet<&'a str>)> {
    if bytes.len() > MAX_FILE {
        return Err(Error::Limit);
    }
    let mut budget = Budget {
        regex_bytes: 256 << 10,
        comparisons: 8_000_000,
    };
    let mut counts = Counts::default();
    let mut seen = BTreeSet::new();
    let mut file = Wire(bytes);
    while !file.0.is_empty() {
        if file.byte()? != 10 {
            return Err(Error::Invalid);
        }
        let mut group = Wire(file.bytes()?);
        if group.byte()? != 10 {
            return Err(Error::Invalid);
        }
        let code = group.text()?;
        label(code, kind == Kind::Ip)?;
        if code.bytes().any(|b| b.is_ascii_lowercase()) || !seen.insert(code) {
            return Err(Error::Invalid);
        }
        counts.categories += 1;
        if counts.categories > MAX_CATEGORIES {
            return Err(Error::Limit);
        }
        let mut pending = required.remove(code).unwrap_or_default();
        pending.sort_unstable();
        pending.dedup();
        let before = counts.records;
        let mut reverse_seen = false;
        while !group.0.is_empty() {
            match group.byte()? {
                18 => {
                    counts.records += 1;
                    if counts.records > MAX_RECORDS {
                        return Err(Error::Limit);
                    }
                    let record = Wire(group.bytes()?);
                    match kind {
                        Kind::Ip => cidr(record)?,
                        Kind::Site => domain(record, &mut pending, &mut budget)?,
                    }
                }
                // Inversion is unsupported. Accept explicit proto3 false.
                24 if kind == Kind::Ip && !reverse_seen && group.number()? == 0 => {
                    reverse_seen = true
                }
                _ => return Err(Error::Invalid),
            }
        }
        if before == counts.records {
            return Err(Error::Invalid);
        }
        if kind == Kind::Site && !pending.is_empty() {
            return Err(Error::Missing);
        }
    }
    if counts.categories == 0 {
        return Err(Error::Invalid);
    }
    Ok((counts, seen))
}
