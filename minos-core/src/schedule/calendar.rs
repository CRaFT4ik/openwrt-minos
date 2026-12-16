use super::Error;
use crate::model::{Schedule, Weekday};
use jiff::{tz::TimeZone, Timestamp};

/// One trusted observation. Monotonic values are seconds since this boot.
/// Sample unix and monotonic together. Clear synced_at after loss of sync,
/// a clock step or reboot until a fresh synchronization is established.
/// The sync must be at most 24 hours old. Within the last 60 seconds,
/// zone_at must attest the same system configuration and exact zone bytes
/// used to construct the calendar. Do not reuse generations on change.
#[derive(Clone, Copy)]
pub struct Clock {
    pub unix: i64,
    pub monotonic: u64,
    pub synced_at: Option<u64>,
    pub zone_at: Option<u64>,
    pub zone_generation: u64,
}

/// Controller selects exactly one current authoritative source. Reject
/// conflicting, missing or unverified configuration before construction.
pub enum Zone<'a> {
    Posix(&'a str),
    Tzif(&'a [u8]),
}
pub struct Calendar {
    generation: u64,
    zone: TimeZone,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Occurrence {
    /// Scheduled civil date as days since 1970-01-01. A DST gap can move
    /// the actual instant to a later date without changing this identity.
    pub day: i32,
    /// Resolved instant in UTC Unix seconds.
    pub unix: i64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub latest: Occurrence,
    pub next: Occurrence,
}

// Jiff interprets the active block and allows a suffix. We require one
// complete TZif file, consistent headers and ordered transition tables.
// Leap-second tables use a different timeline from our Unix timestamps.
fn tzif_file(mut bytes: &[u8]) -> Option<()> {
    let version = *bytes.get(4)?;
    let widths: &[usize] = match version {
        0 => &[4],
        b'2'..=b'4' => &[4, 8],
        _ => return None,
    };
    for &width in widths {
        let (header, data) = bytes.split_at_checked(44)?;
        if &header[..4] != b"TZif" || header[4] != version || header[5..20] != [0; 15] {
            return None;
        }
        let mut fields = [0usize; 6];
        for (field, raw) in fields.iter_mut().zip(header[20..].chunks_exact(4)) {
            *field = usize::try_from(u32::from_be_bytes(raw.try_into().ok()?)).ok()?;
        }
        let [ut, std, leaps, times, types, chars] = fields;
        if leaps != 0
            || !(1..=256).contains(&types)
            || chars == 0
            || (ut != 0 && ut != types)
            || (std != 0 && std != types)
        {
            return None;
        }
        let (stamps, data) = data.split_at_checked(times.checked_mul(width)?)?;
        let (indices, data) = data.split_at_checked(times)?;
        let (records, data) = data.split_at_checked(types * 6)?;
        let (labels, data) = data.split_at_checked(chars)?;
        let (flags, rest) = data.split_at_checked(std + ut)?;
        if indices.iter().any(|&i| usize::from(i) >= types)
            || labels.last() != Some(&0)
            || flags.iter().any(|&i| i > 1)
        {
            return None;
        }
        // Apply the supported RFC 9636 §3.2 offset range to both blocks.
        // An omitted standard/wall array means wall time for all types.
        let (standard, universal) = flags.split_at(std);
        for (i, record) in records.chunks_exact(6).enumerate() {
            let offset = i32::from_be_bytes(record[..4].try_into().ok()?);
            if !(-89_999..=93_599).contains(&offset)
                || record[4] > 1
                || usize::from(record[5]) >= chars
                || (universal.get(i) == Some(&1) && standard.get(i) != Some(&1))
            {
                return None;
            }
        }
        let mut previous = None;
        for stamp in stamps.chunks_exact(width) {
            let t = if width == 4 {
                i64::from(i32::from_be_bytes(stamp.try_into().ok()?))
            } else {
                i64::from_be_bytes(stamp.try_into().ok()?)
            };
            if previous.is_some_and(|p| p >= t) {
                return None;
            }
            previous = Some(t);
        }
        bytes = rest;
    }
    if version == 0 {
        return bytes.is_empty().then_some(());
    }
    let footer = bytes.strip_prefix(b"\n")?.strip_suffix(b"\n")?;
    footer.iter().all(u8::is_ascii_graphic).then_some(())
}

impl Calendar {
    pub fn new(generation: u64, zone: Zone<'_>) -> Result<Self, Error> {
        if generation == 0 {
            return Err(Error::Zone);
        }
        let zone = match zone {
            Zone::Posix(s) if s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic()) => {
                TimeZone::posix(s)
            }
            Zone::Tzif(b) if b.len() <= 65536 && tzif_file(b).is_some() => {
                TimeZone::tzif("Router/Local", b)
            }
            _ => return Err(Error::Zone),
        }
        .map_err(|_| Error::Zone)?;
        Ok(Self { generation, zone })
    }

    pub(super) fn validate(&self, clock: Clock) -> Result<(), Error> {
        let fresh = |at: Option<u64>, max| {
            at.and_then(|v| clock.monotonic.checked_sub(v))
                .is_some_and(|age| age <= max)
        };
        if !fresh(clock.synced_at, 86400) {
            return Err(Error::Clock);
        }
        if clock.zone_generation != self.generation || !fresh(clock.zone_at, 60) {
            return Err(Error::Zone);
        }
        Timestamp::from_second(clock.unix).map_err(|_| Error::Range)?;
        Ok(())
    }
    /// Inclusive latest and strictly future next. Selection, enablement and
    /// missed-run eligibility are independent of this calendar calculation.
    pub fn window(&self, s: &Schedule, clock: Clock) -> Result<Window, Error> {
        self.validate(clock)?;
        if s.hour >= 24 || s.minute >= 60 {
            return Err(Error::Schedule);
        }
        let time = i64::from(s.hour) * 3600 + i64::from(s.minute) * 60;
        // Anchor at the preceding nominal schedule, treating civil fields
        // as UTC solely for arithmetic. Epoch day zero was Thursday.
        let mut day = (clock.unix - time).div_euclid(86400);
        let weekday = match s.weekday {
            Weekday::Monday => 0,
            Weekday::Tuesday => 1,
            Weekday::Wednesday => 2,
            Weekday::Thursday => 3,
            Weekday::Friday => 4,
            Weekday::Saturday => 5,
            Weekday::Sunday => 6,
            Weekday::Daily => 0,
        };
        // Jiff offsets are strictly below 26 hours in magnitude. For daily
        // schedules -2 and +3 guarantee both sides, and no candidate three
        // days farther can overtake either, even across a skipped date.
        let (period, steps) = if s.weekday == Weekday::Daily {
            (1, -4..=5)
        } else {
            day -= (day + 3 - weekday).rem_euclid(7);
            (7, -1..=2)
        };
        let mut latest = None;
        let mut next = None;
        for i in steps {
            let nominal = day + i * period;
            let stamp = Timestamp::from_second(nominal * 86400 + time).map_err(|_| Error::Range)?;
            let wall = TimeZone::UTC.to_datetime(stamp);
            // Compatible chooses the first fold and shifts forward by
            // exactly the gap, including non-hour transitions.
            let unix = self
                .zone
                .to_ambiguous_timestamp(wall)
                .compatible()
                .map_err(|_| Error::Range)?
                .as_second();
            let at = Occurrence {
                day: i32::try_from(nominal).map_err(|_| Error::Range)?,
                unix,
            };
            // For equal instants prefer the later nominal day on both
            // sides of the boundary, so next becomes exactly latest.
            if unix <= clock.unix {
                if latest.is_none_or(|old: Occurrence| old.unix <= unix) {
                    latest = Some(at);
                }
            } else if next.is_none_or(|old: Occurrence| old.unix >= unix) {
                next = Some(at);
            }
        }
        Ok(Window {
            latest: latest.ok_or(Error::Range)?,
            next: next.ok_or(Error::Range)?,
        })
    }
}
