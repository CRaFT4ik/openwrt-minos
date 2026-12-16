//! Private GitHub latest-release metadata profile. Validate identity and
//! construct URLs from constants, never navigate a caller-supplied link.
use super::{Error, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const API: &str = "https://api.github.com/repos/runetfreedom/russia-v2ray-rules-dat/releases/";
const WEB: &str = "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/download/";
pub(super) fn latest() -> String {
    format!("{API}latest")
}
pub(super) const METADATA_LIMIT: usize = 512 << 10;
const IP: &str = "geoip.dat";
const SITE: &str = "geosite.dat";

#[derive(Deserialize)]
struct Metadata {
    id: u64,
    url: String,
    tag_name: String,
    #[serde(default, deserialize_with = "link")]
    html_url: Option<String>,
    #[serde(default, deserialize_with = "link")]
    assets_url: Option<String>,
    draft: bool,
    prerelease: bool,
    #[serde(deserialize_with = "list")]
    assets: Vec<Entry>,
}
fn link<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
#[derive(Deserialize)]
struct Entry {
    id: u64,
    name: String,
    state: Option<String>,
    size: Option<usize>,
    url: Option<String>,
    browser_download_url: Option<String>,
    digest: Option<String>,
}

// Require objects, not positional struct arrays. Stop before allocating
// an attacker-selected number of slots even within the metadata byte cap.
fn list<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<Entry>, D::Error> {
    use serde::de::{value::MapAccessDeserializer, Error as _, MapAccess, SeqAccess, Visitor};
    struct Object(Entry);
    impl<'de> Deserialize<'de> for Object {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct Item;
            impl<'de> Visitor<'de> for Item {
                type Value = Object;
                fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                    f.write_str("asset")
                }
                fn visit_map<M: MapAccess<'de>>(
                    self,
                    m: M,
                ) -> std::result::Result<Object, M::Error> {
                    Entry::deserialize(MapAccessDeserializer::new(m)).map(Object)
                }
            }
            d.deserialize_map(Item)
        }
    }
    struct List;
    impl<'de> Visitor<'de> for List {
        type Value = Vec<Entry>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("assets")
        }
        fn visit_seq<S: SeqAccess<'de>>(
            self,
            mut seq: S,
        ) -> std::result::Result<Self::Value, S::Error> {
            let mut out = Vec::new();
            while let Some(Object(asset)) = seq.next_element()? {
                if out.len() == 512 {
                    return Err(S::Error::custom("asset count"));
                }
                out.push(asset);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(List)
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Asset {
    id: u64,
    size: usize,
    digest: [u8; 32],
}
impl Asset {
    pub(super) fn size(&self) -> usize {
        self.size
    }
    pub(super) fn verify(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() != self.size || Sha256::digest(bytes)[..] != self.digest {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

/// Identity of a complete pair. Authenticated HTTPS and recorded checksums
/// cannot establish a publisher signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Release {
    id: u64,
    tag: String,
    pub(super) ip: Asset,
    pub(super) site: Asset,
}
impl std::fmt::Debug for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Release")
            .field("tag", &self.tag)
            .finish_non_exhaustive()
    }
}
// Private checkpoint representation only. No public deserialization
// or raw-byte constructor for an authenticated release.
#[derive(serde::Serialize, Deserialize)]
#[serde(remote = "Release", deny_unknown_fields)]
pub(super) struct Stored {
    id: u64,
    tag: String,
    ip: Asset,
    site: Asset,
}
impl Release {
    pub(super) fn valid(&self) -> bool {
        self.id > 0
            && timestamp(&self.tag)
            && self.ip.id != self.site.id
            && [&self.ip, &self.site]
                .iter()
                .all(|asset| asset.id > 0 && (1..=32 << 20).contains(&asset.size))
    }
    pub fn tag(&self) -> &str {
        &self.tag
    }
    pub(super) fn urls(&self) -> [String; 2] {
        [IP, SITE].map(|name| format!("{WEB}{}/{name}", self.tag))
    }
    pub(super) fn newer_than(&self, installed: Option<&Self>) -> Result<bool> {
        let Some(old) = installed else {
            return Ok(true);
        };
        if self == old {
            return Ok(false);
        }
        if self.tag <= old.tag
            || self.id <= old.id
            || [self.ip.id, self.site.id]
                .iter()
                .any(|id| [old.ip.id, old.site.id].contains(id))
        {
            return Err(Error::Conflict);
        }
        Ok(true)
    }
}

fn timestamp(tag: &str) -> bool {
    if tag.len() != 12 || !tag.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let pair = |i: usize| ((tag.as_bytes()[i] - b'0') * 10 + tag.as_bytes()[i + 1] - b'0') as i8;
    let year = i16::from(pair(0)) * 100 + i16::from(pair(2));
    year > 0
        && jiff::civil::Date::new(year, pair(4), pair(6)).is_ok()
        && pair(8) < 24
        && pair(10) < 60
}
fn validate_asset(entry: Entry, tag: &str, name: &str) -> Result<Asset> {
    let size = entry.size.ok_or(Error::Metadata)?;
    if entry.name != name
        || entry.state.as_deref() != Some("uploaded")
        || !(1..=32 << 20).contains(&size)
        || entry.url != Some(format!("{API}assets/{}", entry.id))
        || entry.browser_download_url != Some(format!("{WEB}{tag}/{name}"))
    {
        return Err(Error::Metadata);
    }
    let hex = entry
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .ok_or(Error::Metadata)?;
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Metadata);
    }
    let mut digest = [0; 32];
    for (i, b) in digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| Error::Metadata)?;
    }
    Ok(Asset {
        id: entry.id,
        size,
        digest,
    })
}
pub(super) fn parse(bytes: &[u8]) -> Result<Release> {
    if bytes.len() > METADATA_LIMIT {
        return Err(Error::Limit);
    }
    if bytes.trim_ascii_start().first() != Some(&b'{') {
        return Err(Error::Metadata);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Metadata)?;
    let meta: Metadata = serde_json::from_str(text).map_err(|_| Error::Metadata)?;
    let tag = meta.tag_name;
    if meta.draft
        || meta.prerelease
        || meta.id == 0
        || !timestamp(&tag)
        || meta.url != format!("{API}{}", meta.id)
        || meta.html_url.is_some_and(|url| {
            url != format!(
                "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/tag/{tag}"
            )
        })
        || meta
            .assets_url
            .is_some_and(|url| url != format!("{}/assets", meta.url))
    {
        return Err(Error::Metadata);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let (mut ip, mut site) = (None, None);
    for a in meta.assets {
        let name = a.name.to_ascii_lowercase();
        if a.id == 0
            || name.is_empty()
            || name.len() > 256
            || !name.is_ascii()
            || name.trim() != name
            || name.contains(['/', '\\'])
            || name.chars().any(char::is_control)
            || !names.insert(name.clone())
            || !ids.insert(a.id)
        {
            return Err(Error::Metadata);
        }
        match name.as_str() {
            IP => ip = Some(validate_asset(a, &tag, IP)?),
            SITE => site = Some(validate_asset(a, &tag, SITE)?),
            _ => {}
        }
    }
    Ok(Release {
        id: meta.id,
        tag,
        ip: ip.ok_or(Error::Metadata)?,
        site: site.ok_or(Error::Metadata)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    const TAG: &str = "202612160935";

    fn manifest() -> Value {
        let asset = |id, name| {
            json!({
                "name":name,"id":id,"digest":format!("sha256:{}","ba".repeat(32)),
                "size":123,"state":"uploaded","url":format!("{API}assets/{id}"),
                "browser_download_url":format!("{WEB}{TAG}/{name}"),
            })
        };
        json!({
            "tag_name":TAG,"url":format!("{API}55"),"id":55,"draft":false,"prerelease":false,
            "assets":[asset(8,"geoip.dat"),asset(9,"geosite.dat"),{"id":10,"name":"extra.dat"}],
            "body":"sensitive release note"
        })
    }
    #[test]
    fn inconsistent_repository_links_and_invalid_text_are_rejected() {
        let v = manifest();
        for field in ["html_url", "assets_url"] {
            let mut bad = v.clone();
            bad[field] = json!("https://other.invalid/out");
            assert!(parse(bad.to_string().as_bytes()).is_err());
        }
        let mut bytes = v.to_string().into_bytes();
        let start = bytes.windows(9).position(|w| w == b"sensitive").unwrap();
        bytes[start] = 0xff;
        assert!(parse(&bytes).is_err());
    }
    #[test]
    fn exact_release_and_identity() {
        let raw = manifest().to_string();
        let r = parse(raw.as_bytes()).unwrap();
        assert_eq!(r.tag(), TAG);
        assert!(!format!("{r:?}").contains("sensitive"));
        assert!(!r.newer_than(Some(&r)).unwrap());
        let next = parse(raw.replace(TAG, "202612170935").as_bytes()).unwrap();
        assert!(next.newer_than(Some(&r)).is_err());
        let older = parse(raw.replace(TAG, "202512170935").as_bytes()).unwrap();
        assert!(older.newer_than(Some(&r)).is_err());
        let mut v = manifest();
        v["assets"].as_array_mut().unwrap().reverse();
        assert_eq!(parse(v.to_string().as_bytes()).unwrap(), r);
        for bad in [
            "202602290935",
            "202612162400",
            "202612160960",
            "202614160936",
            "202612160935/",
            "20261216093",
            "20261216093x",
        ] {
            assert!(parse(raw.replace(TAG, bad).as_bytes()).is_err());
        }
        for (old, new) in [
            ("\"id\":55", "\"id\":55,\"id\":55"),
            (
                "\"name\":\"geoip.dat\"",
                "\"name\":\"geoip.dat\",\"name\":\"geoip.dat\"",
            ),
            ("\"size\":123", "\"size\":123,\"size\":123"),
            ("\"digest\":", "\"digest\":null,\"digest\":"),
            ("\"assets\":", "\"assets\":[],\"assets\":"),
            ("\"draft\":false", "\"draft\":false,\"draft\":false"),
            ("\"prerelease\":false", "\"prerelease\":true"),
            ("\"state\":\"uploaded\"", "\"state\":\"open\""),
            ("\"id\":55", "\"id\":0"),
            ("\"size\":123", "\"size\":33554433"),
            ("\"size\":123", "\"size\":0"),
            ("sha256:", "sha1:"),
            ("geoip.dat", "GEOIP.DAT"),
            ("https://github.com", "https://other.invalid"),
            ("https://api.github.com", "https://other.invalid"),
        ] {
            let bad = raw.replacen(old, new, 1);
            assert_ne!(bad, raw);
            assert!(parse(bad.as_bytes()).is_err(), "{old}");
        }
        for key in ["id", "url", "tag_name", "draft", "prerelease", "assets"] {
            let mut v = manifest();
            v.as_object_mut().unwrap().remove(key);
            assert!(parse(v.to_string().as_bytes()).is_err());
        }
        for key in [
            "id",
            "name",
            "url",
            "browser_download_url",
            "size",
            "digest",
            "state",
        ] {
            let mut v = manifest();
            v["assets"][1].as_object_mut().unwrap().remove(key);
            assert!(parse(v.to_string().as_bytes()).is_err());
        }
        for duplicate in [
            json!({"id":8,"name":"different"}),
            json!({"id":11,"name":"GeoIp.dat"}),
            json!({"id":11,"name":"EXTRA.DAT"}),
        ] {
            let mut v = manifest();
            v["assets"].as_array_mut().unwrap().push(duplicate);
            assert!(parse(v.to_string().as_bytes()).is_err());
        }
        let mut v = manifest();
        v["assets"][1]["browser_download_url"] = json!(format!("{WEB}latest/geosite.dat"));
        assert!(parse(v.to_string().as_bytes()).is_err());
        v["assets"].as_array_mut().unwrap().remove(1);
        assert!(parse(v.to_string().as_bytes()).is_err());
    }
}
