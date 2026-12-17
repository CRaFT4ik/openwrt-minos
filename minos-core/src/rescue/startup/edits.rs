//! Exact edits for the first protected boot. The libuci cursor is the
//! original semantic authority. This deliberately small byte grammar refuses
//! merged/repeated declarations, escapes, multiline values and continuations.
//! Both images must agree with the entire corresponding startup projection.
use super::*;

use eligibility::{
    Eligibility,
    Ineligible::{self, Files, Unavailable},
};
type Check<T> = std::result::Result<T, Ineligible>;
const LIMIT: usize = 256 * 1024;

struct Image {
    bytes: Vec<u8>,
    mode: u32,
    gid: u32,
}
pub(super) struct Original {
    pub(super) id: [u8; 32],
    firewall: [u8; 32],
    network: Image,
    rescue: Image,
}

pub(super) fn capture() -> Check<Original> {
    capture_in(Path::new("/etc/config"), Path::new("/tmp/.uci"), 0)
}

fn capture_in(dir: &Path, deltas: &Path, uid: u32) -> Check<Original> {
    eligibility::pending(deltas, uid)?;
    let mut stamp = Sha256::new();
    let (mut network, mut rescue, mut firewall) = (None, None, None);
    let digest = scan_config(dir, deltas, uid, |name, m, bytes| {
        stamp.update(m.dev().to_be_bytes());
        stamp.update(m.ino().to_be_bytes());
        stamp.update(m.ctime().to_be_bytes());
        stamp.update(m.ctime_nsec().to_be_bytes());
        stamp.update(m.gid().to_be_bytes());
        stamp.update(m.mode().to_be_bytes());
        let img = Image {
            bytes,
            mode: m.mode() & 0o7777,
            gid: m.gid(),
        };
        match name {
            "firewall" => firewall = Some(img.hash(&img.bytes)),
            "network" => network = Some(img),
            "minos_rescue" => rescue = Some(img),
            _ => {}
        }
    })
    .map_err(|_| Files)?;
    stamp.update(digest);
    let network = network.ok_or(Files)?;
    if network.mode & 0o7000 != 0 {
        return Err(Files);
    }
    Ok(Original {
        id: stamp.finalize().into(),
        firewall: firewall.ok_or(Files)?,
        network,
        rescue: rescue.ok_or(Files)?,
    })
}

impl Image {
    fn hash(&self, bytes: &[u8]) -> [u8; 32] {
        Sha256::new()
            .chain_update(self.mode.to_be_bytes())
            .chain_update(self.gid.to_be_bytes())
            .chain_update(bytes)
            .finalize()
            .into()
    }
}

impl Original {
    // At boot an interrupted transaction may already have enabled the
    // guard. Reconstruct the disabled input only after comparing real
    // bytes with libuci. No file is written by this projection.
    #[allow(dead_code)]
    pub(super) fn resume(mut self, mut cursor: Value) -> Result<Edits> {
        let enabled = cursor["minos_rescue"][0]["enabled"] == "1";
        if enabled {
            let Patch::Digit(index) = scan(
                &self.rescue.bytes,
                &cursor["minos_rescue"],
                "main",
                "enabled",
            )?
            else {
                return Err(invalid());
            };
            self.rescue.bytes[index] = b'0';
            cursor["minos_rescue"][0]["enabled"] = json!("0");
        }
        let mut edits = self.verify(cursor).map_err(|_| invalid())?;
        if enabled {
            edits.rescue.source.bytes.clone_from(&edits.rescue.proposed);
        }
        Ok(edits)
    }

    pub(super) fn verify(self, cursor: Value) -> Check<Edits> {
        let (network, rescue) =
            project(&self.network.bytes, &self.rescue.bytes, cursor).map_err(|_| Files)?;
        Ok(Edits {
            firewall: self.firewall,
            network: Edit {
                source: self.network,
                proposed: network,
            },
            rescue: Edit {
                source: self.rescue,
                proposed: rescue,
            },
        })
    }
}

/// Data only. Future writer must consume controller authority separately,
/// compare exact preimages under exclusion and verify the installed cursor.
#[allow(dead_code)]
pub(crate) struct Edits {
    firewall: [u8; 32],
    pub(crate) network: Edit,
    pub(crate) rescue: Edit,
}

impl Edits {
    // Filesystem identity can change across reboot. Bind all bytes,
    // groups and modes in each permitted write order instead.
    #[allow(dead_code)]
    pub(super) fn images(&self) -> [[u8; 32]; 3] {
        let hash = |guard: &[u8], network: &[u8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(b"minos-config-v1")
                .chain_update(self.rescue.source.hash(guard))
                .chain_update(self.network.source.hash(network))
                .chain_update(self.firewall)
                .finalize()
                .into()
        };
        [
            hash(self.rescue.original(), self.network.original()),
            hash(self.rescue.replacement(), self.network.original()),
            hash(self.rescue.replacement(), self.network.replacement()),
        ]
    }
}

pub(crate) struct Edit {
    source: Image,
    proposed: Vec<u8>,
}
#[allow(dead_code)]
impl Edit {
    pub(super) fn dhcp(bytes: Vec<u8>, mode: u32, gid: u32, proposed: Vec<u8>) -> Self {
        Self {
            source: Image { bytes, mode, gid },
            proposed,
        }
    }
    pub(crate) fn original(&self) -> &[u8] {
        &self.source.bytes
    }
    pub(crate) fn replacement(&self) -> &[u8] {
        &self.proposed
    }
    pub(crate) fn mode(&self) -> u32 {
        self.source.mode
    }
    pub(crate) fn gid(&self) -> u32 {
        self.source.gid
    }
    pub(crate) fn changed(&self) -> bool {
        self.original() != self.replacement()
    }
}
#[allow(dead_code)]
pub(crate) fn prepare(expected: &Eligibility) -> Check<Edits> {
    eligibility::tools()?;
    checked(expected.config_id, expected.wan_change, capture, || {
        settings().map_err(|_| Unavailable)
    })
}

fn checked(
    id: [u8; 32],
    wan_change: bool,
    read: impl Fn() -> Check<Original>,
    cursor: impl FnOnce() -> Check<Value>,
) -> Check<Edits> {
    let original = read()?;
    if original.id != id {
        return Err(Unavailable);
    }
    let edits = original.verify(cursor()?)?;
    if wan_change != edits.network.changed() || read()?.id != id {
        return Err(Unavailable);
    }
    Ok(edits)
}
enum Patch {
    Digit(usize),
    Insert(usize, bool),
}

fn word(token: &str) -> Result<&str> {
    let s = match token.as_bytes()[0] {
        b'\'' | b'"' => token[1..].strip_suffix(&token[..1]).ok_or_else(invalid)?,
        _ => token,
    };
    require(
        !s.is_empty()
            && s.len() <= 1024
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:/".contains(&b)),
    )?;
    Ok(s)
}

// Each config line consumes one cursor section, each option exactly one
// scalar or list. Cursor-generated names for anonymous rows are metadata.
fn scan(bytes: &[u8], cursor: &Value, section: &str, key: &str) -> Result<Patch> {
    require(bytes.len() <= LIMIT && !bytes.contains(&0))?;
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let rows = cursor.as_array().ok_or_else(invalid)?;
    let mut parsed = Vec::new();
    let mut target = false;
    let mut patch = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        offset += line.len();
        let body = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        require(!body.contains('\r') && !body.trim_end().ends_with('\\'))?;
        let data = body.split_once('#').map_or(body, |(s, _)| s);
        require(data.len() == body.len() || data.is_empty() || data.ends_with([' ', '\t']))?;
        let mut words = data.split([' ', '\t']).filter(|s| !s.is_empty());
        let Some(command) = words.next() else {
            continue;
        };
        let name = word(words.next().ok_or_else(invalid)?)?;
        let arg = words.next().map(word).transpose()?;
        require(words.next().is_none())?;
        if command == "config" {
            let row = rows.get(parsed.len()).ok_or_else(invalid)?;
            let anonymous = row
                .get(".anonymous")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            require(
                row[".type"] == name
                    && anonymous == arg.is_none()
                    && arg.is_none_or(|id| row[".name"] == id),
            )?;
            target = arg == Some(section);
            if target {
                require(patch.is_none() && line.ends_with('\n'))?;
                patch = Some(Patch::Insert(offset, line.ends_with("\r\n")));
            }
            parsed.push(serde_json::Map::new());
            continue;
        }
        let row = parsed.last_mut().ok_or_else(invalid)?;
        let value = arg.ok_or_else(invalid)?;
        require(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && row.len() <= 32)?;
        if target && name == key {
            require(command == "option" && matches!(value, "0" | "1"))?;
            // word returns a subslice of this input, excluding any quotes.
            patch = Some(Patch::Digit(
                value.as_ptr() as usize - bytes.as_ptr() as usize,
            ));
        }
        match command {
            "option" => require(row.insert(name.into(), json!(value)).is_none())?,
            "list" => {
                let list = row
                    .entry(name)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or_else(invalid)?;
                require(list.len() < 32)?;
                list.push(json!(value));
            }
            _ => return Err(invalid()),
        }
    }
    require(parsed.len() == rows.len())?;
    for (expected, actual) in rows.iter().zip(parsed) {
        let mut options = expected.as_object().ok_or_else(invalid)?.clone();
        for field in [".name", ".type", ".anonymous", ".index"] {
            options.remove(field);
        }
        require(options == actual)?;
    }
    patch.ok_or_else(invalid)
}

fn project(network: &[u8], rescue: &[u8], mut value: Value) -> Result<(Vec<u8>, Vec<u8>)> {
    let wan = scan(network, &value["network"], "wan", "auto")?;
    let main = scan(rescue, &value["minos_rescue"], "main", "enabled")?;
    let change = eligibility::project_settings(&mut value).map_err(|_| invalid())?;
    let mut next = network.to_vec();
    match wan {
        Patch::Digit(pos) => next[pos] = b'0',
        Patch::Insert(pos, crlf) => {
            let line = if crlf {
                "\toption auto '0'\r\n"
            } else {
                "\toption auto '0'\n"
            };
            require(next.len() + line.len() <= LIMIT)?;
            next.splice(pos..pos, line.bytes());
        }
    }
    require(change == (next != network))?;
    let Patch::Digit(pos) = main else {
        return Err(invalid());
    };
    let mut enabled = rescue.to_vec();
    enabled[pos] = b'1';
    scan(&next, &value["network"], "wan", "auto")?;
    scan(&enabled, &value["minos_rescue"], "main", "enabled")?;
    Ok((next, enabled))
}

#[cfg(test)]
mod tests {
    use super::*;
    const NETWORK:&str="# option auto '1'\nconfig interface 'loopback'\n option device 'lo'\n option proto 'static'\n option ipaddr '127.0.0.1/8'\nconfig device\n option name 'br-lan'\n option type 'bridge'\n list ports 'eth0'\nconfig interface 'lan'\n option device 'br-lan'\n option proto 'static'\n option ipaddr '192.0.2.1/24'\n option ip6addr '2001:db8:1::1/64'\nconfig interface 'wan' # uplink\n option device 'eth1'\n option proto 'static'\n option ipaddr '198.51.100.1'\n option netmask '255.255.255.0'\n option ip6addr '2001:db8:4::1/64'\n list dns '198.51.100.2'\n";
    const RESCUE:&str="config rescue 'main'\r\n\toption enabled \"0\"   # boot\r\n option profile 'static-bridge-v1'";
    fn cursor(auto: Option<&str>) -> Value {
        let mut v = super::super::tests::fixture();
        v["minos_rescue"][0]["enabled"] = json!("0");
        v["minos_rescue"][0]["profile"] = json!(authority::PROFILE);
        v["network"][1][".anonymous"] = json!(true);
        v["network"][3]["dns"] = json!(["198.51.100.2"]);
        if let Some(value) = auto {
            v["network"][3]["auto"] = json!(value);
        } else {
            v["network"][3].as_object_mut().unwrap().remove("auto");
        }
        v
    }

    #[test]
    fn file_images_preserve_attributes_and_refuse_changed_evidence() {
        use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
        use Ineligible::Pending;
        let root = Path::new("/tmp").join(format!("minos-config-edit-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let dir = root.join("config");
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let changes = root.join("deltas");
        let image = || capture_in(&dir, &changes, uid);
        let net = dir.join("network");
        let rescue = dir.join("minos_rescue");
        let fw = dir.join("firewall");
        let put = |p: &Path, data: &str, mode| {
            fs::write(p, data.as_bytes()).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
        };
        put(&net, NETWORK, 0o640);
        put(&rescue, RESCUE, 0o600);
        put(&fw, "config defaults\n", 0o644);
        let id = image().unwrap().id;
        let ok = checked(id, true, image, || Ok(cursor(None))).unwrap();
        assert_eq!(ok.network.mode(), 0o640);
        assert_eq!(ok.rescue.mode(), 0o600);
        assert_eq!(ok.rescue.gid(), fs::metadata(&rescue).unwrap().gid());
        assert_eq!(ok.network.original(), NETWORK.as_bytes());
        assert!(ok.rescue.changed() && ok.network.changed());
        assert_eq!(fs::read(&net).unwrap(), NETWORK.as_bytes());
        assert_eq!(fs::read(&rescue).unwrap(), RESCUE.as_bytes());
        assert_eq!(image().unwrap().id, id);
        assert!(!changes.exists());
        assert!(checked(id, false, image, || Ok(cursor(None))).is_err());
        assert!(checked(id, true, image, || {
            put(&fw, "config defaults\n# external edit\n", 0o644);
            Ok(cursor(None))
        })
        .is_err());
        assert!(checked(id, true, image, || panic!("stale")).is_err());
        fs::DirBuilder::new().mode(0o700).create(&changes).unwrap();
        let id = image().unwrap().id;
        assert!(matches!(
            checked(id, true, image, || {
                put(&changes.join("network"), "pending", 0o600);
                Ok(cursor(None))
            }),
            Err(Pending)
        ));
        fs::remove_file(changes.join("network")).unwrap();
        for mode in [0o660, 0o666, 0o4644] {
            put(&net, NETWORK, mode);
            assert!(matches!(image(), Err(Files)));
        }
        put(&net, NETWORK, 0o600);
        fs::hard_link(&net, root.join("alias")).unwrap();
        assert!(matches!(image(), Err(Files)));
        fs::remove_file(&net).unwrap();
        symlink(root.join("alias"), &net).unwrap();
        assert!(matches!(image(), Err(Files)));
        fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn exact_preservation_and_only_two_permitted_boot_edits() {
        for value in ["1", "'1'", "\"1\"", "0", "'0'", "\"0\""] {
            let original = format!("{NETWORK}\toption 'auto'  {value}\t # leave comments intact");
            let wanted = format!(
                "{NETWORK}\toption 'auto'  {}\t # leave comments intact",
                value.replace('1', "0")
            );
            let (network, rescue) = project(
                original.as_bytes(),
                RESCUE.as_bytes(),
                cursor(Some(value.trim_matches(['\'', '"']))),
            )
            .unwrap();
            assert_eq!(network, wanted.as_bytes());
            assert_eq!(rescue, RESCUE.replace("\"0\"", "\"1\"").as_bytes());
        }
        for nl in ["\r\n", "\n"] {
            let text = NETWORK.replace('\n', nl);
            let wanted = text.replace(
                &format!("# uplink{nl}"),
                &format!("# uplink{nl}\toption auto '0'{nl}"),
            );
            let (actual, _) = project(text.as_bytes(), RESCUE.as_bytes(), cursor(None)).unwrap();
            assert_eq!(actual, wanted.as_bytes());
        }
    }

    #[test]
    fn ambiguous_and_mismatched_declarations_never_reach_the_writer() {
        for suffix in [
            "option auto 1\noption auto 1",
            "list auto 1",
            "option auto 1; option auto 1",
            "option auto '1' garbage",
            "option auto '1",
            "option auto 1\0",
            "option auto 1\\\n# end",
            "option auto 1\nconfig interface 'wan'",
            "option auto 1\noption proto static",
            "option auto 1\nlist dns '198.51.100.2'",
            "option auto 1\noption dns '198.51.100.2'",
        ] {
            assert!(project(
                format!("{NETWORK}{suffix}").as_bytes(),
                RESCUE.as_bytes(),
                cursor(Some("1"))
            )
            .is_err());
        }
        for rescue in [
            RESCUE.replace("\"0\"", "1"),
            format!("{RESCUE}\noption enabled 0"),
            RESCUE.replace("main", "other"),
        ] {
            assert!(project(NETWORK.as_bytes(), rescue.as_bytes(), cursor(None)).is_err());
        }
        for changed in [
            NETWORK.replace("eth1", "eth2"),
            NETWORK.replace("list dns", "option dns"),
            NETWORK.replace("config device", "config device 'cfg1'"),
        ] {
            assert!(project(changed.as_bytes(), RESCUE.as_bytes(), cursor(None)).is_err());
        }
        assert!(project(NETWORK.as_bytes(), RESCUE.as_bytes(), cursor(Some("0"))).is_err());
        let mut state = cursor(None);
        state["defaults"][0]["flow_offloading_hw"] = json!("1");
        assert!(project(NETWORK.as_bytes(), RESCUE.as_bytes(), state).is_err());
    }
    #[test]
    fn replay_derives_only_remaining_edits_from_each_actual_cursor() {
        for initial in [None, Some("0"), Some("1")] {
            let input = match initial {
                None => NETWORK.to_owned(),
                Some(digit) => format!("{NETWORK} option auto '{digit}'\n"),
            };
            let original = |net: &[u8], rescue: &[u8]| Original {
                id: [0; 32],
                firewall: [1; 32],
                network: Image {
                    bytes: net.into(),
                    mode: 0o640,
                    gid: 17,
                },
                rescue: Image {
                    bytes: rescue.into(),
                    mode: 0o600,
                    gid: 0,
                },
            };
            let plan = original(input.as_bytes(), RESCUE.as_bytes())
                .verify(cursor(initial))
                .unwrap();
            let states = plan.images();
            assert_ne!(states[0], states[1]);
            assert_eq!(states[1] == states[2], initial == Some("0"));
            for step in 0..=2 {
                let ready = step == 2;
                let net = if ready {
                    plan.network.replacement()
                } else {
                    plan.network.original()
                };
                let guard = if step == 0 {
                    plan.rescue.original()
                } else {
                    plan.rescue.replacement()
                };
                let mut live = cursor(if ready { Some("0") } else { initial });
                if step != 0 {
                    live["minos_rescue"][0]["enabled"] = json!("1");
                }
                let pending = original(net, guard).resume(live.clone()).unwrap();
                assert_eq!(pending.images()[0], states[step]);
                assert_eq!(pending.images()[2], states[2]);
                let mut drift = original(net, guard);
                drift.firewall = [2; 32];
                assert_ne!(drift.resume(live.clone()).unwrap().images()[2], states[2]);
                live["minos_rescue"][0]["enabled"] = json!(if step == 0 { "1" } else { "0" });
                assert!(original(net, guard).resume(live).is_err());
            }
        }
    }
}
