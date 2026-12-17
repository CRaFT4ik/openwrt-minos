//! Filesystem steps only, never an authorization or recovery decision.
//! Run with exclusive custody of these directories and UCI, including all
//! other root writers. Linux does not offer a content-CAS rename. Advisory
//! locks and exact preimage checks cannot exclude an uncooperative writer.
//! Any failure, including post-rename sync/readback, requires reconciliation.
use super::{candidate::RuntimeCandidate, edits::Edits, invalid, require};
use std::{
    ffi::CString,
    fs::{self, File, Metadata, OpenOptions},
    io::{Error, ErrorKind, Result, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use Target::*;

#[derive(Clone, Copy)]
enum Target {
    Journal,
    Runtime,
    Network,
    Dhcp,
    Rescue,
}
impl Target {
    fn directory(self) -> &'static str {
        match self {
            Journal | Runtime => "minos",
            Network | Rescue | Dhcp => "config",
        }
    }
    fn name(self) -> &'static str {
        match self {
            Journal => "first-install",
            Runtime => "runtime.json",
            Network => "network",
            Dhcp => "dhcp",
            Rescue => "minos_rescue",
        }
    }
    fn temp(self) -> &'static str {
        match self {
            Journal => ".first-install.writing",
            Runtime => ".runtime.json.writing",
            Network => ".minos-network.writing",
            Dhcp => ".minos-dhcp.writing",
            Rescue => ".minos-rescue.writing",
        }
    }
    fn limit(self) -> usize {
        match self {
            Journal => 32 << 10,
            Runtime => 4096,
            Network | Rescue | Dhcp => 256 << 10,
        }
    }
}
#[derive(Clone, Copy)]
struct Original<'a> {
    bytes: &'a [u8],
    mode: u32,
    gid: u32,
}
struct Root<'a> {
    etc: &'a Path,
    uid: u32,
    gid: u32,
}
fn root() -> Result<Root<'static>> {
    // SAFETY: Linux credential queries have no preconditions.
    require(unsafe { libc::getuid() == 0 && libc::geteuid() == 0 })?;
    Ok(Root {
        etc: Path::new("/etc"),
        uid: 0,
        gid: 0,
    })
}

pub(crate) fn discard_unpublished() -> Result<()> {
    root()?.discard_unpublished()
}
pub(crate) fn journal(bytes: &[u8]) -> Result<()> {
    root()?.publish(Journal, bytes, None)
}
pub(crate) fn runtime(candidate: &RuntimeCandidate) -> Result<()> {
    root()?.publish(Runtime, candidate.bytes(), None)
}
pub(crate) fn read_journal() -> Result<Option<Vec<u8>>> {
    root()?.read_journal()
}
pub(crate) fn clear_journal(exact: &[u8]) -> Result<()> {
    root()?.clear_journal(exact)
}
pub(crate) fn enable() -> Result<()> {
    root()?.enable()
}
pub(crate) fn network(edits: &Edits) -> Result<()> {
    apply(Network, &edits.network)
}
pub(crate) fn rescue(edits: &Edits) -> Result<()> {
    apply(Rescue, &edits.rescue)
}
pub(super) fn dhcp(edit: &super::edits::Edit) -> Result<()> {
    apply(Dhcp, edit)
}
fn apply(target: Target, edit: &super::edits::Edit) -> Result<()> {
    root()?.publish(
        target,
        edit.replacement(),
        Some(Original {
            bytes: edit.original(),
            mode: edit.mode(),
            gid: edit.gid(),
        }),
    )
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
fn same(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}
fn stable(a: &Metadata, b: &Metadata) -> bool {
    same(a, b) && a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec() && a.len() == b.len()
}
fn trusted_dir(path: &Path, uid: u32, private: bool) -> Result<Metadata> {
    let m = fs::symlink_metadata(path)?;
    require(
        m.is_dir()
            && m.uid() == uid
            && m.mode() & 0o7022 == 0
            && (!private || m.mode() & 0o777 == 0o700),
    )?;
    Ok(m)
}
struct Dir {
    uid: u32,
    private: bool,
    path: PathBuf,
    file: File,
}
impl Dir {
    fn name(&self, basename: &str) -> PathBuf {
        PathBuf::from(format!("/proc/thread-self/fd/{}", self.file.as_raw_fd())).join(basename)
    }
    fn check(&self) -> Result<()> {
        trusted_dir(self.path.parent().ok_or_else(invalid)?, self.uid, false)?;
        require(same(
            &self.file.metadata()?,
            &trusted_dir(&self.path, self.uid, self.private)?,
        ))
    }
    fn sync(&self) -> Result<()> {
        self.file.sync_all()?;
        self.check()
    }
}
#[derive(Clone, Copy)]
struct Spec {
    uid: u32,
    gid: u32,
    mode: u32,
    limit: usize,
}
impl Spec {
    fn valid(self, m: &Metadata) -> bool {
        m.is_file()
            && m.nlink() == 1
            && m.uid() == self.uid
            && m.gid() == self.gid
            && m.mode() & 0o7777 == self.mode
            && m.len() <= self.limit as u64
    }
    fn open(self, path: &Path) -> Result<File> {
        let m = fs::symlink_metadata(path)?;
        require(self.valid(&m))?;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path)?;
        require(stable(&m, &f.metadata()?))?;
        f.try_lock().map_err(Error::from)?;
        Ok(f)
    }
    fn read(self, f: &File, path: &Path) -> Result<Vec<u8>> {
        use std::os::unix::fs::FileExt;
        let m = f.metadata()?;
        require(self.valid(&m))?;
        let mut bytes = vec![0; m.len() as usize];
        f.read_exact_at(&mut bytes, 0)?;
        require(stable(&m, &fs::symlink_metadata(path)?))?;
        Ok(bytes)
    }
    fn write(self, f: &mut File, body: &[u8]) -> Result<()> {
        let m = f.metadata()?;
        require(m.uid() == self.uid && m.len() == 0 && m.is_file())?;
        if m.gid() != self.gid {
            std::os::unix::fs::fchown(&*f, None, Some(self.gid))?;
        }
        f.set_permissions(fs::Permissions::from_mode(self.mode))?;
        f.write_all(body)?;
        f.sync_all()
    }
}
impl Root<'_> {
    fn directory(&self, leaf: &str) -> Result<Dir> {
        let path = self.etc.join(leaf);
        let private = leaf == "minos";
        trusted_dir(self.etc, self.uid, false)?;
        let before = trusted_dir(&path, self.uid, private)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&path)?;
        require(same(&before, &file.metadata()?))?;
        let dir = Dir {
            file,
            path,
            uid: self.uid,
            private,
        };
        dir.check()?;
        Ok(dir)
    }
    fn private(&self, t: Target) -> Spec {
        Spec {
            uid: self.uid,
            gid: self.gid,
            mode: 0o600,
            limit: t.limit(),
        }
    }
    fn read_journal(&self) -> Result<Option<Vec<u8>>> {
        let d = self.directory(Journal.directory())?;
        let p = d.name(Journal.name());
        if !exists(&p)? {
            return Ok(None);
        }
        let spec = self.private(Journal);
        let f = spec.open(&p)?;
        let bytes = spec.read(&f, &p)?;
        require(!bytes.is_empty())?;
        d.check()?;
        Ok(Some(bytes))
    }
    fn clear_journal(&self, exact: &[u8]) -> Result<()> {
        require(!exact.is_empty() && exact.len() <= Journal.limit())?;
        let d = self.directory(Journal.directory())?;
        let p = d.name(Journal.name());
        let spec = self.private(Journal);
        let f = spec.open(&p)?;
        require(spec.read(&f, &p)? == exact)?;
        fs::remove_file(&p)?;
        d.sync()?;
        require(!exists(&p)? && f.metadata()?.nlink() == 0)
    }
    // An unpublished fallback is never authority, even when fully written.
    // Only the reserved private name on an untouched factory may be discarded.
    fn discard_unpublished(&self) -> Result<()> {
        let d = self.directory(Journal.directory())?;
        let temp = d.name(Journal.temp());
        if !exists(&temp)? {
            return Ok(());
        }
        let spec = self.private(Journal);
        let f = spec.open(&temp)?;
        let marker = d.name("runtime-new");
        let state = d.name("state");
        let permit = spec.open(&marker)?;
        let selector = spec.open(&state)?;
        for entry in fs::read_dir(d.name("."))? {
            let name = entry?.file_name();
            require(name == "runtime-new" || name == "state" || name == Journal.temp())?;
        }
        d.check()?;
        require(
            spec.read(&permit, &marker)? == super::authority::PERMIT
                && crate::store::factory_state(&spec.read(&selector, &state)?)
                && !exists(&d.name(Journal.name()))?,
        )?;
        spec.read(&f, &temp)?;
        fs::remove_file(&temp)?;
        d.sync()?;
        require(!exists(&temp)? && f.metadata()?.nlink() == 0)
    }
    fn publish(&self, t: Target, body: &[u8], old: Option<Original<'_>>) -> Result<()> {
        self.publish_with(t, body, old, link_new)
    }
    fn publish_with(
        &self,
        t: Target,
        body: &[u8],
        old: Option<Original<'_>>,
        link: fn(&Dir, &File, Target) -> Result<()>,
    ) -> Result<()> {
        require(!body.is_empty() && body.len() <= t.limit())?;
        let private = matches!(t, Journal | Runtime);
        require(private == old.is_none())?;
        let d = self.directory(t.directory())?;
        let path = d.name(t.name());
        let temp = d.name(t.temp());
        let mut spec = self.private(t);
        let original = if let Some(source) = old {
            require(
                !source.bytes.is_empty()
                    && source.mode & !0o755 == 0
                    && (!matches!(t, Rescue) || source.mode == 0o600),
            )?;
            spec.mode = source.mode;
            spec.gid = source.gid;
            let f = spec.open(&path)?;
            require(spec.read(&f, &path)? == source.bytes)?;
            Some((f, source.bytes))
        } else {
            require(!exists(&path)?)?;
            None
        };
        // A named fallback survives a crash. Never truncate or append an
        // existing inode, even one whose pathname is reserved by this writer.
        if exists(&temp)? {
            // Before fchown/fchmod only the empty creation inode is valid.
            let m = fs::symlink_metadata(&temp)?;
            let staged = if !private
                && m.len() == 0
                && m.mode() & 0o7777 == 0o600
                && (m.gid() == spec.gid || m.gid() == self.gid)
            {
                Spec {
                    mode: 0o600,
                    gid: m.gid(),
                    limit: 0,
                    ..spec
                }
            } else {
                spec
            };
            let f = staged.open(&temp)?;
            let prefix = staged.read(&f, &temp)?;
            require(body.starts_with(&prefix))?;
            fs::remove_file(&temp)?;
            d.sync()?;
        }
        if old.is_some_and(|o| o.bytes == body) {
            return d.check();
        }
        if private {
            if let Some(mut f) = anonymous(&d)? {
                f.try_lock().map_err(Error::from)?;
                spec.write(&mut f, body)?;
                d.check()?;
                match link(&d, &f, t) {
                    Ok(()) => {
                        f.sync_all()?;
                        d.sync()?;
                        return require(spec.read(&f, &path)? == body && !exists(&temp)?);
                    }
                    Err(e)
                        if matches!(
                            e.raw_os_error(),
                            Some(
                                libc::EOPNOTSUPP
                                    | libc::ENOENT
                                    | libc::ENOSYS
                                    | libc::EINVAL
                                    | libc::EPERM
                            )
                        ) =>
                    {
                        d.check()?;
                        require(f.metadata()?.nlink() == 0 && !exists(&path)? && !exists(&temp)?)?;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        let mut f = OpenOptions::new()
            .create_new(true)
            .mode(0o600)
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)?;
        f.try_lock().map_err(Error::from)?;
        spec.write(&mut f, body)?;
        d.check()?;
        require(spec.read(&f, &temp)? == body)?;
        if let Some((before, expected)) = original.as_ref() {
            require(spec.read(before, &path)? == *expected)?;
            fs::rename(&temp, &path)?;
        } else {
            rename_new(&d, t)?;
        }
        f.sync_all()?;
        d.sync()?;
        require(spec.read(&f, &path)? == body && !exists(&temp)?)
    }
    fn enable(&self) -> Result<()> {
        let init = self.directory("init.d")?;
        let rc = self.directory("rc.d")?;
        let script = init.name("minos-rescue");
        let before = fs::symlink_metadata(&script)?;
        require(
            before.is_file()
                && before.nlink() == 1
                && before.uid() == self.uid
                && before.mode() & 0o7777 == 0o755
                && before.len() > 0,
        )?;
        let paths = [rc.name("K89minos-rescue"), rc.name("S13minos-rescue")];
        let expected = "../init.d/minos-rescue";
        let check = |p: &Path| -> Result<()> {
            let link = fs::symlink_metadata(p)?;
            require(
                link.is_symlink()
                    && link.uid() == self.uid
                    && link.nlink() == 1
                    && fs::read_link(p)?.as_os_str() == expected
                    && stable(&before, &fs::symlink_metadata(&script)?)
                    && same(&before, &fs::metadata(p)?),
            )
        };
        for path in &paths {
            if exists(path)? {
                check(path)?;
            }
        }
        for path in &paths {
            if !exists(path)? {
                symlink(expected, path)?;
            }
            rc.sync()?;
            check(path)?;
        }
        check(&paths[0])?;
        init.check()
    }
}

fn anonymous(d: &Dir) -> Result<Option<File>> {
    match OpenOptions::new()
        .mode(0o600)
        .read(true)
        .write(true)
        .custom_flags(libc::O_TMPFILE)
        .open(d.name("."))
    {
        Ok(file) => Ok(Some(file)),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EISDIR | libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
            ) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}
fn link_new(d: &Dir, f: &File, t: Target) -> Result<()> {
    let name = CString::new(t.name()).map_err(|_| invalid())?;
    // SAFETY: both descriptors and NUL-terminated names live for the call.
    let rc = unsafe {
        libc::linkat(
            f.as_raw_fd(),
            c"".as_ptr(),
            d.file.as_raw_fd(),
            name.as_ptr(),
            libc::AT_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
fn rename_new(d: &Dir, t: Target) -> Result<()> {
    let old = CString::new(t.temp()).map_err(|_| invalid())?;
    let new = CString::new(t.name()).map_err(|_| invalid())?;
    let fd = d.file.as_raw_fd();
    // SAFETY: fixed Linux renameat2 ABI, live directory fd and path strings.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            old.as_ptr(),
            fd,
            new.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc != 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, DirBuilderExt};
    fn scratch(label: &str, f: impl FnOnce(&Root<'_>)) {
        let etc = Path::new("/tmp").join(format!("minos-publish-{label}-{}", std::process::id()));
        for name in ["", "minos", "config", "rc.d", "init.d"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(etc.join(name))
                .unwrap();
        }
        let m = fs::metadata(&etc).unwrap();
        f(&Root {
            etc: &etc,
            uid: m.uid(),
            gid: m.gid(),
        });
        fs::remove_dir_all(etc).unwrap();
    }
    fn put(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    #[test]
    fn named_fallback_cannot_overwrite_a_competing_entry() {
        scratch("fallback", |root| {
            let d = root.directory("minos").unwrap();
            for target in [Journal, Runtime] {
                let tmp = d.name(target.temp());
                let path = d.name(target.name());
                put(&tmp, b"new", 0o600);
                put(&path, b"other", 0o600);
                assert_eq!(
                    rename_new(&d, target).unwrap_err().kind(),
                    ErrorKind::AlreadyExists
                );
                assert_eq!(fs::read(&path).unwrap(), b"other");
                assert_eq!(fs::read(&tmp).unwrap(), b"new");
                fs::remove_file(&path).unwrap();
                rename_new(&d, target).unwrap();
                d.sync().unwrap();
                assert!(!tmp.exists());
                assert_eq!(fs::read(&path).unwrap(), b"new");
            }
        });
    }

    #[test]
    fn parent_permissions_must_remain_trusted() {
        scratch("directory", |root| {
            let d = root.directory("minos").unwrap();
            fs::set_permissions(&d.path, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(d.check().is_err());
            assert!(root.read_journal().is_err());
            assert!(root.publish(Journal, b"new", None).is_err());
            fs::set_permissions(&d.path, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(root.etc, fs::Permissions::from_mode(0o770)).unwrap();
            assert!(d.check().is_err());
        });
    }

    #[test]
    fn private_no_replace_and_exact_clear() {
        scratch("journal", |root| {
            assert!(root.read_journal().unwrap().is_none());
            for target in [Journal, Runtime] {
                let p = root.etc.join("minos").join(target.name());
                for input in [b"".as_slice(), &vec![0; target.limit() + 1]] {
                    assert!(root.publish(target, input, None).is_err());
                    assert!(!p.exists());
                }
                root.publish(target, b"trusted", None).unwrap();
                assert_eq!(fs::metadata(&p).unwrap().mode() & 0o7777, 0o600);
                for changed in [b"trusted".as_slice(), b"other"] {
                    assert!(root.publish(target, changed, None).is_err());
                    assert_eq!(fs::read(&p).unwrap(), b"trusted");
                }
            }
            assert_eq!(root.read_journal().unwrap().unwrap(), b"trusted");
            assert!(root.clear_journal(b"other").is_err());
            root.clear_journal(b"trusted").unwrap();
            assert!(root.read_journal().unwrap().is_none());
            assert!(root.clear_journal(b"trusted").is_err());
            assert_eq!(
                fs::read(root.etc.join("minos/runtime.json")).unwrap(),
                b"trusted"
            );
        })
    }

    #[test]
    fn both_uci_images_require_exact_preimage_and_keep_mode_and_group() {
        scratch("uci", |root| {
            for (target, mode) in [(Dhcp, 0o644), (Network, 0o640), (Rescue, 0o600)] {
                let p = root.etc.join("config").join(target.name());
                put(&p, b"old", mode);
                let update = |old, mode, gid, new| {
                    root.publish(
                        target,
                        new,
                        Some(Original {
                            bytes: old,
                            mode,
                            gid,
                        }),
                    )
                };
                assert!(update(b"odd", mode, root.gid, b"new").is_err());
                assert!(update(b"old", mode ^ 0o040, root.gid, b"new").is_err());
                assert!(update(b"old", mode, root.gid ^ 1, b"new").is_err());
                let locked = File::open(&p).unwrap();
                locked.try_lock().unwrap();
                assert!(update(b"old", mode, root.gid, b"new").is_err());
                drop(locked);
                let before = fs::metadata(&p).unwrap();
                update(b"old", mode, root.gid, b"old").unwrap();
                assert_eq!(before.ino(), fs::metadata(&p).unwrap().ino());
                update(b"old", mode, root.gid, b"new").unwrap();
                assert!(update(b"old", mode, root.gid, b"new").is_err());
                let after = fs::metadata(&p).unwrap();
                assert_eq!((after.mode(), after.gid()), (before.mode(), before.gid()));
                assert_eq!(fs::read(&p).unwrap(), b"new");
            }
        })
    }

    #[test]
    fn reserved_temporary_requires_bounded_exact_prefix_and_identity() {
        scratch("interrupted", |root| {
            for target in [Journal, Runtime, Network, Rescue, Dhcp] {
                let dir = root.etc.join(target.directory());
                let path = dir.join(target.name());
                let old = if matches!(target, Journal | Runtime) {
                    None
                } else {
                    put(&path, b"old", 0o600);
                    Some(Original {
                        bytes: b"old",
                        mode: 0o600,
                        gid: root.gid,
                    })
                };
                let tmp = dir.join(target.temp());
                for (bytes, mode) in [
                    (b"bad".as_slice(), 0o600),
                    (b"approved-long", 0o600),
                    (b"app", 0o644),
                ] {
                    put(&tmp, bytes, mode);
                    assert!(root.publish(target, b"approved", old).is_err());
                    assert_eq!(fs::read(&tmp).unwrap(), bytes);
                    fs::remove_file(&tmp).unwrap();
                }
                symlink(&path, &tmp).unwrap();
                assert!(root.publish(target, b"approved", old).is_err());
                assert_eq!(fs::read_link(&tmp).unwrap(), path);
                fs::remove_file(&tmp).unwrap();
                put(&tmp, b"app", 0o600);
                let alias = root.etc.join("foreign");
                fs::hard_link(&tmp, &alias).unwrap();
                assert!(root.publish(target, b"approved", old).is_err());
                fs::remove_file(alias).unwrap();
                root.publish(target, b"approved", old).unwrap();
                assert_eq!(fs::read(&path).unwrap(), b"approved");
                assert!(!tmp.exists());
            }
        })
    }

    #[test]
    fn only_empty_uci_staging_can_retain_creation_mode() {
        scratch("creation", |root| {
            let p = root.etc.join("config/network");
            let tmp = root.etc.join("config").join(Network.temp());
            put(&p, b"old", 0o644);
            let old = Some(Original {
                bytes: b"old",
                mode: 0o644,
                gid: root.gid,
            });
            put(&tmp, b"n", 0o600);
            assert!(root.publish(Network, b"new", old).is_err());
            put(&tmp, b"", 0o600);
            root.publish(Network, b"new", old).unwrap();
            assert_eq!(fs::read(&p).unwrap(), b"new");
        });
    }

    #[test]
    fn unpublished_journal_is_discarded_only_on_untouched_factory() {
        scratch("factory", |root| {
            let p = root.etc.join("minos");
            let tmp = p.join(Journal.temp());
            put(&tmp, b"prefix", 0o600);
            assert!(root.discard_unpublished().is_err());
            let _store = crate::store::Store::open_for_test(&p).unwrap();
            put(
                &p.join("runtime-new"),
                super::super::authority::PERMIT,
                0o600,
            );
            put(&p.join(Journal.name()), b"published", 0o600);
            assert!(root.discard_unpublished().is_err());
            assert_eq!(fs::read(&tmp).unwrap(), b"prefix");
            fs::remove_file(p.join(Journal.name())).unwrap();
            put(&tmp, b"prefix", 0o644);
            assert!(root.discard_unpublished().is_err());
            put(&tmp, b"prefix", 0o600);
            root.discard_unpublished().unwrap();
            root.discard_unpublished().unwrap();
            assert!(!tmp.exists());
        })
    }

    #[test]
    fn unsupported_anonymous_link_is_recoverable_only_without_a_destination() {
        scratch("link", |root| {
            root.publish_with(Journal, b"body", None, |_, _, _| {
                Err(Error::from_raw_os_error(libc::EOPNOTSUPP))
            })
            .unwrap();
            assert_eq!(root.read_journal().unwrap().unwrap(), b"body");
            if anonymous(&root.directory("minos").unwrap())
                .unwrap()
                .is_some()
            {
                assert!(root
                    .publish_with(Runtime, b"grant", None, |d, _, t| {
                        put(&d.name(t.name()), b"unexpected", 0o600);
                        Err(Error::from_raw_os_error(libc::EOPNOTSUPP))
                    })
                    .is_err());
                assert_eq!(
                    fs::read(root.etc.join("minos/runtime.json")).unwrap(),
                    b"unexpected"
                );
            }
        });
    }

    #[test]
    fn enable_only_exact_start_link_and_trusted_init() {
        scratch("enable", |root| {
            let init = root.etc.join("init.d/minos-rescue");
            let path = root.etc.join("rc.d/S13minos-rescue");
            assert!(root.enable().is_err());
            put(&init, b"init", 0o755);
            symlink("../init.d/./minos-rescue", &path).unwrap();
            assert!(root.enable().is_err());
            fs::remove_file(&path).unwrap();
            put(&path, b"foreign", 0o600);
            assert!(root.enable().is_err());
            assert_eq!(fs::read(&path).unwrap(), b"foreign");
            fs::remove_file(&path).unwrap();
            let stop = root.etc.join("rc.d/K89minos-rescue");
            symlink("../init.d/other", &stop).unwrap();
            assert!(root.enable().is_err());
            assert!(!path.exists());
            fs::remove_file(&stop).unwrap();
            root.enable().unwrap();
            assert_eq!(
                fs::read_link(&stop).unwrap().as_os_str(),
                "../init.d/minos-rescue"
            );
            let id = fs::symlink_metadata(&path).unwrap().ino();
            root.enable().unwrap();
            assert_eq!(fs::symlink_metadata(&path).unwrap().ino(), id);
            assert_eq!(
                fs::read_link(&path).unwrap().as_os_str(),
                "../init.d/minos-rescue"
            );
            put(&init, b"init", 0o777);
            assert!(root.enable().is_err());
        })
    }
}
