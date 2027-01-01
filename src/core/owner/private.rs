//! Safe platform-specific I/O for ownership records and local credentials.

use crate::core::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

fn denied() -> Error {
    Error::PermissionDenied("Vault ownership files are not private or were replaced".into())
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::core) struct FileIdentity {
    device: u64,
    inode: u64,
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::core) struct FileIdentity {
    volume: u64,
    index: u64,
}

impl FileIdentity {
    #[cfg(unix)]
    pub(in crate::core) fn of(file: &File) -> Result<Self> {
        Self::from_metadata(&file.metadata()?)
    }

    #[cfg(windows)]
    pub(in crate::core) fn of(file: &File) -> Result<Self> {
        let information = winapi_util::file::information(file)?;
        Ok(Self {
            volume: information.volume_serial_number(),
            index: information.file_index(),
        })
    }

    #[cfg(unix)]
    fn at_path(path: &Path) -> Result<Self> {
        Self::from_metadata(&fs::symlink_metadata(path)?)
    }

    #[cfg(windows)]
    fn at_path(path: &Path) -> Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004)
            .custom_flags(0x0200_0000 | 0x0020_0000)
            .open(path)?;
        if is_reparse(&file.metadata()?) {
            return Err(denied());
        }
        Self::of(&file)
    }

    #[cfg(unix)]
    fn from_metadata(metadata: &fs::Metadata) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

pub(in crate::core) struct PrivateDirectory {
    path: PathBuf,
    file: File,
    private: bool,
}

impl PrivateDirectory {
    pub(in crate::core) fn vault(path: &Path) -> Result<Self> {
        let path = fs::canonicalize(path)?;
        let file = open_directory(&path)?;
        validate_directory(&file, false)?;
        Ok(Self {
            path,
            file,
            private: false,
        })
    }

    pub(in crate::core) fn path(&self) -> &Path {
        &self.path
    }

    fn verify_scope(&self) -> Result<()> {
        validate_directory(&self.file, self.private)?;
        let metadata = fs::symlink_metadata(&self.path)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || FileIdentity::at_path(&self.path)? != FileIdentity::of(&self.file)?
        {
            return Err(denied());
        }
        Ok(())
    }

    pub(in crate::core) fn child(&self, name: &str, create: bool) -> Result<Self> {
        self.verify_scope()?;
        validate_component(name)?;
        let path = self.path.join(name);
        if create {
            self.create_directory(name)?;
        }
        let file = self.open_directory(name)?;
        validate_directory(&file, true)?;
        Ok(Self {
            path,
            file,
            private: true,
        })
    }

    #[cfg(unix)]
    fn create_directory(&self, name: &str) -> Result<()> {
        match rustix::fs::mkdirat(
            &self.file,
            name,
            rustix::fs::Mode::from_bits_truncate(0o700),
        ) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::EXIST) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(windows)]
    fn create_directory(&self, name: &str) -> Result<()> {
        let path = self.path.join(name);
        match fs::create_dir(&path) {
            Ok(()) => {
                let mut directory = open_directory_for_acl(&path)?;
                set_private_acl(&mut directory, true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(unix)]
    fn open_directory(&self, name: &str) -> Result<File> {
        let file = rustix::fs::openat(
            &self.file,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;
        Ok(file.into())
    }

    #[cfg(windows)]
    fn open_directory(&self, name: &str) -> Result<File> {
        open_directory(&self.path.join(name))
    }

    pub(in crate::core) fn open_file(&self, name: &str, create: bool) -> Result<File> {
        self.verify_scope()?;
        validate_component(name)?;
        let file = self.open_file_platform(name, create)?;
        validate_file(&file)?;
        self.verify_file(name, FileIdentity::of(&file)?)?;
        Ok(file)
    }

    #[cfg(unix)]
    fn open_file_platform(&self, name: &str, create: bool) -> Result<File> {
        let mut flags =
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC;
        if create {
            flags |= rustix::fs::OFlags::CREATE;
        }
        // Darwin can transiently report ENOENT when independent O_CREAT
        // calls race for one name. The stable-name retry does not unlink or
        // replace a competing process's lock.
        let mut attempts = 0;
        loop {
            match rustix::fs::openat(
                &self.file,
                name,
                flags,
                rustix::fs::Mode::from_bits_truncate(0o600),
            ) {
                Err(rustix::io::Errno::NOENT) if create && attempts < 16 => attempts += 1,
                result => return Ok(result?.into()),
            }
        }
    }

    #[cfg(windows)]
    fn open_file_platform(&self, name: &str, create: bool) -> Result<File> {
        use std::os::windows::fs::OpenOptionsExt;
        let path = self.path.join(name);
        if create {
            match create_private_file(&path) {
                Ok(file) => drop(file),
                Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        // Share delete access: the published record stays open with DELETE
        // access, so a reader that refused to share it would fail with a
        // sharing violation. Identities are checked after every open.
        Ok(OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004)
            .custom_flags(0x0020_0000)
            .open(path)?)
    }

    pub(in crate::core) fn create_file(&self, name: &str) -> Result<File> {
        self.verify_scope()?;
        validate_component(name)?;
        #[cfg(unix)]
        let file: File = rustix::fs::openat(
            &self.file,
            name,
            rustix::fs::OFlags::RDWR
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_bits_truncate(0o600),
        )?
        .into();
        #[cfg(windows)]
        let file = create_private_file(&self.path.join(name))?;
        validate_file(&file)?;
        Ok(file)
    }

    pub(in crate::core) fn verify_file(&self, name: &str, identity: FileIdentity) -> Result<()> {
        self.verify_scope()?;
        validate_component(name)?;
        #[cfg(unix)]
        {
            let metadata =
                rustix::fs::statat(&self.file, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)?;
            if metadata.st_mode & libc::S_IFMT != libc::S_IFREG
                || metadata.st_nlink != 1
                || metadata.st_uid != rustix::process::geteuid().as_raw()
                || metadata.st_mode & 0o777 != 0o600
                || metadata.st_dev as u64 != identity.device
                || metadata.st_ino != identity.inode
            {
                return Err(denied());
            }
        }
        #[cfg(windows)]
        {
            let metadata = fs::symlink_metadata(self.path.join(name))?;
            if !metadata.is_file()
                || is_reparse(&metadata)
                || FileIdentity::at_path(&self.path.join(name))? != identity
            {
                return Err(denied());
            }
        }
        Ok(())
    }

    pub(in crate::core) fn replace(&self, source: &str, target: &str) -> Result<()> {
        self.verify_scope()?;
        validate_component(source)?;
        validate_component(target)?;
        #[cfg(unix)]
        rustix::fs::renameat(&self.file, source, &self.file, target)?;
        #[cfg(windows)]
        fs::rename(self.path.join(source), self.path.join(target))?;
        Ok(())
    }

    pub(in crate::core) fn remove(&self, name: &str) -> Result<()> {
        self.verify_scope()?;
        validate_component(name)?;
        #[cfg(unix)]
        rustix::fs::unlinkat(&self.file, name, rustix::fs::AtFlags::empty())?;
        #[cfg(windows)]
        fs::remove_file(self.path.join(name))?;
        Ok(())
    }

    pub(in crate::core) fn identity(&self) -> Result<FileIdentity> {
        self.verify_scope()?;
        FileIdentity::of(&self.file)
    }

    /// Remove only this checked empty child, never recursively remove contents.
    pub(in crate::core) fn remove_empty_child(
        &self,
        name: &str,
        identity: FileIdentity,
    ) -> Result<()> {
        let child = self.child(name, false)?;
        if child.identity()? != identity {
            return Err(denied());
        }
        drop(child);
        self.verify_scope()?;
        #[cfg(unix)]
        rustix::fs::unlinkat(&self.file, name, rustix::fs::AtFlags::REMOVEDIR)?;
        #[cfg(windows)]
        fs::remove_dir(self.path.join(name))?;
        Ok(())
    }

    pub(in crate::core) fn sync(&self) -> Result<()> {
        #[cfg(unix)]
        self.file.sync_all()?;
        // Windows has no portable directory-fsync operation. The published
        // file itself is flushed before rename on both platforms.
        Ok(())
    }
}

fn validate_component(name: &str) -> Result<()> {
    let mut components = Path::new(name).components();
    if !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(unix)]
fn open_directory(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

#[cfg(windows)]
fn open_directory(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .read(true)
        .share_mode(0x0000_0001 | 0x0000_0002)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?)
}

#[cfg(windows)]
fn open_directory_for_acl(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .access_mode(0x0002_0000 | 0x0004_0000 | 0x0000_0001)
        .share_mode(0x0000_0001 | 0x0000_0002)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(path)?)
}

#[cfg(unix)]
fn validate_directory(file: &File, private: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o022 != 0
        || (private && metadata.mode() & 0o777 != 0o700)
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(unix)]
fn validate_file(file: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(denied());
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & 0x0000_0400 != 0
}

#[cfg(windows)]
fn validate_directory(file: &File, private: bool) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || is_reparse(&metadata) {
        return Err(denied());
    }
    validate_acl(file, private)
}

#[cfg(windows)]
fn validate_file(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || is_reparse(&metadata)
        || winapi_util::file::information(file)?.number_of_links() != 1
    {
        return Err(denied());
    }
    validate_acl(file, true)
}

#[cfg(windows)]
fn validate_acl(file: &File, private: bool) -> Result<()> {
    use windows_permissions::constants::{AceFlags, AceType, SeObjectType, SecurityInformation};
    let current = windows_permissions::utilities::current_process_sid()?;
    // `WindowsSecure for File` asks with SE_UNKNOWN_OBJECT_TYPE, which Windows
    // rejects as ERROR_INVALID_PARAMETER; a file handle must name SE_FILE_OBJECT.
    let descriptor = windows_permissions::wrappers::GetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )?;
    // An elevated administrator's new objects are owned by the Administrators
    // group rather than the user; administrators are privileged regardless.
    let owner = descriptor.owner().ok_or_else(denied)?;
    if owner != &*current && owner.to_string() != "S-1-5-32-544" {
        return Err(denied());
    }
    let acl = descriptor.dacl().ok_or_else(denied)?;
    let mut owner_allowed = false;
    for index in 0..acl.len() {
        let ace = acl.get_ace(index).ok_or_else(denied)?;
        // An inherit-only entry grants nothing on this object itself.
        if ace.ace_type() == AceType::ACCESS_DENIED_ACE_TYPE
            || ace.flags().contains(AceFlags::InheritOnly)
        {
            continue;
        }
        if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE {
            return Err(denied());
        }
        let sid = ace.sid().ok_or_else(denied)?;
        let text = sid.to_string();
        if sid == &*current {
            owner_allowed = true;
        } else if text == "S-1-3-4" {
            // OWNER RIGHTS grants only the object's owner, checked above;
            // Python 3.13 and later create 0o700 directories this way.
            owner_allowed |= owner == &*current;
        } else if text == "S-1-5-18" || text == "S-1-5-32-544" {
            // System and administrators are already privileged on Windows,
            // as root is on Unix, where a 0600 file does not exclude it. A
            // file created in an ordinary user directory inherits both.
        } else if private {
            return Err(denied());
        } else {
            // Other users may read vault ciphertext but must not replace its
            // protected discovery record or private-directory name.
            let write_mask = 0x1000_0000 | 0x4000_0000 | 0x000d_0156;
            if ace.mask().bits() & write_mask != 0 {
                return Err(denied());
            }
        }
    }
    if !owner_allowed {
        return Err(denied());
    }
    Ok(())
}

#[cfg(windows)]
fn set_private_acl(file: &mut File, directory: bool) -> Result<()> {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::{LocalBox, SecurityDescriptor};
    let current = windows_permissions::utilities::current_process_sid()?;
    let inheritance = if directory { "OICI" } else { "" };
    let descriptor: LocalBox<SecurityDescriptor> =
        format!("D:P(A;{inheritance};FA;;;{current})").parse()?;
    windows_permissions::wrappers::SetSecurityInfo(
        file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )?;
    validate_acl(file, true)
}

/// Create a new directory readable and writable only by the current user;
/// files and directories created below it inherit that access. An existing
/// path is an `AlreadyExists` I/O error.
#[cfg(windows)]
pub(in crate::core) fn create_private_directory(path: &Path) -> Result<()> {
    fs::create_dir(path)?;
    let mut directory = open_directory_for_acl(path)?;
    set_private_acl(&mut directory, true)
}

pub(in crate::core) fn create_private_file(path: &Path) -> Result<File> {
    let parent = path.parent().ok_or_else(denied)?;
    let directory = open_directory(parent)?;
    // owner.json is atomically published in the vault directory, which need
    // not be unreadable; tokens are created in the strictly private child.
    let is_owner_temporary = path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(".owner-") && name.ends_with(".tmp"));
    validate_directory(&directory, !is_owner_temporary)?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .access_mode(0x001f_01ff)
            .share_mode(0x0000_0001 | 0x0000_0002 | 0x0000_0004)
            .create_new(true)
            .custom_flags(0x0020_0000)
            .open(path)?;
        set_private_acl(&mut file, false)?;
        file
    };
    validate_file(&file)?;
    Ok(file)
}

pub(in crate::core) fn open_private_file(path: &Path) -> Result<File> {
    let parent = path.parent().ok_or_else(denied)?;
    let directory = open_directory(parent)?;
    validate_directory(&directory, true)?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?
    };
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)?
    };
    validate_file(&file)?;
    if FileIdentity::at_path(path)? != FileIdentity::of(&file)? {
        return Err(denied());
    }
    Ok(file)
}

#[cfg(unix)]
pub(in crate::core) fn open_credential_file(path: &Path) -> Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let parent = path.parent().ok_or_else(denied)?;
    let directory = open_directory(parent)?;
    let metadata = directory.metadata()?;
    let user = rustix::process::geteuid().as_raw();
    if !metadata.is_dir()
        || (metadata.uid() != user && metadata.uid() != 0)
        || metadata.mode() & 0o022 != 0
    {
        return Err(denied());
    }
    // NONBLOCK prevents a substituted FIFO from blocking before type validation.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != user
        || metadata.nlink() != 1
        || ![0o400, 0o600].contains(&(metadata.mode() & 0o777))
    {
        return Err(denied());
    }
    if FileIdentity::at_path(path)? != FileIdentity::of(&file)? {
        return Err(denied());
    }
    Ok(file)
}

#[cfg(windows)]
pub(in crate::core) fn open_credential_file(path: &Path) -> Result<File> {
    open_private_file(path)
}
