//! Fail-closed page locking for retained keys and process-wide dump protection.
use crate::core::{Error, Result};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, OnceLock, Weak};
use zeroize::{Zeroize, Zeroizing};

// Each allocation owns complete OS pages. Dropping one key cannot unlock a
// neighboring key, even when the allocator places ordinary small objects nearby.
#[repr(align(4096))]
struct Page4(Zeroizing<[u8; 32]>);
#[repr(align(16384))]
struct Page16(Zeroizing<[u8; 32]>);
#[repr(align(65536))]
struct Page64(Zeroizing<[u8; 32]>);

/// Types made only of bytes, for which all-zero memory is a valid value.
///
/// # Safety
/// Every bit pattern of zeros must be a valid value of the implementing type.
#[allow(unsafe_code)]
unsafe trait ZeroValid {}
// SAFETY: each page type holds only a byte array behind `Zeroizing`.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Page4 {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Page16 {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Page64 {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Text4 {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Text16 {}
// SAFETY: as above.
#[allow(unsafe_code)]
unsafe impl ZeroValid for Text64 {}

/// Lock the pages under `address..address + size_bytes`, failing closed.
///
/// Windows bounds locked memory by the process's minimum working set, which
/// starts at a few hundred KiB. When a lock exceeds that quota, the minimum
/// and maximum working set grow by at least 1 MiB and the lock is retried.
fn lock_pages(address: *const u8, size_bytes: usize) -> Result<region::LockGuard> {
    let unavailable = || Error::Other("Memory locking is unavailable".into());
    #[cfg(windows)]
    {
        static GROWTH: std::sync::Mutex<()> = std::sync::Mutex::new(());
        if let Ok(lock) = region::lock(address, size_bytes) {
            return Ok(lock);
        }
        let _growth = GROWTH
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Ok(lock) = region::lock(address, size_bytes) {
            return Ok(lock);
        }
        grow_working_set(size_bytes).ok_or_else(unavailable)?;
        region::lock(address, size_bytes).map_err(|_| unavailable())
    }
    #[cfg(not(windows))]
    region::lock(address, size_bytes).map_err(|_| unavailable())
}

/// Raise both working-set bounds by the lock size plus 1 MiB of headroom.
#[cfg(windows)]
#[allow(unsafe_code)]
fn grow_working_set(size_bytes: usize) -> Option<()> {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };
    const HEADROOM_BYTES: usize = 1 << 20;
    let page_bytes = region::page::size();
    // Two extra pages cover a range that straddles page boundaries.
    let growth = size_bytes
        .div_ceil(page_bytes)
        .checked_add(2)?
        .checked_mul(page_bytes)?
        .checked_add(HEADROOM_BYTES)?;
    let (mut minimum, mut maximum) = (0usize, 0usize);
    // SAFETY: the pseudo-handle of the current process is always valid and
    // both out-pointers address live locals.
    if unsafe { GetProcessWorkingSetSize(GetCurrentProcess(), &mut minimum, &mut maximum) } == 0 {
        return None;
    }
    let minimum = minimum.checked_add(growth)?;
    let maximum = maximum.checked_add(growth)?.max(minimum);
    // SAFETY: as above; the call only adjusts this process's quotas.
    (unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), minimum, maximum) } != 0).then_some(())
}

/// Allocate a zeroed page directly on the heap. `Box::new(value)` would build
/// the page-aligned value on the stack first, and a debug build's realigned
/// 64 KiB frame faults on Windows before the function body runs.
#[allow(unsafe_code)]
fn zeroed_page<T: ZeroValid>() -> Box<T> {
    // SAFETY: `ZeroValid` guarantees that zeroed memory is a valid `T`.
    unsafe { Box::new_zeroed().assume_init() }
}
enum KeyPage {
    Small(Box<Page4>),
    Medium(Box<Page16>),
    Large(Box<Page64>),
}
impl KeyPage {
    fn bytes_mut(&mut self) -> &mut [u8; 32] {
        match self {
            Self::Small(page) => &mut page.0,
            Self::Medium(page) => &mut page.0,
            Self::Large(page) => &mut page.0,
        }
    }
    fn bytes(&self) -> &[u8; 32] {
        match self {
            Self::Small(page) => &page.0,
            Self::Medium(page) => &page.0,
            Self::Large(page) => &page.0,
        }
    }
}

/// A retained 32-byte key with an independent locked page. No Debug, Clone or
/// serialization. Transient cryptographic copies still need zeroizing guards.
pub struct LockedKey {
    page: KeyPage,
    lock: Option<region::LockGuard>,
}
impl LockedKey {
    /// Copy a key into an independent page after the OS confirms memory locking.
    pub fn new(bytes: &[u8; 32]) -> Result<Self> {
        let mut page = match region::page::size() {
            4096 => KeyPage::Small(zeroed_page()),
            16384 => KeyPage::Medium(zeroed_page()),
            65536 => KeyPage::Large(zeroed_page()),
            _ => return Err(Error::Unsupported("Unsupported memory page size".into())),
        };
        let lock = lock_pages(page.bytes().as_ptr(), 32)?;
        // Copy the secret only after the kernel confirms the lock succeeded.
        page.bytes_mut().copy_from_slice(bytes);
        Ok(Self {
            page,
            lock: Some(lock),
        })
    }
    /// Make an explicitly transient guarded copy for a cryptographic operation.
    pub fn snapshot(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(**self)
    }
}
impl Deref for LockedKey {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        self.page.bytes()
    }
}
impl DerefMut for LockedKey {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.page.bytes_mut()
    }
}
impl Drop for LockedKey {
    fn drop(&mut self) {
        // Wipe before unlocking, then free the allocation after the lock guard.
        self.page.bytes_mut().zeroize();
        drop(self.lock.take());
    }
}

type KeySlot = OnceLock<Zeroizing<[u8; 32]>>;
const SLOT_BYTES: usize = std::mem::size_of::<KeySlot>();

#[repr(C, align(4096))]
struct Slots4([KeySlot; 4096 / SLOT_BYTES]);
#[repr(C, align(16384))]
struct Slots16([KeySlot; 16384 / SLOT_BYTES]);
#[repr(C, align(65536))]
struct Slots64([KeySlot; 65536 / SLOT_BYTES]);

/// A `repr(C)` page whose only field, at offset 0, is `[KeySlot; LEN]`.
///
/// # Safety
/// The implementing type must be `repr(C)` with exactly that single field.
#[allow(unsafe_code)]
unsafe trait SlotPage {
    const LEN: usize;
}
// SAFETY: `Slots4` is `repr(C)` with one `[KeySlot; 4096 / SLOT_BYTES]` field.
#[allow(unsafe_code)]
unsafe impl SlotPage for Slots4 {
    const LEN: usize = 4096 / SLOT_BYTES;
}
// SAFETY: as above, for 16 KiB.
#[allow(unsafe_code)]
unsafe impl SlotPage for Slots16 {
    const LEN: usize = 16384 / SLOT_BYTES;
}
// SAFETY: as above, for 64 KiB.
#[allow(unsafe_code)]
unsafe impl SlotPage for Slots64 {
    const LEN: usize = 65536 / SLOT_BYTES;
}

/// Allocate a page of empty slots in place on the heap; see `zeroed_page`.
#[allow(unsafe_code)]
fn empty_slot_page<T: SlotPage>() -> Box<T> {
    let mut page = Box::<T>::new_uninit();
    let slots = page.as_mut_ptr().cast::<KeySlot>();
    for index in 0..T::LEN {
        // SAFETY: `SlotPage` places `[KeySlot; LEN]` at offset 0, so every
        // index below LEN addresses one uninitialized slot inside the box.
        unsafe { slots.add(index).write(OnceLock::new()) };
    }
    // SAFETY: the single field, and with it the whole value, is initialized;
    // padding after the array needs no initialization.
    unsafe { page.assume_init() }
}

enum KeySlots {
    Small(Box<Slots4>),
    Medium(Box<Slots16>),
    Large(Box<Slots64>),
}

impl KeySlots {
    fn as_slice(&self) -> &[KeySlot] {
        match self {
            Self::Small(page) => &page.0,
            Self::Medium(page) => &page.0,
            Self::Large(page) => &page.0,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [KeySlot] {
        match self {
            Self::Small(page) => &mut page.0,
            Self::Medium(page) => &mut page.0,
            Self::Large(page) => &mut page.0,
        }
    }
}

struct LockedKeyPage {
    slots: KeySlots,
    lock: Option<region::LockGuard>,
}

impl LockedKeyPage {
    fn new() -> Result<Self> {
        let slots = match region::page::size() {
            4096 => KeySlots::Small(empty_slot_page()),
            16384 => KeySlots::Medium(empty_slot_page()),
            65536 => KeySlots::Large(empty_slot_page()),
            _ => return Err(Error::Unsupported("Unsupported memory page size".into())),
        };
        let lock = lock_pages(slots.as_slice().as_ptr().cast::<u8>(), region::page::size())?;
        Ok(Self {
            slots,
            lock: Some(lock),
        })
    }
}

impl Drop for LockedKeyPage {
    fn drop(&mut self) {
        for slot in self.slots.as_mut_slice() {
            if let Some(bytes) = slot.get_mut() {
                (**bytes).zeroize();
            }
        }
        drop(self.lock.take());
    }
}

/// A retained key backed by an independently locked page shared by other keys.
/// A page is erased and unlocked when the last handle to any of its slots drops.
#[derive(Clone)]
pub(in crate::core) struct PooledKey {
    page: Arc<LockedKeyPage>,
    slot: usize,
}

impl PooledKey {
    pub(in crate::core) fn snapshot(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(**self)
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(in crate::core) fn page_address(&self) -> usize {
        self.page.slots.as_slice().as_ptr() as usize
    }
}

impl Deref for PooledKey {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        // The constructor initializes this exact slot before publishing a handle.
        self.page.slots.as_slice()[self.slot].wait()
    }
}

/// Fills unused slots of the current page. A weak reference keeps the allocator
/// from lengthening the lifetime of partially filled pages.
#[derive(Default)]
pub(in crate::core) struct KeyPool {
    current: Weak<LockedKeyPage>,
    next_slot: usize,
}

impl KeyPool {
    fn page_for(&mut self, count: usize) -> Result<Arc<LockedKeyPage>> {
        Ok(match self.current.upgrade() {
            Some(page) if self.next_slot + count <= page.slots.as_slice().len() => page,
            _ => {
                let page = Arc::new(LockedKeyPage::new()?);
                self.current = Arc::downgrade(&page);
                self.next_slot = 0;
                page
            }
        })
    }

    fn fill(&mut self, page: Arc<LockedKeyPage>, bytes: &[u8; 32]) -> Result<PooledKey> {
        let slot = self.next_slot;
        page.slots.as_slice()[slot]
            .set(Zeroizing::new(*bytes))
            .map_err(|_| Error::Corrupted("Locked key slot was already occupied".into()))?;
        self.next_slot += 1;
        Ok(PooledKey { page, slot })
    }

    pub(in crate::core) fn insert_pair(
        &mut self,
        first: &[u8; 32],
        second: &[u8; 32],
    ) -> Result<(PooledKey, PooledKey)> {
        let page = self.page_for(2)?;
        let first = self.fill(page.clone(), first)?;
        let second = self.fill(page, second)?;
        Ok((first, second))
    }

    #[cfg(test)]
    pub(in crate::core) fn insert(&mut self, bytes: &[u8; 32]) -> Result<PooledKey> {
        let page = self.page_for(1)?;
        self.fill(page, bytes)
    }
}

// Payload capacity is bounded independently of the OS page size. The allocation
// owns every page it touches, including unused zero-filled tail pages. A small
// secret locks only its occupied pages, never an unrelated allocator neighbor.
const SECRET_TEXT_CAPACITY_BYTES: usize = 65536;
#[repr(align(4096))]
struct Text4(Zeroizing<[u8; SECRET_TEXT_CAPACITY_BYTES]>);
#[repr(align(16384))]
struct Text16(Zeroizing<[u8; SECRET_TEXT_CAPACITY_BYTES]>);
#[repr(align(65536))]
struct Text64(Zeroizing<[u8; SECRET_TEXT_CAPACITY_BYTES]>);
enum TextPage {
    Small(Box<Text4>),
    Medium(Box<Text16>),
    Large(Box<Text64>),
}
impl TextPage {
    fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Small(page) => &mut page.0[..],
            Self::Medium(page) => &mut page.0[..],
            Self::Large(page) => &mut page.0[..],
        }
    }
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Small(page) => &page.0[..],
            Self::Medium(page) => &page.0[..],
            Self::Large(page) => &page.0[..],
        }
    }
}

/// Bounded immutable UTF-8 secret text, retained only after the kernel confirms
/// page locking. No Debug, Clone, mutation or serialization is exposed.
pub struct LockedSecretText {
    page: TextPage,
    length_bytes: usize,
    lock: Option<region::LockGuard>,
}
impl LockedSecretText {
    /// Lock an independent allocation before copying the provided UTF-8 bytes.
    /// Empty values and values over 64 KiB are rejected.
    pub fn new(value: &str) -> Result<Self> {
        harden_process_memory()?;
        if value.is_empty() || value.len() > SECRET_TEXT_CAPACITY_BYTES {
            return Err(Error::InvalidConfig(
                "Secret text is outside its size limit".into(),
            ));
        }
        let mut page = match region::page::size() {
            4096 => TextPage::Small(zeroed_page()),
            16384 => TextPage::Medium(zeroed_page()),
            65536 => TextPage::Large(zeroed_page()),
            _ => return Err(Error::Unsupported("Unsupported memory page size".into())),
        };
        let lock = lock_pages(page.bytes().as_ptr(), value.len())?;
        page.bytes_mut()[..value.len()].copy_from_slice(value.as_bytes());
        Ok(Self {
            page,
            length_bytes: value.len(),
            lock: Some(lock),
        })
    }
}
impl Deref for LockedSecretText {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        // The only constructor accepts UTF-8 and the buffer is immutable. If
        // damaged memory violates that invariant, credential validation rejects
        // the empty result before any request can be signed or sent.
        std::str::from_utf8(&self.page.bytes()[..self.length_bytes]).unwrap_or_default()
    }
}
impl Drop for LockedSecretText {
    fn drop(&mut self) {
        self.page.bytes_mut().zeroize();
        drop(self.lock.take());
    }
}

/// One-way protection for a process that owns vault secrets. Embedders inherit
/// these process-wide restrictions; unlocking never restores dump permissions.
pub fn harden_process_memory() -> Result<()> {
    #[cfg(unix)]
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| Error::Other("Core dump protection is unavailable".into()))?;
    #[cfg(target_os = "linux")]
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| Error::Other("Process dump protection is unavailable".into()))?;
    Ok(())
}

/// Revocation clears retained content keys even when a staged write or a read
/// snapshot outlives its Vault. Borrow guards cover only cryptographic CPU work.
pub(in crate::core) struct RevocableKey {
    key: std::sync::RwLock<RevocableKeyMaterial>,
}

pub(in crate::core) enum RevocableKeyMaterial {
    Standalone(LockedKey),
    Pooled(PooledKey),
    Cleared,
}

impl Deref for RevocableKeyMaterial {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Standalone(key) => key,
            Self::Pooled(key) => key,
            Self::Cleared => &[0; 32],
        }
    }
}

impl RevocableKey {
    pub(in crate::core) fn new(bytes: &[u8; 32]) -> Result<std::sync::Arc<Self>> {
        Ok(Self::from_material(RevocableKeyMaterial::Standalone(
            LockedKey::new(bytes)?,
        )))
    }

    pub(in crate::core) fn from_pooled(key: &PooledKey) -> Arc<Self> {
        Self::from_material(RevocableKeyMaterial::Pooled(key.clone()))
    }

    fn from_material(key: RevocableKeyMaterial) -> Arc<Self> {
        Arc::new(Self {
            key: std::sync::RwLock::new(key),
        })
    }

    pub(in crate::core) fn borrow(
        &self,
    ) -> Result<std::sync::RwLockReadGuard<'_, RevocableKeyMaterial>> {
        let key = self
            .key
            .read()
            .map_err(|_| Error::Locked("Content key is unavailable".into()))?;
        if matches!(*key, RevocableKeyMaterial::Cleared) {
            return Err(Error::Locked("Content key was revoked".into()));
        }
        Ok(key)
    }
    pub(in crate::core) fn revoke(&self) {
        let mut key = self
            .key
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *key = RevocableKeyMaterial::Cleared;
    }
    #[cfg(test)]
    pub(in crate::core) fn is_cleared(&self) -> bool {
        let key = self
            .key
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        matches!(*key, RevocableKeyMaterial::Cleared)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    #[test]
    fn secret_text_bounds_utf8_and_owned_pages_survive_a_neighbors_drop() {
        let first = LockedSecretText::new("first credential fixture").unwrap();
        let second = LockedSecretText::new("UTF-8 credential fixture 🔒").unwrap();
        assert_eq!(
            first.page.bytes().as_ptr() as usize % region::page::size(),
            0
        );
        assert_eq!(
            second.page.bytes().as_ptr() as usize % region::page::size(),
            0
        );
        assert_ne!(first.page.bytes().as_ptr(), second.page.bytes().as_ptr());
        drop(first);
        assert_eq!(&*second, "UTF-8 credential fixture 🔒");
        assert!(LockedSecretText::new("").is_err());
        assert!(LockedSecretText::new(&"x".repeat(65537)).is_err());
        let maximum = LockedSecretText::new(&"x".repeat(65536)).unwrap();
        assert_eq!(maximum.len(), 65536);
        #[cfg(target_os = "linux")]
        {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            for address in [
                second.page.bytes().as_ptr() as usize,
                maximum.page.bytes().as_ptr() as usize + 65535,
            ] {
                let mut inside = false;
                let mut locked = false;
                for line in smaps.lines() {
                    if let Some((start, end)) = line
                        .split_whitespace()
                        .next()
                        .and_then(|word| word.split_once('-'))
                    {
                        if let (Ok(start), Ok(end)) = (
                            usize::from_str_radix(start, 16),
                            usize::from_str_radix(end, 16),
                        ) {
                            inside = start <= address && address < end;
                        }
                    }
                    if inside && line.starts_with("VmFlags:") {
                        locked = line.split_whitespace().any(|flag| flag == "lo");
                        break;
                    }
                }
                assert!(locked, "A live credential page was not locked");
            }
        }
    }
    #[test]
    fn pooled_keys_share_lock_until_last_handle_drops() {
        let mut pool = KeyPool::default();
        let first = pool.insert(&[1; 32]).unwrap();
        let second = pool.insert(&[2; 32]).unwrap();
        assert!(Arc::ptr_eq(&first.page, &second.page));
        assert!(first.page.lock.is_some());
        let page = Arc::downgrade(&first.page);
        let revocable = RevocableKey::from_pooled(&second);
        drop(first);
        drop(second);
        assert!(page.upgrade().is_some());
        assert_eq!(**revocable.borrow().unwrap(), [2; 32]);
        revocable.revoke();
        assert!(revocable.borrow().is_err());
        assert!(page.upgrade().is_none());
    }

    #[test]
    fn keys_have_independent_pages_and_a_live_kernel_lock() {
        let first = LockedKey::new(&[1; 32]).unwrap();
        let second = LockedKey::new(&[2; 32]).unwrap();
        let size_bytes = region::page::size();
        assert_eq!(first.as_ptr() as usize % size_bytes, 0);
        assert_eq!(second.as_ptr() as usize % size_bytes, 0);
        assert_ne!(first.as_ptr(), second.as_ptr());
        drop(first);
        assert_eq!(*second, [2; 32]);
        #[cfg(target_os = "linux")]
        {
            let address = second.as_ptr() as usize;
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
            let mut found = false;
            let mut locked = false;
            for line in smaps.lines() {
                if let Some(range) = line
                    .split_whitespace()
                    .next()
                    .and_then(|word| word.split_once('-'))
                {
                    if let (Ok(start), Ok(end)) = (
                        usize::from_str_radix(range.0, 16),
                        usize::from_str_radix(range.1, 16),
                    ) {
                        found = start <= address && address < end;
                    }
                }
                if found && line.starts_with("VmFlags:") {
                    locked = line.split_whitespace().any(|flag| flag == "lo");
                    break;
                }
            }
            assert!(locked, "The retained key's kernel mapping is not locked");
        }
    }

    #[cfg(unix)]
    #[test]
    fn process_dump_protection_and_lock_failure_are_verified_in_an_isolated_child() {
        const CHILD: &str = "CIPHERFS_MEMORY_PROTECTION_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            harden_process_memory().unwrap();
            let limit = rustix::process::getrlimit(rustix::process::Resource::Core);
            assert_eq!(limit.current, Some(0));
            assert_eq!(limit.maximum, Some(0));
            #[cfg(target_os = "linux")]
            assert_eq!(
                rustix::process::dumpable_behavior().unwrap(),
                rustix::process::DumpableBehavior::NotDumpable
            );
            rustix::process::setrlimit(
                rustix::process::Resource::Memlock,
                rustix::process::Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )
            .unwrap();
            assert!(LockedKey::new(&[3; 32]).is_err());
            assert!(KeyPool::default().insert(&[3; 32]).is_err());
            assert!(LockedSecretText::new("lock-failure-canary").is_err());
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["core::crypto::memory::tests::process_dump_protection_and_lock_failure_are_verified_in_an_isolated_child", "--exact", "--nocapture"])
            .env(CHILD, "1").output().unwrap();
        assert!(
            output.status.success(),
            "Memory protection child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
