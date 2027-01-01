//! Read kernel counters directly: never enumerate mounts or query volume URLs.
#![allow(unsafe_code)]

use core_foundation_sys::{
    base::{CFAllocatorRef, CFGetTypeID, CFRelease, CFTypeRef},
    dictionary::{
        CFDictionaryGetTypeID, CFDictionaryGetValue, CFDictionaryRef, CFMutableDictionaryRef,
    },
    number::{CFNumberGetTypeID, CFNumberGetValue, kCFNumberSInt64Type},
    string::{
        CFStringCreateWithCString, CFStringGetCString, CFStringGetTypeID, CFStringRef,
        kCFStringEncodingUTF8,
    },
};
use serde_json::{Value, json};
use std::{
    ffi::{CStr, c_char},
    mem::MaybeUninit,
    ptr,
};

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
    fn IOServiceGetMatchingServices(
        port: u32,
        matching: CFDictionaryRef,
        iterator: *mut u32,
    ) -> i32;
    fn IOIteratorNext(iterator: u32) -> u32;
    fn IOObjectRelease(object: u32) -> i32;
    fn IORegistryEntryGetRegistryEntryID(entry: u32, id: *mut u64) -> i32;
    fn IORegistryEntryCreateCFProperty(
        entry: u32,
        key: CFStringRef,
        allocator: CFAllocatorRef,
        options: u32,
    ) -> CFTypeRef;
    fn IORegistryEntryGetChildIterator(entry: u32, plane: *const c_char, iterator: *mut u32)
    -> i32;
}

struct Object(u32);
impl Drop for Object {
    fn drop(&mut self) {
        unsafe {
            IOObjectRelease(self.0);
        }
    }
}
struct Cf(CFTypeRef);
impl Drop for Cf {
    fn drop(&mut self) {
        unsafe {
            CFRelease(self.0);
        }
    }
}
impl Cf {
    fn key(value: &CStr) -> Option<Self> {
        // Static, nul-terminated keys are copied by CoreFoundation.
        let value = unsafe {
            CFStringCreateWithCString(ptr::null(), value.as_ptr(), kCFStringEncodingUTF8)
        };
        (!value.is_null()).then(|| Self(value.cast()))
    }
    fn property(entry: u32, key: &Cf) -> Option<Self> {
        // Returned create-owned references are released by this wrapper.
        let value = unsafe { IORegistryEntryCreateCFProperty(entry, key.0.cast(), ptr::null(), 0) };
        (!value.is_null()).then(|| Self(value))
    }
}

fn number(dictionary: &Cf, key: &Cf) -> Option<u64> {
    // Check dynamic CF types before casting; dictionary values remain borrowed
    // only while their create-owned dictionary is alive.
    unsafe {
        if CFGetTypeID(dictionary.0) != CFDictionaryGetTypeID() {
            return None;
        }
        let value = CFDictionaryGetValue(dictionary.0.cast(), key.0);
        if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() {
            return None;
        }
        let mut count = 0i64;
        if !CFNumberGetValue(
            value.cast(),
            kCFNumberSInt64Type,
            ptr::from_mut(&mut count).cast(),
        ) {
            return None;
        }
        u64::try_from(count).ok()
    }
}

fn bsd_name(entry: u32, key: &Cf) -> Option<String> {
    let mut iterator = 0;
    // Children are registry metadata, not filesystem entries. Bound enumeration.
    if unsafe { IORegistryEntryGetChildIterator(entry, c"IOService".as_ptr(), &mut iterator) } != 0
    {
        return None;
    }
    let iterator = Object(iterator);
    for _ in 0..32 {
        let child = unsafe { IOIteratorNext(iterator.0) };
        if child == 0 {
            break;
        }
        let child = Object(child);
        let Some(name) = Cf::property(child.0, key) else {
            continue;
        };
        let mut bytes = [0i8; 64];
        unsafe {
            if CFGetTypeID(name.0) != CFStringGetTypeID()
                || CFStringGetCString(
                    name.0.cast(),
                    bytes.as_mut_ptr(),
                    bytes.len() as isize,
                    kCFStringEncodingUTF8,
                ) == 0
            {
                continue;
            }
            let text = CStr::from_ptr(bytes.as_ptr()).to_str().ok()?;
            // Only an OS disk identifier is emitted, never a user volume name.
            if text.strip_prefix("disk").is_some_and(|suffix| {
                !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
            }) {
                return Some(text.into());
            }
        }
    }
    None
}

fn devices() -> Option<(Vec<Value>, bool)> {
    let statistics = Cf::key(c"Statistics")?;
    let read = Cf::key(c"Bytes (Read)")?;
    let written = Cf::key(c"Bytes (Write)")?;
    let bsd = Cf::key(c"BSD Name")?;
    // Matching services consumes its dictionary, including on failure.
    let matching = unsafe { IOServiceMatching(c"IOBlockStorageDriver".as_ptr()) };
    if matching.is_null() {
        return None;
    }
    let mut iterator = 0;
    if unsafe { IOServiceGetMatchingServices(0, matching, &mut iterator) } != 0 {
        return None;
    }
    let iterator = Object(iterator);
    let mut result = Vec::new();
    let mut truncated = false;
    for index in 0..=64 {
        let entry = unsafe { IOIteratorNext(iterator.0) };
        if entry == 0 {
            break;
        }
        let entry = Object(entry);
        if index == 64 {
            truncated = true;
            break;
        }
        let Some(stats) = Cf::property(entry.0, &statistics) else {
            continue;
        };
        let mut id = 0;
        if unsafe { IORegistryEntryGetRegistryEntryID(entry.0, &mut id) } != 0 {
            continue;
        }
        result.push(json!({"device_id":format!("ioreg:{id}"),"bsd_name":bsd_name(entry.0,&bsd),"read_length_bytes":number(&stats,&read),"written_length_bytes":number(&stats,&written)}));
    }
    Some((result, truncated))
}

fn process() -> Option<Value> {
    let mut usage = MaybeUninit::<libc::rusage_info_v2>::uninit();
    // libc's binding matches the installed SDK. The kernel initializes the
    // entire v2 structure only on success; no pointer escapes this call.
    let result = unsafe {
        libc::proc_pid_rusage(
            std::process::id() as i32,
            libc::RUSAGE_INFO_V2,
            usage.as_mut_ptr().cast(),
        )
    };
    if result != 0 {
        return None;
    }
    let usage = unsafe { usage.assume_init() };
    Some(
        json!({"read_length_bytes":usage.ri_diskio_bytesread,"written_length_bytes":usage.ri_diskio_byteswritten,"resident_size_bytes":usage.ri_resident_size}),
    )
}

pub(super) fn collect() -> Value {
    let devices = devices();
    json!({"status":"observed","source":"macos_proc_pid_rusage_and_iokit","owner_process":process(),"block_devices_status":if devices.is_some(){"observed"}else{"unavailable"},"device_list_truncated":devices.as_ref().map(|(_,truncated)|*truncated),"block_devices":devices.map(|(devices,_)|devices)})
}
