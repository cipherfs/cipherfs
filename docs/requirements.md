# Requirements

CipherFS is a file library that only I can open, kept on my own devices and on storage I rent. No account, no company in the middle. The [technical commitments and acceptance criteria](commitments.md) derive from this page; the README describes current behaviour only.

## It must

1. Sync the files I put in across my devices; work offline as usual and catch up when connected.
2. Show the storage nothing but ciphertext: it can learn file sizes, counts and access times, never file names, contents or directory structure.
3. Return content that is either correct or an explicit error; never quietly hand me altered or damaged data.
4. Use anything that can store a file, fetch it by name, list a prefix and delete as storage: S3, a disk directory, a cloud-drive folder, WebDAV, with no locks or transactions required. Two devices can connect directly, and relay through storage when not online at the same time. One storage location can span several disks: each file lands whole on as many disks as I choose, complete on each one and never split across disks; before I pull a disk, its files can be moved to the others. A device can spread what it keeps over several disks in the same way. A file that shares content with one already stored is placed beside it when that disk has room, so the shared part is not stored again.
5. Let a device hold only the file contents it uses and fetch the rest on demand; every device keeps the list of what is in the library; even with just two partial devices, each can read what it lacks from the other or from storage. Storage holds everything. A device that keeps everything is a full device, and it keeps it once: the disks it stores on are its copy, one disk or many, and nothing is stored a second time beside them. A cache is the device's own convenience and never counts as a copy.
6. Show me which devices and storage hold a copy of each file, so I know which device is safe to discard.
7. Keep history for changes and deletions so mistakes can be undone; when both sides edit at once, lose neither and let me choose.
8. Expire history by the policy I set, with a grace period to change my mind; never auto-delete the current file, unsynced changes or conflicting versions.
9. Delete from storage only after the devices have jointly confirmed it; a writing device has no delete right of its own, so a compromised device or ransomware cannot remove the ciphertext.
10. Add a new device with one confirmation on an old one; join with the recovery key when no old device is present.
11. Let me expel a lost device so it reads nothing new afterwards; data everyone has already confirmed is not rolled back by that.
12. Reset a forgotten password with the recovery key. Losing the recovery key loses the data, and the product must say so plainly.
13. Unlock on a server without a person typing a password: a key file, a cloud key service, a keychain or secure hardware; and put the keys away from memory when idle.
14. Tell me who, on which device and application, touched which file and when; that record is stored encrypted like the files and, once published, nobody can alter or remove entries.
15. Let a team share one vault: each person joins with their own devices, and each device is read-write, read-only or admin; read-only devices cannot write, and only admins add people, remove people or change policy. Removing a person revokes all their devices; they read nothing new afterwards and their past actions stay in the audit.
16. Serve as the storage layer for my application on a server: reads and writes over the S3 protocol or an API, one process holds the keys, the application never touches them; local access only by default, encrypted connections for anything else. A write can choose what to wait for before returning: stored locally, stored in storage, or held by N devices. When storage cannot keep up, writing waits instead of filling my disk.
17. Handle the application scale: tens of millions of write-once objects, about 2 TB, tens of thousands of writes a day and tens of reads a second, with one full machine that holds a single copy across its disks; a cache machine and an S3 bucket are optional. Everyday reads and writes do not slow down as the object count grows; large files and huge numbers of small files are optimised automatically without my setting parameters. One file can be several terabytes or more, and is stored, read, changed and moved like any smaller one. A phone-class device reads and writes a library of personal size on its own, as a full or partial device, and a very large library through one of my devices that holds it.
18. Give the data back without this software: the vault carries its own description and a stand-alone script that exports every file given the password; a full device exports everything to a plain directory offline; a damaged local database is rebuilt from storage.
19. Keep reading my data in every later version once I start storing real data; the format is never overturned again.
20. Work the same way from the command line, as a mounted disk, in the desktop app and from the Rust, C, Python and Go libraries.
21. Keep every object in storage at a size that suits transfer: the software merges small things and splits large ones to fit the storage on its own, so whatever files I put in and however often I change them, storage never fills up with thousands of tiny files; I set no parameters.
22. Move or rename a file or folder of any size without its content being deleted and written again: only the name changes, on my devices and in storage.
23. Take little room for itself: what a device keeps besides my files stays small next to them, joining a device needs only a few times that, and nothing temporary is left behind. Before a device joins I am told whether it has room for the library.
24. Take no more storage than my content needs: what compresses is stored compressed, what does not is stored as it is, decided automatically without my setting parameters. A daily backup that changes little adds little. Later versions can adopt better compression; what is already stored stays readable and is never rewritten for it.

## Not promised

Per-directory permissions or sharing; taking back content a revoked person already downloaded; recovery after expiry cleanup.
