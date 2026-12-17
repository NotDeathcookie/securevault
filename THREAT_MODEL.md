# SecureVault threat model

SecureVault encrypts text, files, and folders with a password or key file.
This document says what that protects against and what it doesn't.

## What it protects against

- **Someone who gets the encrypted file but not your password or key file.**
  Contents are encrypted with AES-256-GCM using a random key that is unique to
  each file. That file key is stored in the file's header, encrypted under a key
  derived from your password with Argon2id (256 MiB of memory, 3 passes, random
  16-byte salt).
- **Tampering.** Every chunk is authenticated. Changing, reordering,
  duplicating, or removing chunks, cutting the file short, appending data, or
  editing the header makes decryption fail.
- **Guessing at scale.** Argon2id is memory-hard, so every guess costs an attacker
  256 MiB of memory as well as time, which makes guessing on GPUs and custom
  hardware much more expensive than with PBKDF2. It still can't save a weak
  password. Use a long passphrase or a key file.

## What it does not protect against

- **Malware or an attacker on your computer.** Anything that can read memory,
  log keystrokes, or watch files while you work can see your password and
  your plaintext.
- **Plaintext copies.** The original file stays where it was. Temporary
  files, backups, cloud sync, and swap/pagefile may hold copies.
- **Metadata.** File size (to within a chunk), file name, and timestamps of the
  encrypted file are visible. Folder encryption hides the names inside the
  archive, but not the archive's size.
- **Weak passwords.** Offline guessing is slowed, not prevented.
- **Old copies after a password change.** Changing a password rewrites only the
  header. The file key and the encrypted data stay the same. Anyone who kept a
  copy of the file from before the change (a backup, a synced folder, an email
  attachment) can still open that copy with the old password. Retired key slots
  in the file you changed are overwritten with random bytes, but this is best
  effort on SSDs and copy-on-write filesystems, the same as shredding. If an old
  password may have been exposed, decrypt the file and encrypt it again, which
  creates a new file key, and delete the old copies.
- **Removed keys.** Removing a password or key file from a file erases its slot,
  but the file key and the encrypted data are unchanged. Anyone who has a copy
  of the file from before the removal, and knew that password or key file, can
  still open that copy. To cut someone off for good, decrypt and encrypt again.
- **Encrypt then delete the original.** The new file is re-read and every chunk
  is authenticated before the original is shredded, so a failed or damaged
  write never costs you the original. The shred itself has the limits described
  under Secure deletion.
- **Update check (windowed app only).** One HTTPS request to api.github.com at
  startup, switchable off. It reveals your IP address and the program name and
  version to GitHub, and sends nothing else. The reply is used only to read a
  version tag, which is strictly validated. The release page address is built
  inside the program, never taken from the reply, and only github.com addresses
  are ever opened. Nothing is downloaded or run. An attacker who controlled the
  reply could at most hide an update or show a false "newer version" notice that
  leads to the real release page of this repository. The command line tool never
  uses the network.
- **Password strength meter.** A rough, local estimate. It cannot know what an
  attacker knows about you, so treat it as advice.
- **Links and planted files (local attacker, or a hostile folder).** Folder
  encryption, folder restore, shredding and key file creation never follow a
  symlink (or a Windows junction). A folder that contains a link is refused for
  encryption, a link inside a restore destination stops the restore, and
  shredding removes a link without touching what it points to. Temporary files
  have unpredictable names and are created exclusively and privately, then
  removed on every exit path. Small gap: between checking a path and opening it
  there is a moment in which someone who can already write inside that same
  folder could swap something in. Folders that other people can write to are
  not a safe place to work.
- **Recovery keys.** A recovery key file is a full key: anyone who has it and a
  copy of the encrypted file can open that file. It uses one of the four key
  slots. It is never written over an existing file, and if adding it fails the
  new key file is deleted again. Store it away from the file it unlocks.
- **Cancel and batches.** Cancelling stops between chunks and removes the
  half-written output. A batch handles each file on its own: it never replaces
  an existing output, skips links and folders, and one failure does not stop the
  rest. With "delete the original" on, only files that were encrypted and
  checked lose their original. Shredding, once started, is not cancelled midway,
  because a half-overwritten original is neither usable nor gone.
- **Fuzzing.** The file reader, folder-archive reader, encrypted-text reader, and
  the settings, version and base64 parsers are fuzzed (tests/fuzz). A short
  sanitized run happens on every build, and a coverage-guided libFuzzer run
  happens in CI. That finds crashes and broken promises (such as writing outside
  the destination) but cannot prove their absence.
- **Hostile archives.** A folder archive is only trusted after it decrypts
  correctly, but whoever knows the password could still craft a bad one. Every
  length is checked against the real size of the archive, names that escape the
  destination are refused, truncated or padded archives fail instead of being
  reported as restored, and nothing may follow the end marker.
- **Hostile key settings.** The Argon2 cost is stored in the file and has to be
  read before the password can be checked. One key slot may ask for up to 1 GiB
  and 10 passes, and all four slots together may not exceed that, so opening a
  crafted file costs at most about one maximum-size derivation. That is still
  slow and memory hungry, but it is bounded.
- **Empty passwords.** Encrypting, changing and adding keys all refuse an empty
  password or an empty key file. Older files made with an empty password can
  still be opened.
- **Secure deletion.** Shredding overwrites a file's contents once or a few
  times. On SSDs, journaling or copy-on-write filesystems, and synced folders,
  old copies of the data can survive. It is best effort, not a guarantee.
- **Password recovery.** There is none. Lose the password or key file and the
  data is gone.
- **Memory hygiene.** Keys are wiped after use on a best-effort basis, but they
  and your passwords are not locked in memory. Auto-lock clears the on-screen
  password and text and the stored copy of the last result (decrypted text is
  never written to the activity log), but copies may remain in memory, the
  pagefile, or crash dumps. Argon2id also needs 256 MiB of working memory while it runs.
- **Clipboard.** A copied generated password is cleared after 30 seconds only if
  the clipboard still holds it. Clipboard history tools (such as Win+V) may keep
  their own copy.
- **Key files.** A key file is only as secret as the file. Anyone who has a copy
  can decrypt. Losing it loses the data.
- **Compatibility.** Files made by version 2.0 or newer cannot be opened by
  older versions. Older files can still be opened by this version.
- **Explorer integration.** The optional right-click menu only passes a file
  path to the program. You still type the password in the window, so no secret
  is ever put on a command line. It writes per-user registry entries and needs
  no administrator rights.
- **Command line.** Passwords are accepted only from a hidden prompt, an
  environment variable, standard input, or a key file, never as an argument.
  Environment variables are visible to other processes running as the same user.

## Not audited

No independent security review has been done. Treat it as a hobby project and
don't use it as the only copy of important data.

## File format (v3, written by version 2.0 and newer)

```
fixed header (26 bytes): "SVLT" | version=0x03 | 0x00 | chunk_size u32 BE | file_id (16 random bytes)
4 key slots (86 bytes each, 344 in total), so the whole header is 370 bytes.
  slot: kdf_id u8 (0 = unused, 1 = Argon2id) | memory KiB u32 BE | iterations u32 BE | lanes u8
        | salt (16) | nonce (12) | wrapped file key (32 bytes encrypted + 16-byte tag)
chunk, repeated:         u32 BE word | AES-256-GCM ciphertext + 16-byte tag
                         word = (final_flag << 31) | ciphertext_length
```

- **File key (FK):** 32 random bytes, unique to each file. It encrypts the chunks.
- **Slot key (KEK):** Argon2id(password or key file bytes, the slot's salt, the
  slot's settings), 256 bits. The Argon2 settings are stored in each slot, so
  files keep working if the defaults are raised later. Settings outside safe
  limits (memory 8 KiB to 1 GiB, 1 to 10 passes, 1 to 4 lanes) are rejected, so
  a crafted file cannot make the program use huge amounts of memory or time.
- **Slot wrap:** the FK is encrypted with AES-256-GCM under the KEK. The
  associated data is the fixed header, the slot's index, and the slot's first 26
  bytes (the Argon2 settings and salt).
- **Chunk nonce:** 4 zero bytes followed by the chunk index as a 64-bit
  big-endian counter. This is safe because every file has its own random FK.
- **Chunk associated data:** the fixed header plus one byte for the final flag.
  It deliberately does not cover the key slots. That is what allows a password
  to be changed by rewriting the slots alone, without touching the data.
- A valid file has exactly one final chunk, and it is the last chunk. Empty
  files are stored as a single empty final chunk.
- Changing a password writes the new slot, proves the new key unlocks it, and
  only then retires the old one. A slot is written body first and its `kdf_id`
  byte last, so an interrupted change leaves either the old slot or an unused
  one, never a half-valid slot. Retired slots are overwritten with random bytes.
- The format has room for up to 4 passwords or key files per file. The library
  can add and remove slots. The app currently offers changing the password only.
- Folders are packed into a simple archive (relative path, size, bytes per
  file) and then encrypted as one file. Paths that are absolute or contain
  `..` are rejected on extraction.

### Text format (SVTX v2)

Base64 of: `"SVTX" | 0x02 | memory KiB u32 | iterations u32 | lanes u8 | salt (16)`
(a 30-byte prefix), then `nonce (12) | AES-256-GCM ciphertext + tag`. The prefix
is authenticated, so changing the settings makes decryption fail. The key is
Argon2id of the password and the salt.

### Older formats (still readable)

- **File v2** (written by SecureVault 1.x): a 25-byte header (`SVLT`, version
  0x02, chunk size, 16-byte salt). The chunk key comes straight from the password
  using PBKDF2-HMAC-SHA256 (600,000 iterations), with no key slots. Each chunk's
  associated data is the whole header plus the final flag.
- **File v1** (no header, no ordering protection) and the **older text format**
  (`salt | nonce | ciphertext | tag`, PBKDF2) can also be decrypted.
- Re-encrypt older files to get the v3 protections. Changing a password
  requires a v3 file.
