# SecureVault 2.1.1 (security fixes)

**Update from 2.1.0 (and 2.0) as soon as you can.** An outside code review found weaknesses in how the program handles files and folders. None of them break the encryption itself, and none can read an encrypted file without its password. They are about files the program touches around the encryption. All are fixed, and each has a test that failed before the fix and passes now.

The file format has not changed. Files made by any earlier version still open, and files from this version open in them.

## Fixed

- **Links were followed when encrypting or shredding a folder.** A link inside a folder could make the program put a file from elsewhere on the computer into the archive, or, worse, overwrite and destroy that outside file when shredding the folder (including "delete the original after encrypting"). Links are now never followed. Folders with links are refused for encryption, and shredding removes a link without touching what it points to.
- **Restoring a folder could write outside the destination** if a link already sat in the destination folder. Links on the way are now refused.
- **Guessable temporary file names.** On a shared Linux computer, another user could plant a link at the name the program was going to use and trick it into overwriting a file. Temporary files now have random names, are created exclusively and privately, and are removed even when something fails.
- **Damaged or crafted folder archives** could be reported as restored when they were not, and one declaring a gigantic size could make the program write until the disk was full. The archive is now checked strictly: sizes must fit the archive, names may not escape the destination, and nothing may be cut short, padded or follow the end.
- **Decrypted text appeared in the activity log**, and auto-lock did not clear it. Decrypted text is no longer logged, and auto-lock also clears the stored copy of the last result.
- **The windowed app allowed an empty password**, producing a file anyone could open. Encrypting, changing a password and adding a key now all refuse an empty password or empty key file.
- **Generated key files** were briefly readable by other users before being locked down. They are now created private from the start (Linux and macOS), and are not written through a link.
- **A crafted file could stack four maximum-cost password-hashing requests** to freeze the computer when opened. The total across a file's keys is now capped. Files made by this program are far below the cap.

## Not changed

- Secret copies in memory are still wiped on a best-effort basis only. Shredding is still best effort on SSDs and synced folders. Still not independently audited.
- On Windows the new key file keeps the folder's normal permissions. Keep it out of shared folders.
- The Windows-specific parts of these fixes could not be run where they were written. The Windows build in CI runs the new tests.
