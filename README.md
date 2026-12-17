# SecureVault

![Build](https://github.com/NotDeathcookie/securevault/actions/workflows/build.yml/badge.svg)

![SecureVault](docs/screenshot.png)

An open-source desktop app for encrypting text, files, and folders, with secure file shredding and file hashing built in. Written in C++ with a custom [Dear ImGui](https://github.com/ocornut/imgui) interface.

## Features

- **Encrypt and decrypt** text, single files, and whole folders
- **AES-256-GCM** authenticated encryption, so a wrong password or tampered data is detected rather than silently producing garbage
- **Argon2id** key derivation (256 MiB, 3 passes), which makes password guessing much more expensive than older methods, with a random salt for every file
- **Change a password instantly**: each file has its own random key, locked by your password. Changing the password rewrites only a 370-byte header, so it takes no time even for a huge file
- **Password or key file**: unlock with a passphrase, or use any file as the key
- **Several keys per file**: add up to four passwords or key files to one file (a spare key file, or a second person's own password), and remove any of them again. Any one opens the file
- **Recovery key**: one click makes a random key file and adds it as another way to open a file, so a forgotten password is not the end. Keep it on a USB drive, away from the file
- **Several files at once**: drop or pick many files and encrypt or decrypt them in one go, each with its own result. Existing outputs are never overwritten
- **Cancel**: stop any long job from the top bar. Half-written output is removed. (Once "delete the original" has started destroying the original, it can no longer be stopped, because the new file is already checked)
- **Password strength meter**: a quick estimate while you type a password to encrypt with. It is advice only and never blocks you
- **Encrypt, then delete the original** (optional): the new file is re-read and checked first, and the original is destroyed only if the check passes
- **Update notice** (optional): the app can tell you when a newer release exists. It never downloads or installs anything. See "Update check" below
- **Secure shred**: overwrite files or folders with random data (1 to 5 passes) before deleting
- **File hashing**: SHA-256, SHA-512, SHA-384, SHA-1, MD5
- **Private mode**: masks the password field and hides the activity log
- **Drag and drop**: drop a file or folder on the window and the path box fills in (on the Home tab it also picks the right mode, and decrypt for `.enc` files; on the Tools tab it goes to Inspect or Hash)
- **Remembers your settings**: auto-lock time, Private mode, hash algorithm, shred passes, and generator options (never passwords or text)
- **Right-click menu (Windows)**: adds "Encrypt with SecureVault" to the Explorer menu of files and folders, and double-clicking a `.enc` file opens the app ready to decrypt. Turn it on or off in the **Manage** tab. No administrator rights needed
- **Browse buttons** open the normal Windows file or folder picker, and paths pasted with quotes (Windows "Copy as path") work as they are
- **Tamper detection**: removed, reordered, duplicated, or appended chunks are rejected, not just flipped bits
- **Password and passphrase generator**: random passwords (choose length and character types) or passphrases from a 2048-word list, with an entropy estimate; a copied password is cleared from the clipboard after 30 seconds
- **Key file generator**: creates a random 64-byte key file and selects it for you
- **Inspect and verify**: see an encrypted file's format and whether it is complete without a password, or check every chunk with one
- **Auto-lock**: clears the password and any text on screen after a chosen idle time (off, 1, 5, 15, or 30 minutes)
- **Command line**: `securevault-cli` does all of this from a terminal, for scripts and automation
- Older files (version 1.x, PBKDF2) can still be opened
- Large files are processed in 64 KB chunks on a background thread, with a live progress bar

## Download

Grab the latest build from the [Releases](../../releases) page.

- **Windows:** download the Windows zip, extract it, and run `securevault.exe` (keep `glfw3.dll` next to it). `securevault-cli.exe` is the command-line version. No installer.
- **Linux:** extract the archive, run `chmod +x securevault securevault-cli`, then run them. Requires GLFW and OpenSSL (`libglfw3`, `libssl3`).

**Check your download.** Each release lists SHA-256 hashes. Compare yours with the command line tool:

```
securevault-cli hash securevault-windows.zip
```

The CI build also produces a `SHA256SUMS.txt` next to the programs. The current version is shown in the window title and by `securevault-cli version`.

## Using it

1. Pick **TEXT**, **FILE**, or **FOLDER**, then **ENCRYPT** or **DECRYPT**.
2. Enter the text, or type, paste, or **Browse** for the file or folder.
3. Enter a password, or tick *Use key file* and give the path to your key file.
4. Click **START**.

Output naming:

| Operation | Output |
|---|---|
| Encrypt file | `name.ext.enc` next to the original |
| Decrypt file | original name (`.enc` removed), or `name.decrypted` |
| Encrypt folder | `foldername_folder.enc` |
| Decrypt folder | `foldername_restored/` |
| Encrypt text | base64 text shown in the Result box |

The original is kept unless you tick **Delete the original after encrypting** (files and folders only). In that case the new file is checked first, and the original is destroyed only if the check passes. You can also shred it yourself later from the **Tools** tab.

To change a password, open the **Manage** tab, pick the encrypted file, enter the current and the new password (or key file), and click **CHANGE PASSWORD**. The same tab can **ADD A KEY** (a second password or key file that also opens the file) and **REMOVE A KEY** (the last remaining key cannot be removed). Also on that tab, **ADD TO MENU** installs the right-click entries. On Windows 11 they appear under *Show more options*. Choosing one only fills in the file in the app. You still type the password in the window.

The **Tools** tab also has **Inspect / Verify** for encrypted files, and the **Generate** tab makes passwords, passphrases, and key files.

## Command line

```
securevault-cli encrypt  report.pdf                  # asks for a password (hidden input, asked twice)
securevault-cli decrypt  report.pdf.enc
securevault-cli encrypt  photos --keyfile my.key     # a folder, with a key file
securevault-cli verify   report.pdf.enc
securevault-cli passwd   report.pdf.enc              # change the password or key file (asks for the old and new)
securevault-cli recoverykey report.pdf.enc usb/report.key   # make a recovery key file and add it
securevault-cli addkey   report.pdf.enc              # let a second password or key file open it (up to 4)
securevault-cli rmkey    report.pdf.enc              # remove the key you enter (never the last one)
securevault-cli encrypt  report.pdf --shred-original # check the new file, then destroy the original (asks you to type YES)
securevault-cli inspect  report.pdf.enc              # format and completeness, no password needed
securevault-cli hash     report.pdf --algo sha512
securevault-cli shred    old-notes.txt --passes 3
securevault-cli genkey   my.key
securevault-cli genpass  --length 24                 # or: --words 6
```

Passwords are never accepted as command-line arguments, because they would end up in your shell history and the process list. Use the prompt, `--keyfile FILE`, `--password-env NAME`, or `--password-stdin`. For `passwd` and `addkey`, the new secret uses `--new-keyfile`, `--new-password-env`, or `--new-password-stdin`. Existing outputs are never overwritten unless you pass `--force`. Exit codes: 0 success, 1 failed, 2 usage error.

## Update check

The windowed app (not the command line tool) can look for a newer release. At startup it makes one HTTPS request to `api.github.com` asking for the latest release of this repository, and you can turn that off in the **Manage** tab or press **CHECK NOW**. GitHub sees your IP address and the program name and version, as with any web request. Nothing about you or your files is sent. If a newer version exists, a bar appears with **Details**, **Later**, and **Skip this version**. The only action is opening the release page on github.com in your browser: nothing is downloaded or installed for you, because the program has no code-signing key and could not tell a real update from a fake one. Check what you download against the checksums on the release page, or with `gh attestation verify FILE --repo NotDeathcookie/securevault`. If you build from source without `SV_UPDATE_REPO`, none of this code is included.

## Building from source

Requirements: a C++17 compiler and a C compiler (for the bundled Argon2 code), CMake 3.16+, GLFW 3, and OpenGL. Linux and macOS also need OpenSSL. Windows does not, because it uses the operating system's built-in crypto (CNG).

**Linux (Debian/Ubuntu)**
```
sudo apt install build-essential cmake pkg-config libglfw3-dev libssl-dev libgl1-mesa-dev
mkdir build && cd build
cmake ..
make -j4
./securevault
```

**macOS**
```
brew install glfw openssl cmake
mkdir build && cd build
cmake .. -DOPENSSL_ROOT_DIR=$(brew --prefix openssl)
make -j4
```

**Windows (MSYS2 UCRT64)**
```
pacman -S --needed mingw-w64-ucrt-x86_64-toolchain mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-glfw
mkdir build && cd build
cmake -G "MinGW Makefiles" ..
cmake --build .
```
The CMake file links the compiler runtime statically on Windows, so the resulting `securevault.exe` runs on machines without MSYS2.

## Project layout

```
src/
  main.cpp                  UI and application state
  theme.hpp                 colors and styling
  vault.hpp / vault.cpp     text, file, folder, key slot, hash, and shred logic
  vault_crypto.hpp          crypto interface
  kdf_argon2.cpp            Argon2id key derivation (wraps third_party/argon2)
  shellintegration.hpp/.cpp Windows Explorer right-click menu (per-user registry)
  launchargs.hpp            reads --encrypt / --decrypt / PATH when started from Explorer
  platform_args.hpp/.cpp    command-line arguments as UTF-8
  vault_crypto_openssl.cpp  Linux/macOS backend (OpenSSL)
  vault_crypto_win.cpp      Windows backend (CNG / bcrypt)
  pathutil.hpp              path clean-up (quotes, UTF-8)
  filedialog.hpp / .cpp     native file and folder picker
  generator.hpp / .cpp      password, passphrase, and key file generation
  wordlist.hpp              the 2048-word passphrase list
  cli.cpp                   the securevault-cli command line tool
  settings.hpp, version.hpp remembered preferences and the version number
tests/                      crypto, file format, feature, attack and damaged-file tests, a command line script, and tests/fuzz (fuzz harnesses and seed files)
THREAT_MODEL.md             what it protects against, and the file format
third_party/imgui/          Dear ImGui
third_party/argon2/         Argon2 reference implementation
original_python_source.py   the original Python prototype, kept for reference
```

## Technical details

- **File format (v3):** a 370-byte header (`SVLT`, version, chunk size, a random file ID, and four key slots) followed by AES-256-GCM chunks. A random 256-bit file key encrypts the data, and each used slot stores that key locked under Argon2id of a password or key file. Each chunk is authenticated together with the header and its position, and the last chunk is marked as final, so truncation, reordering, and appended data are detected. Files from versions 1.x can still be decrypted. Full details are in [THREAT_MODEL.md](THREAT_MODEL.md).
- **Text format:** base64 of a 30-byte prefix (`SVTX`, version, Argon2id settings, salt), then `nonce (12) | ciphertext | tag (16)`.
- **Folders** are packed into a simple custom archive (relative path, size, bytes for each file) and then encrypted like a single file. This is not a ZIP file.

## Limitations

This is a hobby project and has **not been independently audited**. Don't rely on it as the only copy of anything important.

- The strength meter is a rough estimate that knows common words and patterns. A "Strong" rating is not a promise, and a low one is a suggestion, not a block.
- Folders that contain links (symlinks or junctions) are refused for encryption, because a link could pull in a file from anywhere on the computer. Replace the link with the real file, or leave it out.
- Removing a key from a file does not re-encrypt the data. Anyone who kept a copy of the file from before, and knew the removed password or key file, can still open that copy.
- Secure shredding overwrites the file's contents, but on SSDs, journaling or copy-on-write filesystems, and synced folders (OneDrive, Dropbox), old copies of the data may still exist elsewhere. It is not a guarantee of unrecoverable deletion.
- Files made by version 2.0 or newer cannot be opened by older versions of SecureVault.
- Changing a password does not re-encrypt the data. Anyone who kept a copy of the file from before the change can still open that copy with the old password. If an old password may have been exposed, decrypt and encrypt the file again. See [THREAT_MODEL.md](THREAT_MODEL.md).
- Argon2id uses 256 MiB of memory while unlocking a file.
- The right-click menu is Windows only.
- There is no password recovery. If you lose the password or key file, the data is gone.

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md). For what SecureVault does and does not protect against, see [THREAT_MODEL.md](THREAT_MODEL.md).

## Contributing

Issues and pull requests are welcome.

## License

MIT. See [LICENSE](LICENSE). Dear ImGui is bundled under its own MIT license (`third_party/imgui/LICENSE.txt`), and the Argon2 reference code under its own license (`third_party/argon2/LICENSE`). The passphrase word list is the English list from [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt).
