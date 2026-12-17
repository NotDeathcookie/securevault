#!/bin/sh
# POSIX sh only. End-to-end checks for the 2.1 CLI commands: addkey, rmkey, --shred-original.
CLI=${CLI:-./build/securevault-cli}
CLI=$(cd "$(dirname "$CLI")" && pwd)/$(basename "$CLI")   # absolute: the script changes folder
T=$(mktemp -d); cd "$T" || exit 1
P=0; F=0
ok()   { P=$((P+1)); echo "PASS: $1"; }
bad()  { F=$((F+1)); echo "FAIL: $1"; }
chk()  { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got $1, want $2)"; fi; }

printf 'hello secret world\n' > a.txt; cp a.txt orig.txt
export PW1='first-pass-111' PW2='second-pass-222' PW3='third-pass-333'

$CLI encrypt a.txt -o a.enc --password-env PW1 >/dev/null 2>&1; chk $? 0 "encrypt"

# addkey
$CLI addkey a.enc --password-env PW1 --new-password-env PW2 >/dev/null 2>&1; chk $? 0 "addkey"
$CLI decrypt a.enc -o d1 --password-env PW1 >/dev/null 2>&1; chk $? 0 "first password still works"
$CLI decrypt a.enc -o d2 --password-env PW2 >/dev/null 2>&1; chk $? 0 "second password works"
cmp -s d1 orig.txt && cmp -s d2 orig.txt; chk $? 0 "both decrypt to the original"
$CLI inspect a.enc 2>&1 | grep -q "Key slots: 2 of 4"; chk $? 0 "inspect shows two keys in use"
$CLI addkey a.enc --password-env PW3 --new-password-env PW3 >/dev/null 2>&1; chk $? 1 "addkey with a wrong current password fails"
$CLI addkey a.enc --password-env PW1 --new-password-env PW2 >/dev/null 2>&1; chk $? 1 "adding the same key twice is refused"
$CLI addkey a.enc --password-env PW1 --new-password-env NOPE_NOT_SET >/dev/null 2>&1; chk $? 1 "addkey with unset env var fails"
$CLI addkey a.enc --password-env PW1 </dev/null >/dev/null 2>&1; chk $? 1 "addkey with no new-key source and no terminal fails"
$CLI addkey >/dev/null 2>&1; chk $? 2 "addkey with no file is a usage error"

# key file as the added key
$CLI genkey k.key >/dev/null 2>&1
$CLI addkey a.enc --password-env PW2 --new-keyfile k.key >/dev/null 2>&1; chk $? 0 "add a key file"
$CLI decrypt a.enc -o d3 --keyfile k.key >/dev/null 2>&1; chk $? 0 "key file opens it"

# fill to 4, then 5th refused
$CLI addkey a.enc --password-env PW1 --new-password-env PW3 >/dev/null 2>&1; chk $? 0 "fourth key added"
export PW4='fourth-pass-444'
$CLI addkey a.enc --password-env PW1 --new-password-env PW4 >/dev/null 2>&1; chk $? 1 "a fifth key is refused"

# rmkey
$CLI rmkey a.enc --password-env PW2 >/dev/null 2>&1; chk $? 0 "rmkey removes the second password"
$CLI verify a.enc --password-env PW2 >/dev/null 2>&1; chk $? 1 "removed password no longer works"
$CLI verify a.enc --password-env PW1 >/dev/null 2>&1; chk $? 0 "others still work"
$CLI rmkey a.enc --password-env PW2 >/dev/null 2>&1; chk $? 1 "removing an already removed key fails"
$CLI rmkey a.enc --keyfile k.key >/dev/null 2>&1; $CLI rmkey a.enc --password-env PW3 >/dev/null 2>&1; chk $? 0 "remove down to one key"
$CLI rmkey a.enc --password-env PW1 >/dev/null 2>&1; chk $? 1 "the last key cannot be removed"
$CLI decrypt a.enc -o d4 --password-env PW1 >/dev/null 2>&1; chk $? 0 "file still opens after all removals"
cmp -s d4 orig.txt; chk $? 0 "data untouched by key changes"

# --shred-original: file
cp orig.txt s.txt
$CLI encrypt s.txt -o s.enc --password-env PW1 --shred-original --yes >/dev/null 2>&1; chk $? 0 "encrypt --shred-original --yes"
[ ! -e s.txt ]; chk $? 0 "original is gone"
$CLI decrypt s.enc -o s.dec --password-env PW1 >/dev/null 2>&1; cmp -s s.dec orig.txt; chk $? 0 "encrypted copy decrypts correctly"

# without --yes and without a terminal: refuse, change nothing
cp orig.txt s2.txt
$CLI encrypt s2.txt -o s2.enc --password-env PW1 --shred-original </dev/null >/dev/null 2>&1; chk $? 1 "refuses without --yes when not interactive"
[ -e s2.txt ] && [ ! -e s2.enc ]; chk $? 0 "nothing changed after the refusal"

# typed confirmation can be answered (stdin is not a terminal here, so this still refuses)
echo NO | $CLI encrypt s2.txt -o s2.enc --password-env PW1 --shred-original >/dev/null 2>&1; chk $? 1 "piped answer does not count as consent"
[ -e s2.txt ]; chk $? 0 "original kept"

# folder
mkdir dir1; echo one > dir1/x.txt; echo two > dir1/y.txt
$CLI encrypt dir1 -o d.enc --password-env PW1 --shred-original --passes 1 --yes >/dev/null 2>&1; chk $? 0 "folder shred-original"
[ ! -e dir1 ]; chk $? 0 "folder is gone"
$CLI decrypt d.enc -o dout --folder --password-env PW1 >/dev/null 2>&1
grep -q two dout/y.txt; chk $? 0 "folder contents restored"

# output inside the folder is refused and nothing changes
mkdir dir2; echo keep > dir2/k.txt
$CLI encrypt dir2 -o dir2/inside.enc --password-env PW1 --shred-original --yes >/dev/null 2>&1; chk $? 1 "output inside the folder refused"
[ -e dir2/k.txt ] && [ ! -e dir2/inside.enc ]; chk $? 0 "folder untouched after refusal"

# bad passes, and plain encrypt does not delete anything
cp orig.txt p.txt
$CLI encrypt p.txt -o p.enc --password-env PW1 --shred-original --passes 9 --yes >/dev/null 2>&1; chk $? 2 "--passes 9 is a usage error"
[ -e p.txt ] && [ ! -e p.enc ]; chk $? 0 "nothing happened on usage error"
$CLI encrypt p.txt -o p.enc --password-env PW1 >/dev/null 2>&1; [ -e p.txt ]; chk $? 0 "plain encrypt keeps the original"
cp orig.txt q.txt; echo old > q.enc
$CLI encrypt q.txt -o q.enc --password-env PW1 --shred-original --yes >/dev/null 2>&1; chk $? 1 "existing output refused without --force"
[ -e q.txt ]; chk $? 0 "original kept when output exists"

# recovery key
cp orig.txt r.txt
$CLI encrypt r.txt -o r.enc --password-env PW1 >/dev/null 2>&1
$CLI recoverykey r.enc rec.key --password-env PW1 >/dev/null 2>&1; chk $? 0 "recoverykey creates a key"
[ "$(wc -c < rec.key | tr -d ' ')" = "64" ]; chk $? 0 "the recovery key is 64 bytes"
$CLI decrypt r.enc -o r.out --keyfile rec.key >/dev/null 2>&1; chk $? 0 "the recovery key opens the file"
cmp -s r.out orig.txt; chk $? 0 "and gives back the original"
$CLI decrypt r.enc -o r.out2 --password-env PW1 >/dev/null 2>&1; chk $? 0 "the password still works"
$CLI recoverykey r.enc rec.key --password-env PW1 >/dev/null 2>&1; chk $? 1 "an existing key file is never replaced"
$CLI recoverykey r.enc rec2.key --password-env PW2 >/dev/null 2>&1; chk $? 1 "a wrong password fails"
[ ! -e rec2.key ]; chk $? 0 "and leaves no key file behind"
$CLI recoverykey r.enc >/dev/null 2>&1; chk $? 2 "recoverykey with a missing argument is a usage error"

echo; echo "RESULT: $P passed, $F failed"
rm -rf "$T"
[ "$F" -eq 0 ]
