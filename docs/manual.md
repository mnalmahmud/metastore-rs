# Manual

The [README](../README.md) shows how to start. The [snapshot format](snapshot-format.md)
has its own page, and `metastore COMMAND --help` lists all options.

- [Install](#install)
- [What it saves](#what-it-saves)
- [Commands](#commands)
- [Use with Git](#use-with-git)
- [Before you rely on it](#before-you-rely-on-it)
- [Problems](#problems)
- [Details](#details)
- [JSON](#json)
- [File times](#file-times)
- [Windows](#windows)

## Install

The [README](../README.md#install) has the commands. The scripts always install the
newest version. There are downloads for:

| System | Processor |
| --- | --- |
| Linux, Windows | `x86_64`, and `aarch64`, which is ARM |
| macOS | `aarch64`, which are all Macs with an Apple chip |
| FreeBSD 14 and 15, OpenBSD 8.0, DragonFly BSD 6.4 | `x86_64` |

For anything else, such as a Mac with an Intel processor, build it with `cargo`.

- **Without `curl`:** start the line with `wget -qO-` on Linux, `fetch -o -` on
  FreeBSD and DragonFly BSD, or `ftp -o -` on OpenBSD.
- **Only for yourself:** end the line with `| PREFIX=~/.local sh`.
- **Oldest supported systems:** Linux 5.14, macOS 15, Windows 11, Windows Server
  2022, FreeBSD 14, DragonFly BSD 6.4, and only the newest OpenBSD. Older ones may
  work, but nobody tests them. Linux before 5.6 cannot work. Building needs Rust 1.98.
- **Uninstall:** delete `/usr/local/bin/metastore`, or on Windows the folder
  `%LOCALAPPDATA%\Programs\metastore-rs`.
- **By hand:** download the archive for your system from the
  [releases](https://github.com/mnalmahmud/metastore-rs/releases), compare it with
  `SHA256SUMS`, unpack it with `tar -xzf` and put the program in a folder that is
  in your `PATH`. The licences of the libraries in the program are in
  `THIRD-PARTY-LICENSES.txt` there.
- **macOS and Windows:** the program is not signed, so they may refuse to open
  what a browser downloaded. On a Mac, run
  `xattr -d com.apple.quarantine metastore`.
- **OpenBSD:** the program works only on the release in its name. After an
  upgrade of the system, install it again.
- **Completion with the Tab key:** write the output of `metastore completions bash`
  to a file that your shell loads, such as
  `~/.local/share/bash-completion/completions/metastore`. It also knows `zsh`,
  `fish`, `elvish` and `powershell`.

## What it saves

| | Linux | macOS | FreeBSD | OpenBSD, DragonFly BSD | Windows |
| --- | --- | --- | --- | --- | --- |
| Mode, setuid, setgid, sticky | yes | yes | yes | yes | converted |
| Owner and group | yes | yes | yes | yes | owner, if asked |
| Access lists | POSIX, NFSv4 | yes | POSIX, NFSv4 | no | yes |
| Extended attributes | `user`, `trusted` | yes | user, system | no | no |
| File flags | yes | yes | yes | yes | yes |
| Capabilities, project IDs | yes | no | no | no | no |
| Security labels | SELinux, Smack, IMA signatures | no | Biba, MLS, LOMAC | no | no |

A snapshot can go from one system to another. Permissions that a system lacks are
converted to the nearest ones, never to more access than recorded. Contents are not
saved, and modification times only [if you ask for them](#file-times). On macOS, the
web address that a file was downloaded from and its quarantine mark are left out too.

## Commands

`diff` looks like `git diff`: `-` is what was saved, `+` is what is there now.
Neighbours with the same change share it. A line with only a type, such as `-file`
or `+dir`, means that this path is gone or new:

```diff
www/1.png
www/2.png
-perms        rw-r--r--
+perms        rwxrwxrwx
notes.txt
-file
```

It exits 0 if there is nothing to restore, 1 if there is and 2 if it could not
compare everything. New files alone do not count. `metastore restore -n` has the
same exit codes. `save` and `restore` print nothing if all went well. All other
commands exit 1 if something failed, or 2 if the snapshot or the command line is not valid.

- **Look before you restore.** `metastore restore -n` only shows what would change.
  There, `-` is what is there now and `+` what it would become.
- **Another snapshot.** `-f FILE` uses that file and not `.metadata`.
- **Only some paths.** `metastore restore etc/ssh` restores that path and
  everything below it. `diff` takes paths too. A path that is not in the snapshot
  is an error. `metastore save etc/ssh` updates or adds that path and keeps the
  rest. If a saved path is gone, `save` removes it from the snapshot and says so,
  unless nothing else is left. To start over, delete the snapshot.
- **For scripts.** `metastore diff --json` prints one object for each
  [difference](#json), and `metastore diff -q` only sets the exit code.
- **More or less in the snapshot.** The first line of `.metadata` says what is
  recorded and left out. See the [snapshot format](snapshot-format.md) and the
  [examples](../examples).
- **Extra folders.** `restore` creates recorded folders that are missing.
  `--prune` also removes empty folders that were not recorded. Files are never
  deleted. `metastore restore -n --prune` shows which ones would go.
- **Another system's accounts.** `--accounts mnt/etc` takes names and numbers
  from `passwd`, `group` and `projid` in that folder. Use it with every
  command on a disk image, whose users have other numbers than yours.
- **From Rust.** The crate `metastore-rs` is also a library, `metastore`, without
  its own output or signal handlers. See its
  [documentation](https://docs.rs/metastore-rs).

## Use with Git

In a Git repository, the first `save` records the files that Git tracks and empty
folders that it does not ignore. Owners, groups, flags, projects and security labels
rarely fit another computer, so only the [`fields` list](snapshot-format.md) adds them.

The [example hooks](../examples/hooks) save before a commit and restore after a
checkout, merge or rebase:

```sh
metastore install-hooks
metastore save
git add .metadata
```

- **Hooks that you already have** are never replaced. If one has the same name,
  nothing is installed: combine them by hand, or delete one from an older Metastore.
- **After a clone,** install the hooks again, as Git does not clone them. Then look
  at `metastore diff` and run `metastore restore`.
- **They skip** partial commits, such as `git commit FILE`, and do not restore
  during unfinished merges and rebases.
- **If you do not trust every change,** look before you pull, as the hooks restore
  it at once: `git fetch`, then `git diff ...@{u} -- .metadata`.

## Before you rely on it

- **Look at a snapshot before you restore it.** It can grant access and change
  owners, so treat one from somebody else like a script from them. Look at
  `metastore diff`, and try it on a copy first.
- **Do not change the tree while a command runs,** and do not run two commands on
  overlapping trees. Metastore notices replaced files, but cannot prevent every
  mix-up. It keeps a lock file, `.metadata.lock` in the Git directory, or beside
  the snapshot outside Git.
- **The snapshot shows names and modes to everyone who can read it.** A new one
  gets the usual permissions of a new file, and belongs to the owner of its
  folder if root makes it. If it contains privileged metadata, only its owner
  can read it, and one that root saves then belongs to root. Set a private umask
  if ordinary metadata should stay private too.

## Problems

- **`restore` names files and exits 1:** it could not change something there. All
  else is restored. Owners, project IDs, labels, capabilities, trusted attributes
  and system flags usually need `sudo`. `--verbose` names every file.
- **A commit stops:** Git brought in other metadata that was not restored yet, as
  in a fresh clone or after `git reset`. Otherwise it would be overwritten. The
  message says what to do.
- **`git checkout FILE` or `git restore FILE` loses the permissions:** Git writes a
  new file, and no hook runs. Run `metastore restore FILE`.

Something else does not work, or you have an idea?
[Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose).

## Details

- **Missing support.** What this system cannot hold, such as another system's
  flags, is skipped without an error. `--verbose` lists it.
- **Access lists.** A list this system cannot represent is simplified, to never
  grant more than recorded. With `--permissive` it never grants less, which can
  open a file to every user to keep one user's access.
  `metastore restore -n --permissive` shows that first.
- **Missing values.** A file without recorded user attributes or capabilities has
  none, and `restore` removes any it finds. What `save` could not read is marked
  `unknown` and left alone.
- **Accounts** are found by name, also in LDAP and SSSD. If an account has another
  name on some systems, such as `www-data` and `http`,
  [list its names](snapshot-format.md#different-account-names).
- **Unreadable files.** Only `restore` may briefly give the owner access. `save` and
  `diff` say what they could not read.
- **Ignored folders** are never opened unless Git tracks something below them.
  Other repositories inside the tree are left alone.
- **Hard links.** Names of the same file are handled together. If their records
  contradict each other, that file is left alone.
- **IMA signatures** belong to the exact contents of a file. Run `save` after you
  change a signed file, or `restore` puts the old signature back.
- **Memory** grows with the number of paths: about 680 MiB for one million files.

## JSON

`metastore diff --json` prints lines such as:

```json
{"path":"key","property":"perms","saved":"rw-------","now":"rw-r--r--"}
```

The names are those of the snapshot, and `null` means that there is no value. The
property is `missing` for a path that does not exist, `type` if it is no longer a
file or no longer a folder, and `unrecorded` if it is not in the snapshot. With
`--prune`, it is `extra` for an empty folder that `restore --prune` would remove.

A new version can add properties, and names in an object. So a script should skip
those that it does not know. What is there now keeps its name and meaning, or the
release notes say so.

## File times

`save` leaves out modification times. To keep them, add `time` to the
`fields` in the first line of the snapshot, and run `save` again:

```json
{"metastore":1,"fields":["perms","owner","group","xattrs.user","caps","time"]}
```

- The first `save` writes this list of everything that is recorded. Here are
  [all fields](snapshot-format.md).
- After every change to the list, run `save` before `restore`. Otherwise `restore`
  removes a new field, such as `flags.immutable`, from every file, because no line
  has it yet. `diff` shows that beforehand.
- **An old time misleads other programs.** If you edit a file and run `restore`
  without `save`, it gets its old time back. `make` then does not build it again,
  and `rsync` may not copy it.
- Do not use this with Git. Every checkout gives files new times, so every commit
  would change them.
- The folder with the snapshot has no recorded time, as saving changes it.

## Windows

- The rules and the attributes read-only, hidden, system, archive and "not
  indexed" of each file are saved, and its owner if the `fields` name
  `windows_owner`.
- Audit rules, which say what Windows logs, are only saved and restored for an
  administrator. Otherwise the recorded ones stay in the snapshot, and `restore`
  reports that it could not restore them.
- A list that has a rule with a condition cannot be saved. `save` names the file and
  goes on, and `restore` leaves its list alone.
- If a folder's rules change, everything below it that inherits them changes too,
  as in Explorer.
- NTFS, ReFS and network drives shared by Windows work. Nobody has tried those of
  other systems yet, such as Samba. FAT and exFAT have no rules to save.
- Names that Windows cannot use, such as `a:b`, are skipped and stay in the
  snapshot.
- Permissions from Unix are converted to the nearest ones, and stay in the
  snapshot. A file that everyone may read only takes the rules of its folder,
  while `600` closes it. Accounts are found by name, or by a
  [list in the snapshot](snapshot-format.md#different-account-names).
