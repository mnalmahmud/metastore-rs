# metastore-rs

[![crates.io](https://img.shields.io/crates/v/metastore-rs)](https://crates.io/crates/metastore-rs)
[![AUR](https://img.shields.io/aur/version/metastore-rs)](https://aur.archlinux.org/packages/metastore-rs)

Metastore saves the permissions, owners, access lists (ACLs), extended attributes
(xattrs), SELinux labels and other metadata of your files in one text file, shows
what changed, and restores them later. It runs on Linux, macOS, the BSDs and Windows.

**Git does not keep file permissions.** It only remembers whether a file is
executable. If you keep `/etc`, dotfiles, a website or a server's configuration in
Git, everything else is lost with the next clone. Metastore writes it to
`.metadata`, which you commit like any other file:

```diff
$ metastore save
$ chmod 644 key
$ metastore diff
key
-perms        rw-------
+perms        rw-r--r--
$ metastore restore
```

The [Git hooks](#use-with-git) do this for you. It also works without Git, on any
folder. Each file has one line in `.metadata`, so you can read, review and merge it:

```json
{"path":"key","type":"file","perms":"rw-------"}
```

## What it saves

| | Linux | macOS | FreeBSD | OpenBSD, DragonFly BSD | Windows |
| --- | --- | --- | --- | --- | --- |
| Mode, setuid, setgid, sticky | yes | yes | yes | yes | converted |
| Owner and group | yes | yes | yes | yes | owner, if asked |
| Access lists | POSIX, NFSv4 | yes | POSIX, NFSv4 | no | yes |
| Extended attributes | yes | yes | yes | no | no |
| File flags | yes | yes | yes | yes | yes |
| Capabilities, project IDs | yes | no | no | no | no |
| Security labels | SELinux, Smack, IMA signatures | no | Biba, MLS, LOMAC | no | no |

One snapshot can go from one system to another. Permissions that a system does
not have are converted to the nearest ones, and never to more access than was
recorded. Contents are not saved, and modification times only
[if you ask for them](#file-times).

## Install

On Linux, macOS and the BSDs, this puts the command `metastore` into
`/usr/local/bin`, and may ask for your password:

```sh
curl -fsSL https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.sh | sh
```

- Without `curl`, start the line with `wget -qO-` on Linux, `fetch -o -` on
  FreeBSD and DragonFly BSD, or `ftp -o -` on OpenBSD.
- To install it only for yourself, end the line with `| PREFIX=~/.local sh`.

On Windows 10 (version 1803 or newer), Windows 11 and Windows Server 2019 or newer,
this installs it for the current user:

```powershell
irm https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.ps1 | iex
```

On Arch Linux, it is also in the AUR as
[metastore-rs](https://aur.archlinux.org/packages/metastore-rs), for example with
`yay -S metastore-rs`.

Run the same install script again to upgrade. To uninstall, delete
`/usr/local/bin/metastore`, or on Windows the folder
`%LOCALAPPDATA%\Programs\metastore-rs`.

Rather not run a script from the internet? Download the archive for your system
from the [releases](https://github.com/mnalmahmud/metastore-rs/releases), compare
it with `SHA256SUMS`, unpack it with `tar -xzf` and put the program in a folder
that is in your `PATH`. `aarch64` is for ARM computers, including Macs, and
`x86_64` for all others.

- **macOS and Windows:** the program is not signed, so they may refuse to open
  what a browser downloaded. On a Mac, run
  `xattr -d com.apple.quarantine metastore`.
- **OpenBSD:** the program works only on the release in its name. After an
  upgrade of the system, install it again.

For completion with the Tab key, write the output of `metastore completions bash`
to a file that your shell loads, such as
`~/.local/share/bash-completion/completions/metastore`. It also knows `zsh`,
`fish` and `powershell`.

Or build it from source with Rust 1.98 or newer:

```sh
cargo install --locked metastore-rs
```

## Use

| Command | What it does |
| --- | --- |
| `metastore save` | Record the metadata in `.metadata` |
| `metastore diff` | Show what is different from the snapshot |
| `metastore restore` | Restore the recorded metadata |
| `metastore install-hooks` | Let Git save before a commit and restore after a checkout or merge |
| `metastore dump` | Show the snapshot, or with paths the metadata those files have now |

`diff` looks like `git diff`: `-` is what was saved, `+` is what is there now. Files
that follow each other and have the same change share it. A line with only a type,
such as `-file` or `+dir`, means that this path is gone or new:

```diff
www/1.png
www/2.png
-perms        rw-r--r--
+perms        rwxrwxrwx
notes.txt
-file
```

It exits 0 if there is nothing to restore, 1 if there is and 2 if it could not
compare everything. New files alone do not count. The others print nothing if all
went well, and exit 1 if something failed. `metastore help COMMAND` lists all
options.

- **Look before you restore.** `metastore restore -n` shows what would change and
  changes nothing. There, `-` is what is there now and `+` what it would become.
- **Another snapshot.** `-f FILE` uses that file and not `.metadata`.
- **Only some paths.** `metastore restore etc/ssh` restores that path and
  everything below it, and `diff` takes paths in the same way. A path that is
  not in the snapshot is an error. `metastore save etc/ssh` updates or adds that
  path and keeps the rest of the snapshot. To start over, delete the snapshot.
- **For scripts.** `metastore diff --json` prints one object for each
  [difference](#json), and `metastore diff -q` only sets the exit code.
- **More or less in the snapshot.** The first line of `.metadata` says what is
  recorded, and which files are left out. See the
  [snapshot format](DEVELOPMENT.md#snapshot-format) and the
  [examples](examples).
- **Extra folders.** `restore` creates recorded folders that are missing.
  `--prune` also removes empty folders that were not recorded. Files are never
  deleted. `metastore restore -n --prune` shows which ones would go.
- **Another system's accounts.** `--accounts mnt/etc` takes names and numbers
  from `passwd`, `group` and `projid` in that folder. Use it with every
  command on a disk image, whose users have other numbers than yours.
- **From Rust.** The crate `metastore-rs` is also a library, `metastore`, without
  its own output or signal handlers. [src/lib.rs](src/lib.rs) has an example.

## Use with Git

In a Git repository, the first `save` records the files that Git tracks and empty
folders that it does not ignore. It leaves out owners, groups, flags, projects
and security labels, because they rarely fit another computer. The
[`fields` list](DEVELOPMENT.md#snapshot-format) can add them.

The [example hooks](examples/hooks) do the work for you. They save before a
commit and restore after a checkout, merge or rebase:

```sh
metastore install-hooks
metastore save
git add .metadata
```

- **Hooks that you already have** are never replaced. If one has the same name,
  nothing is installed. Then combine them by hand, or delete one that an older
  version of Metastore installed.
- **After a clone,** install the hooks again, as Git does not clone them, look at
  `metastore diff`, then run `metastore restore`.
- **A commit stops** if Git brought in other metadata that was not restored yet,
  as in a fresh clone or after `git reset`. Otherwise it would be overwritten.
  The message says what to do.
- **They skip** partial commits, such as `git commit FILE`, and do not restore
  during unfinished merges and rebases.
- **If you do not trust every change,** look at it before you pull, as the hooks
  restore it at once: `git fetch`, then `git diff ...@{u} -- .metadata`.

## Before you rely on it

- **Look at a snapshot before you restore it.** It can grant access and change
  owners, so treat one from somebody else like a script from them. Try it on a
  copy first.
- **Do not change the tree while a command runs,** and do not run two commands on
  overlapping trees. Metastore notices replaced files, but cannot prevent every
  mix-up. It keeps a lock file, `.metadata.lock` in the Git directory, or beside
  the snapshot outside Git.
- **The snapshot shows names and modes to everyone who can read it.** A new one
  gets the usual permissions of a new file, and belongs to the owner of its
  folder if root makes it. If it contains privileged metadata, only its owner
  can read it, and one that root saves then belongs to root. Set a private umask
  if ordinary metadata should stay private too.

## Details

- **Failures.** Each property is restored on its own. If one is refused, the
  others are still restored and the command exits 1. `--verbose` names every
  file.
- **Missing support.** What this system cannot hold, such as another system's
  flags, is skipped and counts as success. `--verbose` lists it.
- **Access lists.** A list this system cannot represent is simplified, to never
  grant more than recorded. With `--permissive` it never grants less, which can
  open a file to every user to keep one user's access.
  `metastore restore -n --permissive` shows that first.
- **Missing values.** A file without recorded user attributes or capabilities has
  none, and `restore` removes any it finds. What `save` could not read is marked
  `unknown` and left alone.
- **Accounts** are found by name, also in LDAP and SSSD. If an account has another
  name on some systems, such as `www-data` and `http`,
  [list its names](DEVELOPMENT.md#different-account-names).
- **Unreadable files.** Only `restore` may briefly give the owner access. `save` and
  `diff` say what they could not read.
- **Ignored folders** are never opened unless Git tracks something below them.
  Other repositories inside the tree are left alone.
- **Hard links.** Names of the same file are handled together. If their records
  contradict each other, that file is left alone.
- **Privileges.** Owners, project IDs, labels, capabilities, trusted attributes
  and system flags usually need root. `restore` names what it could not change.
- **IMA signatures** belong to the exact contents of a file. Run `save` after you
  change a signed file, or `restore` puts the old signature back.
- **Memory** grows with the number of paths: about 680 MiB for one million files.

### JSON

`metastore diff --json` prints lines such as:

```json
{"path":"key","property":"perms","saved":"rw-------","now":"rw-r--r--"}
```

The names are those of the snapshot, and `null` means that there is no value. The
property is `missing` for a path that does not exist, `type` if it is no longer a
file or no longer a folder, and `unrecorded` if it is not in the snapshot.

### File times

`save` leaves out modification times. To keep them, add `time` to the
`fields` in the first line of the snapshot, and run `save` again:

```json
{"metastore":1,"fields":["perms","owner","group","xattrs.user","caps","time"]}
```

- The first `save` writes the list, which says everything that is recorded. Here
  are [all fields](DEVELOPMENT.md#snapshot-format).
- After every change to the list, run `save` before `restore`. Otherwise `restore`
  takes a new field that no line has yet, such as `flags.immutable`, as "no file
  has it". `diff` shows that beforehand.
- **An old time on a changed file misleads other programs.** If you edit a file
  and run `restore` without `save`, it gets its old time back. `make` then does not
  build it again, and `rsync` may not copy it.
- Do not use this with Git. Every checkout gives files new times, so everyone who
  commits would change them.
- The folder with the snapshot has no recorded time, as saving changes it.

### Windows

- The rules and the attributes read-only, hidden, system, archive and "not
  indexed" of each file are saved, and its owner if the `fields` name
  `windows_owner`.
- Audit rules, which say what Windows writes to its log, are saved and restored
  if you run it as an administrator. Otherwise the recorded ones stay in the
  snapshot, and `restore` reports that it could not restore them.
- A list with a rule that has a condition cannot be saved. `save` names the file,
  goes on, and `restore` leaves its list alone.
- If a folder's rules change, everything below it that inherits them changes too,
  as in Explorer.
- NTFS, ReFS and network drives work. FAT and exFAT have no rules to save.
- Names that Windows cannot use, such as `a:b`, are skipped and stay in the
  snapshot.
- Permissions from Unix are converted to the nearest ones, and stay in the
  snapshot. A file that everyone may read only takes the rules of its folder,
  while `600` closes it. Accounts are found by name, or by a
  [list in the snapshot](DEVELOPMENT.md#different-account-names).

## Help

Something does not work, or you have an idea?
[Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose).
[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and change Metastore,
and [SECURITY.md](SECURITY.md) how to report a security problem.

## Licence

Copyright (C) 2026 Muhtasham Nawr al-Mahmud. Metastore began as a rewrite of the
[C program](https://github.com/przemoc/metastore) of the same name by David Härdeman,
Przemysław Pawełczyk and others. It does not read the snapshots of that program.

Metastore is free software under the [MIT licence](LICENSE). The licences of the
libraries in our programs are in `THIRD-PARTY-LICENSES.txt`, in each archive of a
release.
