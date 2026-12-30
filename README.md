# metastore-rs

[![crates.io](https://img.shields.io/crates/v/metastore-rs)](https://crates.io/crates/metastore-rs)
[![AUR](https://img.shields.io/aur/version/metastore-rs)](https://aur.archlinux.org/packages/metastore-rs)

Metastore saves the permissions, owners, access lists (ACLs), extended attributes
(xattrs), SELinux labels and other metadata of your files in one text file, shows
what changed, and restores them later. It runs on Linux, macOS, the BSDs and Windows.

**Git does not keep file permissions.** It only remembers whether a file is
executable. If you keep `/etc`, dotfiles or a server's configuration in Git,
everything else is lost with the next clone. Metastore writes it to `.metadata`,
which you commit like any other file:

```diff
$ metastore save
$ chmod 644 key
$ metastore diff
key
-perms        rw-------
+perms        rw-r--r--
$ metastore restore
```

It also works without Git, on any folder. Each file has one line in `.metadata`, so
you can read, review and merge it:

```json
{"path":"key","type":"file","perms":"rw-------"}
```

## Install

On Linux, macOS and the BSDs, this installs or upgrades it in `/usr/local`, and may
ask for your password:

```sh
curl -fsSL https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.sh | sh
```

On Windows, for the current user:

```powershell
irm https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.ps1 | iex
```

On Arch Linux, from the [AUR](https://aur.archlinux.org/packages/metastore-rs), for
example with `yay -S metastore-rs`, or `metastore-rs-bin`, which needs no building. Or
from source, with Rust 1.98 or newer:

```sh
cargo install --locked metastore-rs
```

[More about installing](docs/manual.md#install): without root, by hand, and how to
uninstall.

## Use

| Command | What it does |
| --- | --- |
| `metastore save` | Record the metadata in `.metadata` |
| `metastore diff` | Show what is different from the snapshot |
| `metastore restore` | Restore the recorded metadata |
| `metastore dump` | Show the snapshot, or with paths the metadata those files have now |
| `metastore install-hooks` | Let Git save before a commit and restore after a checkout or merge |

- `metastore restore -n` shows what would change, and changes nothing.
- `metastore restore etc/ssh` restores only that folder and everything in it. `save`
  and `diff` take paths too.
- `metastore restore --help` explains one command and its options.

In a Git repository, let the hooks do the work:

```sh
metastore install-hooks
metastore save
git add .metadata
```

After a clone, install the hooks again, look at `metastore diff`, then run
`metastore restore`. [More about Git](docs/manual.md#use-with-git).

## Before you restore

- **Look at the snapshot first.** It can give people access and change owners, so
  treat one from somebody else like a script from them. The hooks restore what you
  pull at once.
- **Owners, labels and some other things need root.** `restore` does what it can,
  names what it could not change and exits 1.
- **It never gives more access than was saved,** also when a snapshot goes to another
  system. Only `--permissive` changes that.
- **It never deletes files.** It does not save what is in them, and modification
  times only [if you ask](docs/manual.md#file-times).

## Documentation

- [Manual](docs/manual.md): what each system can save, Git, scripts, Windows, limits
- [Snapshot format](docs/snapshot-format.md): choose what is saved, leave files out
- [Contributing](CONTRIBUTING.md): build, test and change Metastore
- [Security](SECURITY.md): report a security problem

Something does not work, or you have an idea?
[Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose).

## Licence

[MIT](LICENSE). Copyright (C) 2026 Muhtasham Nawr al-Mahmud. Metastore began as a
rewrite of the [C program](https://github.com/przemoc/metastore) of the same name by
David Härdeman, Przemysław Pawełczyk and others. It does not read the snapshots of
that program.
