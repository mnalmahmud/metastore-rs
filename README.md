# metastore-rs

[![crates.io](https://img.shields.io/crates/v/metastore-rs)](https://crates.io/crates/metastore-rs)
[![AUR](https://img.shields.io/aur/version/metastore-rs)](https://aur.archlinux.org/packages/metastore-rs)

Metastore saves the permissions, owners, access lists (ACLs), extended attributes
(xattrs), SELinux labels and other metadata of your files in one text file, shows
what changed, and restores it. It runs on Linux, macOS, the BSDs and Windows.

**Git does not keep file permissions**, only whether a file is executable. If you
keep `/etc`, dotfiles or a server's configuration in Git, the next clone loses the
rest. Metastore writes it to `.metadata`, which you commit like any other file:

```diff
$ metastore save
$ chmod 644 key
$ metastore diff
key
-perms        rw-------
+perms        rw-r--r--
$ metastore restore
```

It also works without Git. Each file has one line in `.metadata`, so you can read,
review and merge it:

```json
{"path":"key","type":"file","perms":"rw-------"}
```

## Install

On Linux, macOS and the BSDs, this installs or upgrades it in `/usr/local`, and may
ask for your password. Some computers, such as Macs with an Intel processor, have
[no download](docs/manual.md#install) and must build it:

```sh
curl -fsSL https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.sh | sh
```

On Windows, for the current user:

```powershell
irm https://github.com/mnalmahmud/metastore-rs/releases/latest/download/install.ps1 | iex
```

On Arch Linux, from the [AUR](https://aur.archlinux.org/packages/metastore-rs), for
example with `yay -S metastore-rs`, or `metastore-rs-bin`, already built. From
source, with Rust 1.98 or newer:

```sh
cargo install --locked metastore-rs
```

[More](docs/manual.md#install): without root, by hand, and how to uninstall.

## Use

| Command | What it does |
| --- | --- |
| `metastore save` | Record the metadata in `.metadata` |
| `metastore diff` | Show what is different from the snapshot |
| `metastore restore` | Restore the recorded metadata |
| `metastore dump` | Show the snapshot, or with paths the metadata those files have now |
| `metastore install-hooks` | Let Git save before a commit and restore after a checkout or merge |

- `metastore restore -n` only shows what would change.
- `metastore restore etc/ssh` restores only that folder. `save` and `diff` take
  paths too.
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
  treat one from somebody else like a script from them. The hooks restore at once
  what you pull.
- **It never gives more access than was saved,** also when a snapshot goes to another
  system. Only `--permissive` changes that.
- **It never deletes files.** It does not save what is in them, and modification
  times only [if you ask](docs/manual.md#file-times).

## Problems

If `restore` exits 1, a commit stops or `git checkout` loses the permissions, see
[Problems](docs/manual.md#problems) in the manual. For anything else, or an idea,
[tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose).

## Documentation

- [Manual](docs/manual.md): what each system can save, Git, scripts, Windows, limits
- [Snapshot format](docs/snapshot-format.md): choose what is saved, leave files out
- [Library](https://docs.rs/metastore-rs): use Metastore in a Rust program
- [Contributing](https://github.com/mnalmahmud/metastore-rs/blob/main/CONTRIBUTING.md): build, test and change Metastore
- [Security](https://github.com/mnalmahmud/metastore-rs/blob/main/SECURITY.md): report a security problem

## Licence

[MIT](LICENSE). Copyright (C) 2026 Muhtasham Nawr al-Mahmud. Metastore began as a
rewrite of the [C program](https://github.com/przemoc/metastore) of the same name by
David Härdeman, Przemysław Pawełczyk and others. It does not read the snapshots of
that program.
