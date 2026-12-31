# Development notes

What the code alone does not tell you. [CONTRIBUTING.md](CONTRIBUTING.md) says how
to build and test.

## Rules that must not break

- `save`, `diff` and `dump` never change the tree, not even for a moment. Only
  `restore` may briefly give the owner access, and it always takes that back.
- By default, `restore` never grants more than was recorded. Only `--permissive`
  may.
- One refused change never stops the others. The command then says so and
  exits 1. What a system does not support at all is skipped and is no failure.
- What `save` could not read is marked `unknown`, never left out. A missing
  value would tell `restore` to remove it.
- Files are never deleted. Only `--prune` removes folders, and only empty ones.
- An ignored folder is never opened, unless Git tracks something in it.
- The snapshot is replaced in one step. Whatever goes wrong, the old one or the
  new one is there, complete.
- A snapshot is checked to its last line before `restore` changes anything.
- Links in the tree are never followed. The snapshot may come from somebody
  else.
- Unsafe code stays in the modules that call the system.

## Behaviour that surprises

- `main.rs` only reads options and prints. Everything else is the library, so it
  must not use the current folder, print, or take over signals. `notice!`
  reaches the caller through a listener kept for each thread. A worker thread
  has none, so it returns its notices. Each starts with `error: ` if something was
  not done, or with `warning: `.
- `diff` prints the changes that `restore` planned, not a comparison of two texts.
  Files that are not recorded are only mentioned, and never change its exit code.
  If a value cannot be read back, the line only says `unknown`.
- Ignore files are read by `gix-ignore`. With `core.ignoreCase` on, it differs from
  Git for brackets with one case only, such as `[A]`, or a range that runs
  backwards. `[Bb]in/` works as in Git.
- With `--accounts`, the C library and `getent` are never asked. The access lists
  of macOS hold no names or numbers, so it does not affect them.
- The Linux program is static, so it only finds accounts in `/etc/passwd` and
  `/etc/group` by itself. It asks `/usr/bin/getent` for all others.
  This was tried by hand with OpenLDAP, through `nslcd` and through SSSD. If the
  server is down, `getent` says that the account does not exist, unless SSSD still
  remembers it. The recorded number is then used, with a note.
- That program uses mimalloc for its memory, which is written in C. Building it
  needs a C compiler for musl, such as `musl-tools` on Ubuntu.
- The other programs use the system's own C library. OpenBSD changes its
  library with every release, so that program only runs on the one in its name.
- Taking a name off `fields` drops its values at the next `save`, which says on
  how many lines. After adding one, run `save` before `restore`, because a line
  without it now says that the file does not have it.
- The folder of the snapshot alone decides where its lock is, so that everybody
  uses the same one. With `GIT_DIR` outside the worktree, `.metadata.lock`
  therefore lands beside the snapshot and stays there.
- Before Linux 6.18, ext4 does not say whether it can store projects. Where it
  cannot, `diff` keeps reporting a recorded project.
- The system checks a file's own permissions for every user attribute, even
  through an open file. So `diff` cannot compare those of an unreadable file,
  and `restore` gives its owner access for a moment.
- A time is set after everything else except flags, which can forbid it, and a
  folder gets its own after everything in it. A time that the filesystem can only
  round counts as equal, and `save` then keeps the exact one.
- Only Linux and FreeBSD can open a file they may not read. Elsewhere such a
  file is known by its folder and name, so each step checks that the name still
  leads to the same file.
- On OpenBSD and DragonFly BSD, nothing in a folder can be reached without
  permission to list it. The others only need permission to enter.
- On FreeBSD, attributes are read directly and not through the crate `xattr`. That
  turns "only root may look" into "there are none", and `restore` would trust it.
- A list that must be simplified may name up to 32 users and eight groups. A longer
  one is refused.
- If a folder and a file in it both keep out their owner, ReFS and network drives
  need a second `restore`.

## Snapshot format

[docs/snapshot-format.md](docs/snapshot-format.md) describes it. The tests read and
rewrite each file in [examples](examples). An incompatible change needs a new
number in `metastore`.

## Platform differences

`src/linux`, `src/bsd` (which includes macOS) and `src/windows` supply `native`,
`rules`, `flags` and `xattrs` under the same names, and `src/lib.rs` picks one.
What all Unix systems have is in `src/unix`. Everything else in `src` is shared.

| | Access lists | Attributes | Security |
| --- | --- | --- | --- |
| Linux | POSIX or NFSv4 | `user` and `trusted` | SELinux, Smack, capabilities |
| FreeBSD | POSIX or NFSv4 | user and system | Biba, MLS, LOMAC |
| macOS | its own | yes | none |
| OpenBSD, DragonFly BSD | none, only the mode | none | none |
| Windows | its own, no mode | none | none |

All have file flags. Only Linux has project IDs.

## Releasing

Pull requests are tested by `ci.yml`. A rule on GitHub only lets commits into
`main` after its check `passed` succeeded for them, so nothing runs on `main`
itself. `ci.yml` skips the systems that a change cannot reach: `src/windows` is
only tested on Windows, and texts only get the quick checks.
`bash .github/needed-systems.sh main` says which ones your commits need. Tags are
built by `release.yml`, which does not test again.

1. Choose the version from the commits since the last release, see
   [Commits and versions](CONTRIBUTING.md#commits-and-versions). Set it in
   `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and commit as
   `chore: release 1.2.3`, last in the pull request.
   `sh .github/check-version.sh v1.2.3` says if that version fits the commits.
2. Once the pull request passes, merge it from its branch with
   `git push origin HEAD:main`, or with GitHub's button, which adds a merge
   commit. Its rebase and squash are turned off, because they drop our signatures.
   If `main` has moved on, GitHub refuses both: rebase, and let the pull request
   pass again.
3. `git tag v1.2.3 && git push origin v1.2.3`, on the newest commit of `main`. This
   builds, installs and starts every archive. If all of them work, a draft release
   appears with the archives, checksums and licences. If not, nothing is published:
   all systems are released together or not at all.
4. Write what changed in the draft, then publish it on GitHub.
   `install.sh` and `install.ps1` then take it from there, and `publish.yml`
   uploads it to crates.io, where a version can never be replaced, and to AUR.
   Change the two AUR packages only in `.github/aur`, as each release replaces
   those on AUR. `release.yml` builds them before anything is published.

## To tidy later

- **Actions in CI are pinned to exact commits**, so that nobody can change what
  they do. [Renovate](https://docs.renovatebot.com) proposes new versions once a
  week, also of our libraries and the tools in `mise.toml`. Its settings are in
  `.github/renovate.json5`. We use the app
  [Forking Renovate](https://github.com/apps/forking-renovate), because it can
  only read our code. It does not know the versions of the BSDs, which are in
  `ci.yml` and `release.yml`.
- **The Rust version is in two files**, `rust-toolchain.toml` and `mise.toml`.
  Change both. FreeBSD, OpenBSD and DragonFly BSD use their own Rust, so
  `rust-version` in `Cargo.toml` must not be newer than theirs.

## Windows

The code is in `src/windows`. The tests in `src/windows/tests.rs` run all commands
on real files, and `tests/windows.rs` the command line and the hooks. The others in
`tests` are only for Unix. `src/foreign.rs` converts
permissions and is tested everywhere.

### What Windows does

Tried on Windows Server 2025, as administrator and as an ordinary user, with the
same answers. Wine cannot show this, as it turns the rules into Unix modes.

- **Windows looks only at the file's own list**, never at the folders above it. A
  file keeps a copy of what it inherits, so a rule taken from a folder must also
  go from everything below it. `SetSecurityInfo` does that, and does not follow
  junctions. It also renews files that the snapshot does not name, but only what
  they inherit. A program can change one folder alone
  (`CreatePrivateObjectSecurityEx` and `SetKernelObjectSecurity`), but then the
  files below stay open to everyone who had access before.
- That call says nothing about files below that it could not change.
- **New files often do not mark which rules they inherited.** `GetSecurityInfo`
  works it out by comparing with the folder, `GetKernelObjectSecurity` does not.
  If another program changed a folder alone, old files below it can therefore
  look as if they had rules of their own.
- **`icacls` copies such unmarked rules.** Its first change to a new folder can
  leave the inherited rules there twice, once as the folder's own. `save` then
  records them, as they really are its own now.
- An owner who is locked out can still open the file with `READ_CONTROL` and
  `WRITE_DAC` to repair it, so `restore` never needs temporary access. `SYNCHRONIZE`
  is refused, so ask for it only to read or write.
- Git drops the rules of a file when it replaces it, so the hooks are needed.
- A file that is being read can be replaced, and file locks work.

### What is saved

- **Rules** go into `windows_perms`, beside the `perms` of Unix and in the same
  form. Only rules set on the file itself are saved. Inherited ones come from the
  parent folder.
- **`"inherit"` as the last line** means that the file also takes the rules of its
  folder. Without it the file is closed. An ordinary file has only that, and then
  its line does not mention it.
- Rights such as "read everything" (`GENERIC_READ`) are saved as the single
  rights they stand for. A file without any list is saved as one rule that gives
  everyone full access. With another kind of rule, such as one with a
  condition, the line gets `"unknown":["windows_perms"]` and `save` goes on.
- **Accounts** are `["CORP\\alice","S-1-5-21-1-2-3-1001"]`. Unix never takes a
  number from it. If this computer does not know the number, the name is looked
  up. Another name for the same number is no difference.
- **Attributes** are the `flags` that FreeBSD already has: `readonly`, `hidden`,
  `system` and `archive`. Only Windows has `noindex`. Windows sets the archive
  attribute whenever a file is written, so `diff` would report it after every
  edit. The first `save` there leaves it out of `fields`.
- **The owner** goes into `windows_owner`, but only if `fields` lists that word.
  Giving a file to somebody else needs a right that normally only administrators
  have. It is changed last, because only the owner may always change the rest.
  The owner on Unix is separate, and neither is converted.
- **Audit rules** are the `log` rules in the same list. Reading and writing them
  needs `SeSecurityPrivilege`, which the program asks for only while it does
  that. Without it, `save` keeps what was recorded. The same list of Windows
  holds the integrity label, which stays as it is. Windows does not pass a
  folder's new audit rules on to what is already in it, so `restore` does.
- Not at first: hidden streams, encryption and compression.

### Rules for opening files

- Open one folder at a time and never follow a link or junction. One open of a
  longer path goes through a junction in the middle.
- Refuse names with `:`, which can mean a hidden stream, and with `\`. This also
  matters for `Path::join`, which leaves the tree for a name such as `f:x`. If
  the snapshot of another system has such names, they stay in it but are never
  used as a path, see `Entries::misread`.
- Two recorded names for the same file, such as `a` and `A`, are refused by
  `spelling.rs`. It asks the file system, so names that do not exist yet are not
  compared. Creating the second folder then fails. Hard links in one folder are
  the same file too, so there it compares the names. Case makes no difference, nor
  does the way in which Unicode writes a letter such as `é`.
- `PathBuf::push` adds `\`. For a path in the tree use `relpath::push`.

### Between Unix and Windows

A line can have both: `perms` for Unix and `windows_perms` for Windows. Each
system uses its own. Only if that is missing, the other one is converted, never
to more access than recorded. `save` keeps what the other system recorded, and
on Windows leaves out `windows_perms` where converting gives the same. What was
converted is never written down. If both are there and one changes, the other
stays, and `save` on Unix says so.

**From Unix to Windows**

- **Ordinary files keep inheriting.** A file that everyone may read, such as
  `644` or `755`, gets no rules. Windows normally ignores the right to enter a
  folder, so a rule for everyone would open a `644` file in a `700` folder. What
  Windows then allows depends on the folder above the tree.
- **All others are closed**, with rules for the owner, the recorded
  group and the named accounts. New and ordinary files in such a folder inherit
  them. The rule for the owner is one for `OWNER RIGHTS`, which is always whoever
  owns the file.
- Administrators and SYSTEM count as root and keep their access.
- An ordinary mode only opens a closed file again if it has a rule for `OWNER
  RIGHTS`. All other closed files were closed by somebody else.
- An account only gets a rule if the recorded folders above let it in. A user who
  may do less than all others is then still denied, as a group can let them in.
- Nobody can deny a user who is unknown here. If one may do less than a group or
  all others, those get only what that user has.
- Rules add up on Windows, so with `604` the group would get what all others
  have. All others then get nothing.
- setuid, setgid and the executable bit are left out. In a sticky folder only the
  owner may delete the files of others.

**From Windows to Unix**

- Only closed files are converted. Others also have the rules of their folder,
  which are not recorded, so their mode is left alone.
- Everyone, Users and Authenticated Users are "all others". SYSTEM and
  administrators are left out.
- The owner is not recorded. If no rule is about the file's owner here, that owner
  keeps what they have, or a clone would lock them out.
- A file that is not executable stays so, as Windows lets people run nearly every
  file.
- Rights that a mode cannot hold, such as changing the owner, are left out.
- With `w`, people may delete what others have in a folder, unless it is sticky. So
  they only get it if the rules allow that too, or to delete every file in it.
- If a rule denies something to an account that is unknown here, all others and
  the groups lose it too, and so do named users if that account is a group or has
  no name. The
  owner keeps it, and with `--permissive` everybody does.

## Not done yet

- Signing the macOS program, which needs a paid Apple Developer account, and the
  Windows one, which needs a paid certificate.
- On Windows: company (domain) accounts, which need a server of their own, and
  network drives of other systems, such as Samba.
