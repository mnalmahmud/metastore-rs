# Development notes

How we change the code, and what it does not show. [CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test, and [the manual](docs/manual.md#before-you-rely-on-it) what metastore cannot prevent.

## Code

- The library never prints, uses the current folder, takes over signals or changes the umask, as other programs use it too. Only `main.rs` and its modules `show` and `hooks` read options and print.
- Report with `fail` if something was not done, which makes the command fail, else with `warn`. Give the path on its own, and the same text for the same problem: programs read it, and `main.rs` counts it. It is shown as `error: PATH: PROPERTY: REASON` if something was not done, else `warning: …`. Print nothing if all went well.
- If this system cannot hold a value, return `Unsupported`, which is no failure.
- First look whether we already have it. `grep -rm2 '^//!' src` says what each file is for.
- Do not add code for older snapshots, or for systems older than [our minimums](#updates).
- Comments say why, for somebody who never saw the old code. Mark a known limit: `shortcut: <the limit>, <when to change it>`.
- Write short, plain sentences, also in messages and guides. The repository is public: no private details.

### Structure

- Code for one system goes into `src/linux`, `src/bsd`, which macOS shares, or `src/windows`, and code for every Unix into `src/unix`. All else is shared. What shared code calls in `native`, `rules`, `flag_bits` (the file `flags.rs`) or `xattrs` must exist for all three.
- `diff` and `restore` share one plan, the `Change`s: `restore` applies them, `diff` prints them. Never compare anything a second time for `diff`.
- In an `Entry`, a missing value means that nobody knows it. In a `Line`, its JSON, it means that the file has none, unless `unknown` names it. Mixing them up makes `restore` remove things.
- `save` merges what it sees with the old snapshot (`reconcile` in `src/commands/tree.rs`), to keep what this system cannot hold.
- `Entries` are in a temporary file because a tree can be huge. Load one at a time.
- Reach objects through `PathIds` and open handles, not by path: a path can follow a link that somebody just made.

### Checklist

- A test goes into `tests/commands.rs`, which runs on every Unix, or into `tests/linux.rs` if other systems lack the feature. For Windows, use `src/windows/tests.rs`, or `tests/windows.rs` for the command line and the hooks.
- `tests/native/root.sh` runs on every Unix, so it cannot use options of GNU tools only.
- A change of the [snapshot format](docs/snapshot-format.md) also changes its tables and the [examples](examples), which the tests read and rewrite. An incompatible one needs a new number in `metastore`, in the first line.
- If the library changes, update its comments in `src`, which docs.rs shows. Link to other types, say which errors are possible, and add an example if the use is not obvious.
- If users notice the change, update `docs/manual.md`, and `README.md` only if a newcomer needs it.
- Correct what becomes wrong in `CONTRIBUTING.md` and `SECURITY.md`. Surprises and open points go into this file. Add no other guides.

### Commits

Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), such as `fix(freebsd): turn NFSv4 access lists back into a mode`.

| Type | For | Version |
| --- | --- | --- |
| `feat` | something new that users notice | minor |
| `fix`, `perf` | a mistake, or more speed | patch |
| `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `revert` | everything else | none by itself |

- The title has at most 72 characters and no full stop at the end. The body says why.
- One commit holds one change that works by itself, with its tests and docs.
- A change is breaking if somebody must change a script, a snapshot or a program that uses the library. It has `!` before the colon, and a `BREAKING CHANGE:` line at the end that says what users must do.

`git config core.hooksPath .github/hooks` checks the titles in your clone, as CI does.

## Surprises

### Output

- `warn` and `fail` reach the caller through what each thread stores for its command. A worker thread has none, so it returns its notices.
- `diff` prints what `restore` planned, not a comparison of two texts. Files that are not recorded are only mentioned, and never change its exit code. A value that cannot be read back is only shown as `unknown`.

### Snapshot

- Taking a name off `fields` drops its values at the next `save`, which says on how many lines. Lines that `paths` or `ignore` leave out are dropped too. `diff` and `restore` only skip them.
- Only the folder of the snapshot decides where its lock is, so that everybody uses the same one. With `GIT_DIR` outside the worktree, `.metadata.lock` therefore lands beside the snapshot and stays there.
- `gix-ignore` reads the ignore files. With `core.ignoreCase` on, it differs from Git for brackets with one case only, such as `[A]`, or a range that runs backwards. `[Bb]in/` works as in Git.
- Reading the umask by changing it would give files of other threads the wrong mode. So FreeBSD and macOS 27 tell it, and on older macOS, OpenBSD and DragonFly BSD we ask `/bin/sh`. Without an answer, a new snapshot is private and a message says so.

### Accounts

- The Linux program is static, so by itself it only finds accounts in `/etc/passwd` and `/etc/group`. It asks `/usr/bin/getent` for all others. If the server is down and SSSD does not remember the account, `getent` says that it does not exist. The recorded number is then used, with a note.
- With `--accounts`, the C library and `getent` are never asked. The access lists of macOS hold no names or numbers, so it does not affect them.

### Permissions

- The system checks a file's own permissions for every user attribute, even through an open file. So `diff` cannot compare those of an unreadable file, and `restore` briefly gives its owner access.
- Only Linux and FreeBSD can open a file they may not read. Elsewhere such a file is known by its folder and name, so each step checks that the name still leads to it.
- On OpenBSD and DragonFly BSD, reaching anything in a folder needs permission to list it. Elsewhere, permission to enter is enough.
- A list that must be simplified may name up to 32 users and eight groups. A longer one is refused.
- If a folder and a file in it both keep out their owner, ReFS and network drives need a second `restore`.

### Attributes, projects and times

- On FreeBSD, we read attributes directly, as the crate `xattr` turns "only root may look" into "there are none", and `restore` would trust it.
- Before Linux 6.18, ext4 does not say whether it can store projects. Where it cannot, `diff` keeps reporting a recorded project.
- A time is set after everything except flags, which can forbid it, and a folder gets its own after everything in it. A time that the filesystem can only round counts as equal, and `save` then keeps the exact one.

### Programs

- The static Linux program uses mimalloc, because saving many files takes about 10% longer with musl's own memory code. It is written in C, so building needs a C compiler for musl, such as `musl-tools` on Ubuntu.
- The other programs use the system's own C library. OpenBSD changes its library with every release, so that program only runs on the one in its name.

## Windows

The code is in `src/windows`. `src/os_conversion.rs` converts permissions and is tested everywhere.

### What Windows does

Tried on Windows Server 2025, as administrator and as an ordinary user, with the same answers. Do not check this with Wine, which turns the rules into Unix modes.

- **Windows looks only at the file's own list**, never at the folders above. A file keeps a copy of what it inherits, so a rule taken from a folder must also go from everything below it. `SetSecurityInfo` does that without following junctions. It also renews what files that the snapshot does not name inherit, but nothing else of them. A program can change one folder alone (`CreatePrivateObjectSecurityEx` and `SetKernelObjectSecurity`), but then the files below stay open to everyone who had access before.
- That call does not report files below that it could not change.
- **New files often do not mark which rules they inherited.** `GetSecurityInfo` works it out by comparing with the folder, `GetKernelObjectSecurity` does not. If another program changed a folder alone, old files below it can therefore seem to have rules of their own.
- **`icacls` copies such unmarked rules.** Its first change to a new folder can leave inherited rules there twice, once as the folder's own. `save` rightly records those.
- A locked-out owner can still open the file with `READ_CONTROL` and `WRITE_DAC` to repair it, so `restore` never needs temporary access. `SYNCHRONIZE` is refused, so ask for it only to read or write.
- Git drops the rules of a file when it replaces it, so the hooks are needed.
- A file that is being read can be replaced, and file locks work. On network drives, and on ReFS with Server 2022, such a file cannot be replaced.

### What is saved

- **Rules** go into `windows_perms`, beside the `perms` of Unix and in the same form. Only rules set on the file itself are saved, not inherited ones.
- **`"inherit"` as the last line** means that the file also takes the rules of its folder. Without it the file is closed. An ordinary file has only that, and then its line does not mention it.
- Rights such as "read everything" (`GENERIC_READ`) are saved as the single rights they stand for. A file without any list is saved as one rule that gives everyone full access. With another kind of rule, such as one with a condition, the line gets `"unknown":["windows_perms"]` and `save` goes on.
- **Accounts** are `["CORP\\alice","S-1-5-21-1-2-3-1001"]`. Unix never takes a number from it. If this computer does not know the number, the name is looked up. Another name for the same number is no difference.
- **Attributes** are the `flags` that FreeBSD already has: `readonly`, `hidden`, `system` and `archive`. Only Windows has `noindex`. Windows sets `archive` whenever a file is written, so the first `save` there leaves it out of `fields`, or `diff` would report every edit.
- **The owner** goes into `windows_owner`, but only if `fields` lists that word. Giving a file away normally needs an administrator. It is done last, because only the owner may always change the rest. The owner on Unix is separate, and neither is converted.
- **Audit rules** are the `log` rules in the same list. They need `SeSecurityPrivilege`, which the program only holds while it reads or writes them. Without it, `save` keeps what was recorded. Windows keeps the integrity label in the same list, and we leave it alone. `restore` passes a folder's new audit rules on to what is already in it, as Windows does not.

### Rules for opening files

- Open one folder at a time and never follow a link or junction. Opening a longer path at once goes through a junction in the middle.
- Refuse names with `:`, which can mean a hidden stream, and with `\`. This also matters for `Path::join`, which leaves the tree for a name such as `f:x`. Such names from another system stay in the snapshot but are never used as a path, see `Entries::misread`.
- `spelling.rs` refuses two recorded names for the same file, such as `a` and `A`. It asks the file system, so names that do not exist yet are not compared. Creating the second folder then fails. Hard links in one folder are the same file too, so there it compares the names, ignoring case and the way in which Unicode writes a letter such as `é`.
- `PathBuf::push` adds `\`. For a path in the tree use `relpath::push`.

### Between Unix and Windows

A line can have both `perms` for Unix and `windows_perms` for Windows. Each system uses its own. Only if that is missing, the other one is converted, never to more access than recorded. `save` keeps what the other system recorded, and on Windows leaves out `windows_perms` where converting gives the same. What was converted is never written down. If both are there and one changes, the other stays, and `save` on Unix says so.

**From Unix to Windows**

- **Ordinary files keep inheriting.** A file that everyone may read, such as `644` or `755`, gets no rules. Windows normally ignores the right to enter a folder, so a rule for everyone would open a `644` file in a `700` folder. What Windows then allows depends on the folder above the tree.
- **All others are closed**, with rules for the owner, the recorded group and the named accounts. New and ordinary files in such a folder inherit them. The owner's rule is one for `OWNER RIGHTS`, which is always whoever owns the file.
- Administrators and SYSTEM count as root and keep their access.
- An ordinary mode only opens a closed file again if it has a rule for `OWNER RIGHTS`. Somebody else closed all others.
- An account only gets a rule if the recorded folders above let it in. A user who may do less than all others is then still denied, as a group can let them in.
- A user who is unknown here cannot be denied. If one may do less than a group or all others, those get only what that user has.
- Rules add up on Windows, so with `604` the group would get what all others have. All others then get nothing.
- setuid, setgid and the executable bit are left out. In a sticky folder only the owner may delete the files of others.

**From Windows to Unix**

- Only closed files are converted. Others also have unrecorded rules of their folder, so their mode is left alone.
- Everyone, Users and Authenticated Users are "all others". SYSTEM and administrators are left out.
- The owner is not recorded. If no rule is about the file's owner here, that owner keeps what they have, or a clone would lock them out.
- A file that is not executable stays so, as Windows lets people run nearly every file.
- Rights that a mode cannot hold, such as changing the owner, are left out.
- With `w`, people may delete what others have in a folder, unless it is sticky. So they only get it if the rules allow that too, or to delete every file in it.
- If a rule denies something to an account that is unknown here, all others and the groups lose it too, and so do named users if that account is a group or has no name. The owner keeps it, and with `--permissive` everybody does.

## CI

- `ci.yml` tests pull requests. GitHub only lets commits into `main` after its check `passed` succeeded for them, so nothing runs on `main` itself.
- It skips the systems that a change cannot reach: `src/windows` is only tested on Windows, and texts only get the quick checks. `bash .github/needed-systems.sh main` says which ones your commits need. That script lists what each system can skip, and a file that it does not name is tested everywhere. If another system starts to use a listed file, take it off.
- Every system lints and runs `cargo check-all`. The Unix systems also run `tests/native/root.sh`, and Windows runs as administrator. On Server 2025, `tests/native/windows_user.ps1` runs its tests again as an ordinary user. Other filesystems are tested on Linux, FreeBSD and x86-64 Windows, and security labels on x86-64 Linux and FreeBSD.
- `release.yml` builds tags, and does not test again.
- Once a problem in one of our libraries is known, every pull request fails until it is [updated](#updates).

## Releasing

Versions follow [Semantic Versioning](https://semver.org). A breaking change needs a new major version, but before 1.0 only a new minor one. A release does not start if its version is too small for its commits.

1. Choose the version from the [commits](#commits) since the last release. Set it in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, and commit as `chore: release 1.2.3`, last in the pull request. `sh .github/check-version.sh v1.2.3` says if that version fits the commits.
2. Once the pull request passes, merge it with GitHub's button, which adds a merge commit. Rebase and squash are turned off, because they drop our signatures. If `main` has moved on, GitHub refuses: rebase, and let the pull request pass again.
3. Tag the newest commit of `main`: `git tag -s v1.2.3 -m "Release 1.2.3"`, then `git push origin v1.2.3`. This builds, installs and starts every archive, and builds the AUR packages. Only if all of that works, a draft release appears with the archives, checksums and licences: all systems are released together or not at all.
4. Write what changed in the draft, then publish it on GitHub. `install.sh` and `install.ps1` then take it from there, and `publish.yml` uploads it to crates.io, where a version can never be replaced, and to AUR.

Change the two AUR packages only in `.github/aur`, as each release replaces those on AUR.

## Updates

[Renovate](https://docs.renovatebot.com) proposes new versions once a week. Except for security fixes, they must be 7 days old, so that others can notice a malicious one. Settings: `.github/renovate.json5`. Its app, [Forking Renovate](https://github.com/apps/forking-renovate), can only read our code.

| What | Where | Who notices a new version |
| --- | --- | --- |
| Rust libraries | `Cargo.toml`, `Cargo.lock` | Renovate |
| Rust | `rust-toolchain.toml` and `mise.toml`: change both | Renovate |
| Other tools | `mise.toml` | Renovate |
| Actions, pinned to exact commits so that nobody can change what they do | `.github/workflows` | Renovate |
| Versions of the BSDs, macOS and Windows | `ci.yml`, `release.yml` and `docs/manual.md` | nobody |
| Fedora, for its SELinux policy | `tests/native/linux_guest.sh` | nobody |

We support a version of a system as long as its maker does without paid extensions, and only if it needs no special code. After that, the next minor version may drop it, and its release notes say so. Never block an older system. `docs/manual.md` lists the oldest ones.

FreeBSD, OpenBSD and DragonFly BSD use their own Rust, so `rust-version` in `Cargo.toml` must not be newer than theirs.

## Untested

Each needs a person or a computer that CI does not have. [Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose) how it went.

- Windows: company (domain) accounts, which need a server of their own, and network drives of other systems, such as Samba. CI only uses a share of the same Windows.
- Windows 11 on `x86_64`. CI has it on ARM, and Server 2022 and 2025 on `x86_64`.
- Linux 5.14, the oldest that we support. CI has a much newer one.
- Macs with an Intel processor.
- Accounts from LDAP: tried once by hand with OpenLDAP, through `nslcd` and through SSSD, but not in CI.
- FreeBSD's label policies: CI tests that the labels are saved and restored, not what the system then allows. That would cut off the connection to its machine.

## Waiting

- **Signing the programs.** macOS needs a paid Apple Developer account, Windows a paid certificate.
- **Hidden streams, encryption and compression on Windows.** Left out of the first version for Windows, and undecided since. Against hidden streams: nothing would show that they were restored.

## Not planned

Suggest one of these again only if its reason no longer holds.

| Idea | Why not |
| --- | --- |
| Checksums of the contents | Git already tracks the contents |
| Saving hard links or device numbers | `restore` only creates folders, never files, links or devices, so it could not use them |
| Saving resource forks of macOS | They are contents, not metadata |
| Saving the quarantine mark of macOS | It is about one download. Restoring an older state could switch off a check by macOS |
| Saving the address that macOS notes for a download | It is private, and snapshots are often published |
| Saving EVM | By default, its value only fits one file on one filesystem, so it is wrong after a clone |
| Saving fs-verity | It makes the contents of a file read-only for good, and cannot be turned off again |
| NetBSD | Few people would use Metastore there, and it is one more system to test |
| ReiserFS | Linux removed it in version 6.13 |
| A `migrate` command | We do not support older formats or the snapshots of the C program |
| A helper for merge conflicts | The snapshot is text with one line for each file, so Git's own way is enough |
| A faster build only for tests | It was tried, and made CI slower |
