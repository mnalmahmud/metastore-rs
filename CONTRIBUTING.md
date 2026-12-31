# Contributing

Thank you for helping! For a security problem, see [SECURITY.md](SECURITY.md)
first.

## Without code

[Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose) about bugs
and ideas. It also helps to try what our tests cannot, such as company accounts on
Windows or a Samba drive: see [Not done yet](DEVELOPMENT.md#not-done-yet).

## With code

1. For anything bigger than a small fix, open an issue first. Some ideas were
   [decided against](AGENTS.md#before-you-report-or-suggest-something).
2. Read the [rules that must not break](DEVELOPMENT.md#rules-that-must-not-break)
   and [AGENTS.md](AGENTS.md), which is short and holds for people too.
3. Turn on the check of commit messages in your clone:
   `git config core.hooksPath .github/hooks`
4. Make the change, with a test that fails without it.
5. Run the checks, and open a pull request that says why the change is needed and
   what you could not test.
6. CI tests it on every system that it can change. It can only be merged after the
   check `passed`, and when it is up to date: if `main` has moved on, rebase your
   branch.

You may use AI tools. Say so in the pull request, and only send what you have read,
understood and tried yourself.

Your contribution is under the [MIT licence](LICENSE), like the rest.

## Commits and versions

Commits follow
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), such as
`fix(freebsd): turn NFSv4 access lists back into a mode`.

| Type | For | Version |
| --- | --- | --- |
| `feat` | something new that users notice | minor |
| `fix`, `perf` | a mistake, or more speed | patch |
| `refactor`, `test`, `docs`, `build`, `ci`, `chore`, `revert` | everything else | none by itself |

- The title has at most 72 characters and no full stop at the end. The body says
  why.
- One commit holds one change that works by itself, with its tests and docs.
- A breaking change has `!` before the colon, and a `BREAKING CHANGE:` line at the
  end that says what users must do. It is breaking if somebody must change a
  script, a snapshot or a program that uses the library.
- Versions follow [Semantic Versioning](https://semver.org). A breaking change
  needs a new major version, but before 1.0 only a new minor one.

The Git hook and CI check the titles. A release does not start if its version is
too small for its commits.

## Test

[mise](https://mise.jdx.dev) installs the right Rust. You also need Git and, on
Linux, the ACL tools. CI runs all of this.

```sh
mise run check
mise run shellcheck
mise run arbitre
mise run audit
```

`check` lints, then runs `cargo check-all`: every test, against the release
program. One test creates 700,000 files, so it is slow on a slow disk.
`mise run test` leaves the slow ones out.

| In `tests` | What it has |
| --- | --- |
| `commands.rs`, `git.rs` | Every command, on every Unix, and Git |
| `hooks.rs` | The example Git hooks, in real repositories |
| `library.rs` | The library, as another program calls it |
| `linux.rs`, `limits.rs` | Linux only: what other systems lack and mistakes that must not come back, then size and resource limits |
| `windows.rs` | Windows only: the command line and the hooks. All else for Windows is in `src/windows/tests.rs` |
| `native` | Tests that need root or a system of their own |
| `data` | Stand-ins for `metastore`, `getent` and `git` |

CI runs `cargo check-all` and `root.sh` on Linux, macOS, FreeBSD, OpenBSD and
DragonFly BSD, and `cargo check-all` as administrator on Windows. Only on x86-64
Linux and on FreeBSD does it also test other filesystems and security labels.

### Tests as root

`root.sh` works on every Unix. It restores owners, setuid and system flags in a
temporary folder, and changes nothing else:

```sh
sudo sh tests/native/root.sh target/release/metastore
```

### Linux kernel and filesystem tests

`linux_guest.sh` starts an installed kernel in QEMU, without network or your
disks, so it is safe to run as yourself. Name the kernel and one of `ext4`,
`filesystems`, `smack` or `selinux`:

```sh
bash tests/native/linux_guest.sh target/release/metastore "$(uname -r)" ext4
```

The kernel needs ext4, devtmpfs and the serial console built in, plus the
modules for the test. If it is not at `/boot/vmlinuz-RELEASE`, add its path at
the end. The script names any program you lack. `ci.yml` lists the packages for
Ubuntu, whose kernel can run them all. `selinux` uses podman to fetch the policy
of Fedora.

### FreeBSD filesystem tests

`freebsd.sh` and `freebsd_labels.sh` format RAM disks and change the system.
They only run where `/.metastore-test-guest` exists, so create that file only
on a computer you will throw away.
