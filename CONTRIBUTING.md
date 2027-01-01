# Contributing

Thank you for helping! For a security problem, see [SECURITY.md](SECURITY.md) first.

## Without code

It helps most to try what our tests cannot, such as company accounts on Windows or a Samba drive: see [Untested](DEVELOPMENT.md#untested). [Tell us](https://github.com/mnalmahmud/metastore-rs/issues/new/choose) how it went, even if all worked. Bugs and ideas go there too.

## With code

1. For anything bigger than a small fix, open an issue first. Some ideas were [decided against](DEVELOPMENT.md#not-planned).
2. Read [how we write code](DEVELOPMENT.md#code) and [what counts as a security problem](SECURITY.md#what-counts). Also, one refused change never stops the others, and what `save` could not read is marked `unknown`, or `restore` would remove it.
3. [Build](#build) it, and add a test that fails without your change.
4. Run the [checks](#test), see what is [easy to forget](DEVELOPMENT.md#checklist), and [commit](DEVELOPMENT.md#commits).
5. Open a pull request that says why it is needed and what you could not test. CI tests it on every system that it can change.
6. It can only be merged once the check `passed` succeeds. If `main` has moved on, rebase your branch.

You may use AI tools, if you say so and only send what you have read, understood and tried yourself.

Your contribution is under the [MIT licence](LICENSE), like the rest.

## Build

You need [Rust](https://rustup.rs) 1.98 or newer and a C compiler.

```sh
cargo build --locked --release
```

The program is then `target/release/metastore`. Try it only in a folder that you can lose.

## Test

[mise](https://mise.jdx.dev) installs the right Rust. You also need Git and, on Linux, the ACL tools, which most systems have in the package `acl`. CI runs all of this:

```sh
mise run check
mise run shellcheck
mise run arbitre
mise run audit
```

`check` lints, looks for broken links in the guides and the API docs, then runs `cargo check-all`: every test, against the release program. That takes a few minutes, as one test creates 700,000 files. `mise run test` leaves that one out. In CI, the BSDs run the `cargo` commands from `mise.toml` without mise.

| In `tests` | What it has |
| --- | --- |
| `commands.rs`, `git.rs` | Every command, on every Unix, and Git |
| `hooks.rs` | The example Git hooks, in real repositories |
| `library.rs`, `signals.rs` | The library, as another program calls it |
| `linux.rs`, `limits.rs` | Linux only: what other systems lack and old mistakes, then size and resource limits |
| `windows.rs` | Windows only: the command line and the hooks. All else is in `src/windows/tests.rs`, which runs all commands on real files |
| `native` | Tests that need root or a system of their own |
| `data` | Stand-ins for `metastore` and `getent` |

### Tests as root

`root.sh` works on every Unix. It restores owners, setuid and system flags in a temporary folder, and changes nothing else:

```sh
sudo sh tests/native/root.sh target/release/metastore
```

### Linux kernel and filesystem tests

`linux_guest.sh` starts an installed kernel in QEMU, as yourself, without network or your disks. Name the kernel and one of `ext4`, `filesystems`, `smack` or `selinux`:

```sh
bash tests/native/linux_guest.sh target/release/metastore "$(uname -r)" ext4
```

The kernel needs ext4, devtmpfs and the serial console built in, plus the modules for the test. If it is not at `/boot/vmlinuz-RELEASE`, add its path at the end. The script names any program you lack. `ci.yml` lists the packages for Ubuntu, whose kernel can run them all. `selinux` uses podman to fetch the policy of Fedora.

### FreeBSD filesystem tests

`freebsd.sh` and `freebsd_labels.sh` format RAM disks and change the system. They only run where `/.metastore-test-guest` exists. Create it only on a computer you will throw away.
