# Instructions for coding agents

metastore saves the metadata of files in `.metadata` and restores it, often as root on `/etc`. A mistake can open a private file to everyone or lose what was recorded: correct and simple comes before clever.

Before you change `src`, read "Rules that must not break" in [DEVELOPMENT.md](DEVELOPMENT.md). If a task conflicts with one of them, stop and ask. That file also has "Behaviour that surprises" and what Windows and each Unix do differently. Search it by heading, it is long.

## This may be somebody's real computer

- Run `metastore restore` and `install-hooks` only in a temporary folder, never in this repository or a real one.
- Leave tests that need `sudo` to the person or CI, and never run `tests/native/freebsd*.sh`: they format disks. `linux_guest.sh` is safe, it uses a virtual machine.
- Commit, push, tag or publish only when asked.

## Steps for a change

1. `grep -rm2 '^//!' src` says what each file is for. Use the helpers that are there.
2. Make the smallest change that solves the whole problem. Prefer a good default or a word in the snapshot's first line to a new option.
3. For a bug, write a test and see it fail without the fix.
4. Test as you go, in seconds: `mise run test -- --test commands NAME` runs the tests in `tests/commands.rs` with NAME in their name, `mise run test -- --lib perms::` the unit tests of `src/perms.rs`. Outside Linux, end with `-- --test-threads=1`.
5. At the end, run `mise exec -- cargo fmt`, then `mise run check`, which takes several minutes. For a shell script also `mise run shellcheck`, for a workflow `mise run arbitre`.
6. Say what is untested. Only CI runs the tests of macOS, the BSDs and Windows, but you can lint `src/bsd` and `src/windows` on Linux: `mise exec -- cargo clippy --locked --all-targets --target TARGET` with `x86_64-unknown-freebsd`, `aarch64-apple-darwin` and `x86_64-pc-windows-gnu`, each after `mise exec -- rustup target add TARGET`.

Easy to forget:

- A test goes into `tests/commands.rs`, which runs on every Unix. `tests/linux.rs` is only for what other systems lack. Windows has its own in `src/windows/tests.rs`.
- `root.sh` runs on every Unix, so it cannot use options that only GNU tools have.
- What shared code calls in `native`, `rules`, `flag_bits` or `xattrs` must exist in `src/linux`, `src/bsd` and `src/windows`. `src/lib.rs` picks one.
- A change of the format also changes `examples` and the tables in `docs/snapshot-format.md`.
- When users notice a change, update `docs/manual.md`, and `README.md` only if a newcomer needs it. Keep that one short. A surprise or known open point belongs in `DEVELOPMENT.md`, building and testing in `CONTRIBUTING.md`. Do not add other guides.

## What one file does not show

- `diff` and `restore` are the same code, `src/commands/restore.rs`. `plan.rs` returns the `Effect`s that are needed. `execution.rs` applies them, or `difference.rs` prints them. Never compare anything a second time for `diff`.
- In an `Entry`, a missing value means that nobody knows it. In a `Line`, its JSON, it means that the file has none, unless `unknown` names it. Mixing them up makes `restore` remove things.
- `save` merges what it sees with the old snapshot (`reconcile` in `src/commands/tree.rs`), to keep what this system cannot hold.
- `Entries` are in a temporary file because a tree can be huge. Load one at a time.
- Reach objects through `Binding` and open handles, not by path: a path can follow a link that somebody just made.
- Permissions have a neutral form (`policy.rs`), its JSON (`perms.rs`) and the bits of each system (`permissions.rs`, `ordered.rs`). `translation.rs` simplifies a list, `foreign.rs` converts between Unix and Windows.

## Code and words

- The library never prints. Tell the user something with `notice!` or `Summary`, as `error: PATH: PROPERTY: REASON` if it was not done and else as `warning: …`. Print nothing if all went well. If this system cannot hold a value, return `Unsupported`, which is no failure.
- Comments say why, for somebody who never saw the old code. Mark a known limit: `shortcut: <the limit>, <when to change it>`.
- Write everything in short, plain sentences. The repository is public: no private details.
- Do not add code for older snapshots.
- A commit holds one change with its tests and docs, and its title is a [Conventional Commit](CONTRIBUTING.md#commits-and-versions), such as `fix(freebsd): turn NFSv4 access lists back into a mode`. The body says why. Mark what breaks for users with `!`.

## Before you report or suggest something

Give a concrete case: this input or situation leads to that wrong result. Do not report what "Behaviour that surprises", "To tidy later" or "Not done yet" already say.

Decided against, unless something changed: NetBSD, ReiserFS, a `migrate` command, checksums in the snapshot, a helper for merge conflicts, a faster build only for tests (it made CI slower), and saving hard links, device numbers, resource forks, macOS quarantine, EVM or fs-verity.
