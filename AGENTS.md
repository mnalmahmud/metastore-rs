metastore saves the metadata of files in `.metadata` and restores it, often as root on `/etc`. A mistake can open a private file to everyone or lose what was recorded: correct and simple comes before clever.

## Hard rules

If a task conflicts with one, stop and ask.

- `save`, `diff` and `dump` never change the tree, not even for a moment: people run them to look. Only `restore` may briefly give the owner access, and it always takes that back.
- By default, `restore` never grants more than was recorded. Only `--permissive` may.
- One refused change never stops the others. The command then says so and exits 1. What a system does not support is skipped and is no failure: snapshots go from one system to another.
- What `save` could not read is marked `unknown`, never left out. A missing value would tell `restore` to remove it.
- Files are never deleted. Only `--prune` removes folders, and only empty ones.
- An ignored folder is never opened, unless Git tracks something in it.
- The snapshot is replaced in one step. Whatever goes wrong, a complete one is there, old or new.
- A snapshot is checked to its last line before `restore` changes anything.
- Links in the tree are never followed. The snapshot may come from somebody else, and a link could lead out of the tree.
- Unsafe code stays in the modules that call the system.

## Never

- Do not run `metastore restore` or `install-hooks` in this repository or a real folder, only in a temporary one.
- Do not run `tests/native/freebsd.sh` or `freebsd_labels.sh`, nor create `/.metastore-test-guest`, which allows them: they format disks and change the system.
- Do not commit or post what is private to the user, such as names, e-mail addresses and folders. Everybody can read it.

## Ask first

- Before each push, pull request, merge, tag, release or comment on GitHub.
- One yes covers a pull request and its merge only if you asked: "Open the pull request, and merge it when CI passes?" If CI fails or the change grows, turn auto-merge off and ask again. Never for releases, or pull requests of others or Renovate.
- Before anything that needs `sudo`. The person or CI can run `tests/native/root.sh`.

No need to ask: a request for a change includes a branch and commits on this computer, and `tests/native/linux_guest.sh` runs in a virtual machine.

## What to read

Bold names are sections of `DEVELOPMENT.md`, and `grep -n '^#' DEVELOPMENT.md` finds them. Read only what fits your task.

- Before any change: **Code**
- If your change touches it: **Windows**, and the part of **Surprises** with that name
- If you change a workflow or add a file that only some systems use: **CI**
- Before you merge or release: **CI**, **Releasing**
- Before you change a version of a library, tool or system: **Updates**
- Before you report a problem: **Surprises**, **Waiting**, and the file `SECURITY.md`. Name the input or situation, and the wrong result.
- Before you suggest something: **Waiting**, **Not planned**
- Before you ask a person to try something: **Untested**

If a guide and the code disagree, follow the code and tell the user. Code that breaks a hard rule is a bug.

## Steps

1. Make the smallest change that solves the whole problem, and touch nothing else. Prefer a good default or a word in the snapshot's first line to a new option.
2. For a bug, write a test and see it fail without the fix.
3. Test as you go. Outside Linux, end these with ` -- --test-threads=1`:
   - `mise run test -- --test commands NAME` runs the tests in `tests/commands.rs` with NAME in their name
   - `mise run test -- --lib perms_json::` runs the unit tests of `src/perms_json.rs`
4. If you changed `src/bsd` or `src/windows`, lint it on Linux: `mise exec -- cargo clippy --locked --all-targets --target TARGET`, with `x86_64-unknown-freebsd`, `aarch64-apple-darwin` and `x86_64-pc-windows-gnu`. Each needs `mise exec -- rustup target add TARGET` once.
5. Go through **Checklist** and **Commits**.
6. At the end, run `mise exec -- cargo fmt`, then `mise run check` (four minutes). For a shell script also run `mise run shellcheck`, for a workflow `mise run arbitre`.
7. Report what is untested. Only CI runs the tests of macOS, the BSDs and Windows.
