# Security

Please [report it privately](https://github.com/mnalmahmud/metastore-rs/security/advisories/new),
not in a public issue. Say what somebody could do, how to see it happen, your
system, and what `metastore --version` says. Remove names and labels that you do
not want to share from a snapshot.

Only the newest release gets fixes.

A way around one of the
[rules that must not break](DEVELOPMENT.md#rules-that-must-not-break) is a security
problem. For example:

- without `--permissive`, `restore` gives somebody more access than was recorded
- a link or a replaced file makes it change something outside the tree
- a broken snapshot is restored in part

These are known limits, not security problems:

- A snapshot decides about access and owners. Applying one from somebody else means
  trusting them. Look at `metastore diff` first.
- Metastore notices files that are replaced while it runs, but cannot prevent every
  mix-up.
- Everyone who can read the snapshot sees the names and modes in it.
