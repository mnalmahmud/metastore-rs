# Security

## Report a problem

Please [report it privately](https://github.com/mnalmahmud/metastore-rs/security/advisories/new), not in a public issue. Say what somebody could do, how to see it happen, your system, and what `metastore --version` says. Remove names and labels that you do not want to share from a snapshot.

Only the newest release gets fixes.

## What counts

These are security problems, for example:

- without `--permissive`, `restore` gives somebody more access than was recorded
- a link or a replaced file makes it change something outside the tree
- a broken snapshot is restored in part, or `save` loses the old one without a complete new one
- `save`, `diff` or `dump` changes a file or its metadata, or `restore` deletes a file

If you are not sure, report it privately anyway.

What the manual says under [Before you rely on it](docs/manual.md#before-you-rely-on-it) is known, and no security problem.
