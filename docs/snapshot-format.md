# Snapshot format

`.metadata` is text that people commit, review and merge. The files in
[examples](../examples) show all of it: [git.jsonl](../examples/git.jsonl) an ordinary
Git repository, [tree.jsonl](../examples/tree.jsonl) nearly every field and
[ignore.jsonl](../examples/ignore.jsonl) only a header. The tests read and
rewrite each of them.

The first line is the header. Every other line is one path, read like this:

1. What is on a line gets restored.
2. What `fields` names but a line does not have, the file does not have either,
   unless `unknown` on that line names it. `restore` then removes it.
3. `perms` is read from top to bottom, and the first line that is about you
   decides.

`save` always writes the same fields in the same order, so an unchanged tree
gives an unchanged file. `null` is never used.

| In the header | What it means |
| --- | --- |
| `metastore` | The format, `1` |
| `git` | `true`: what Git tracks, its folders and empty folders. Without it, everything |
| `fields` | What `save` records. The first `save` fills it in. Without it, a line only says what it has |
| `paths` | Where to look, if not `["."]` |
| `ignore` | What to leave out, written as in `.gitignore`. It wins over Git tracking the file |
| `skip_mounts` | `true` leaves out every folder where another filesystem starts, and all below it. `diff` and `restore` then skip it too |
| `aliases` | Other names of an account, see [below](#different-account-names) |

You can change `paths` and `ignore` at any time. Lines that they then leave out are
skipped with a warning, and the next `save` removes them.

| In `fields` | The first `save` adds it | If a line does not have it |
| --- | --- | --- |
| `perms` | always | leave it alone. On Windows, the file only takes the rules of its folder |
| `owner`, `group` | not for Git | leave it alone |
| `xattrs.user`, `caps` | always | there must be none |
| `xattrs.trusted`, `xattrs.system`, `xattrs.com.apple` | not for Git, if a file has one | there must be none |
| `xattrs.security.selinux` and the other labels | not for Git, if a file has one | leave it alone, or remove it where a file can do without |
| `project` | not for Git, if a file has one | it must be 0 |
| `flags.immutable` and the other flags | not for Git, those that the filesystem has. Never `flags.nocompress`, nor `flags.archive` on Windows, as the system sets them itself | it must be clear |
| `log` | not for Git, if a file has such rules | leave it alone |
| `time`, `windows_owner` | never | leave it alone |

Git leaves out owners because everyone who clones has other accounts, and flags,
projects and labels because they depend on the computer. The owner of a setuid
file and the group of a setgid file are part of `perms`, and so are `default` and
`windows_perms`.

| On a line | What it holds |
| --- | --- |
| `path`, `type` | `.` is the top. The type is `file`, `dir`, `link`, `pipe`, `socket`, `block` or `char` |
| `perms` | Who may do what, see below |
| `default` | The same for new files in a folder, on Linux and FreeBSD |
| `windows_perms` | The rules of Windows |
| `owner`, `group`, `project` | `["alice",1000]`, only the number if it has no name, or `["alice"]`. The name counts. The number is used only if the name does not exist here and nobody else has the number |
| `windows_owner` | `["CORP\\alice","S-1-5-21-1-2-3-1001"]` |
| `flags` | Those that are set, such as `["immutable","nodump"]` |
| `xattrs` | All attributes and labels under the names that the system gives them, such as `user.note` or `security.selinux` |
| `caps` | `permitted`, `inheritable`, `effective`, and `root` for another user namespace, which is never 0. `{}` is an empty set, which is not the same as none |
| `time` | When the contents last changed, such as `"2026-12-30T09:15:00.25Z"` |
| `unknown` | What `save` could not read or an old line did not say, by its name in `fields`, or `flags` or `windows_perms`. It is left alone |

- **Order.** Each folder comes right before what is in it: `a`, `a/b`, `a-b`.
  Lines in another order can be read too, and the next `save` sorts them.
- **Odd bytes.** Invisible characters and bytes that are not UTF-8 are written
  as `%FF`, and `%` itself as `%25`. There is only one way to write each name.
- **Mistakes.** An unknown word, a path that comes twice, or a line over 64 MiB
  makes the whole file invalid, and nothing is changed.
- **Merging.** Do not use Git's `union` merge, which can repeat lines.
- **Flags** have one name on all systems. `immutable`, `append` and `nodelete` are
  what BSD calls `schg`, `sappnd` and `sunlnk`. With `user_` in front, they are
  `uchg`, `uappnd` and `uunlnk`. `archived` is `arch`, and `archive` is `uarch`,
  the archive attribute of Windows.

## Permissions

Most files have only the basic permissions, as `ls` shows them: `"rwxr-x---"`,
with `s` and `t` for setuid, setgid and sticky. A file with an access list has all
its entries in front of them:

```json
"perms":[{"user":["bob",1005],"allow":"rwx"},"rwxr-x---"]
```

- **Linux and FreeBSD (POSIX).** The last line has the rights that the group was
  given. If a mask gives everyone less than their entries say, `{"limit":"r-x"}`
  holds it, and `ls` then shows that in place of the group.
- **Rules of NFSv4, macOS and Windows** can also refuse and log, and name single
  rights. `["all"]` stands for every right:

  ```json
  {"who":"everyone","deny":["write","append"],"inherit":["file","dir"]}
  ```

  Who is a `user`, a `group`, or `who` for `owner`, `group`, `everyone` and other
  special names. `inherit` says what in a folder gets the rule, and
  `"inherited":true` that this one came from the folder above. A macOS list ends
  with the basic permissions, an NFSv4 list does not: nobody else has access.
- **`log` and `alarm`** rules say what the system writes down, and `on` whether
  that is for `success` or `failure`. They only count on lines that have some.
- **`"closed"`** at the top means that the file takes no rules from its folder.
  `auto` and `defaulted` are marks of NFSv4 that are kept as they are, and
  `log_` in front of a word makes it about the log rules.

A system that cannot hold a list gets the nearest simpler one, and `save` keeps
the recorded one as long as the file still matches that. If someone changed the
file, `save` takes over the change only when it is clear what was meant, and
stops otherwise.

## Different account names

The first line of the snapshot can say who is who:

```json
"aliases":{"users":[["www-data","http"],["alice","CORP\\alice.smith"]],"groups":[["web","BUILTIN\\IIS_IUSRS"]]}
```

- Each list has all names of one account. A name with `\` is one of Windows. An
  account can only be in one list.
- It is in the snapshot and not an option, because the Git hooks run plain
  `metastore restore`. So everyone who shares the snapshot shares the list.
- Users and groups are apart, as Unix can have one of each with the same name.
- The recorded name counts first, then another one that exists here, and the
  number last. If several exist with different numbers, the owner is not changed
  and that is an error. `save` keeps the recorded name, so two systems do not undo
  each other's changes.
- Between Unix and Windows, an account that is not found gets no access, and
  that is reported.
- Built-in Windows accounts never match by name, because `NETWORK` there and the
  group `network` on Linux are not the same. The list can name them.
- No general language for translation rules. If one file needs special rules,
  record them for that file.
