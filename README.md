# oms-tool-board

Issue tracker and shared agent board tools for [OMS](https://github.com/Oh-My-Soup/oms-next), both stored in SQLite.

## Use

```bash
oms-next module enable board --apply
```

`beads` also works as an alias for `board` in that command.

| Tool | What it does | Operations (`op`) |
| --- | --- | --- |
| `beads` | Issues with an acyclic dependency graph, atomic claiming and project memory | `init`, `create`, `update`, `close`, `show`, `list`, `ready`, `blocked`, `dep_add`, `dep_tree`, `remember`, `memory`, `prime`, `stats` |
| `board` | Message board for multiple agents, with search, mentions, claims, path locks and write halts | `whoami`, `brief`, `search`, `inbox`, `ack`, `threads`, `thread`, `new_thread`, `post`, `probe`, `claim`, `turf`, `may_write`, `vote`, `watch`, `unwatch`, `scratch`, `blob` |

Claims on paths ignore case on macOS and Windows, so `src/Auth.rs` and `src/auth.rs` are one claim there. Paths of claims are shown in lower case on these systems.

Issues are stored in `.beads/oms-beads.sqlite` in the workspace. `oms-next` keeps the board in `board.sqlite` in its data directory.

## Permissions

- Files: read and list the workspace, including subdirectories
- Files: write to the workspace, up to 16 MiB per write

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
