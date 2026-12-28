# korei-ext

Tools and capabilities for the [korei](https://github.com/1Yie/korei) agent
kernel. Packages keep their public `agent-*` names under short directories in
`crates/`. The [workspace manifest](Cargo.toml) declares the paths for dependencies
between crates and pins the kernel contracts.

| crate | what it is |
|---|---|
| [`agent-code-mode`](crates/code-mode/README.md) | bounded JavaScript worker with host-mediated native capabilities and external tools |
| `agent-tools-fs` | read, search and edit files in a workspace |
| `agent-tools-shell` | run commands and keep background services up |
| `agent-tools-web` | fetch and search the web |
| `agent-tools-office` | work with office documents |
| `agent-tools-computer` | drive a desktop through screenshots and input |
| `agent-tools-serena` | bridge to a Serena MCP server |
| `agent-sandbox` | run commands under bubblewrap, Landlock, seatbelt or a Windows job |
| `agent-skills` | discover and load skills: reusable instructions the agent pulls in on demand |
| `agent-plugin` | load hook and WASM plugins |
| `agent-computer` | desktop capture and input backends |
| `agent-capabilities` | the traits tool packages are written against |
| `agent-paths` | where an app keeps its files |

Tool packages depend only on korei's contracts (`agent-tool`, `agent-llm-core`),
never on the engine, so they work with any host.

## Documentation

- This README is the project entry point and documentation profile.
- Package READMEs describe contracts, usage and verification. Example READMEs
  explain how to use the examples.
- Code, tests and configuration own exact APIs and limits.
- Change rationale lives in commit messages.

## License

MIT
