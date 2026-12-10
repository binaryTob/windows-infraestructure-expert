# Repository rules

- Phase 1 covers only the WinRM/PSRP connector, CLI, inventory, local audit
  logging, documentation, and tests. Do not add OpenCode agents or tools,
  MCP, discovery, hardening, or later phases without authorization.
- Keep connectivity, execution, and result interpretation separate. The CLI
  does not make changes on its own or elevate privileges.
- Use only authorized targets and existing Kerberos authentication. Do not
  access production or add authentication fallback, tunnels, delegation,
  credentials in files, or options that disable TLS validation.
- Keep unit tests offline. Run live tests only with explicit opt-in and a
  confirmed lab target. Report what was observed in each environment; do not
  infer compatibility from mocks.
- Do not publish real inventories, tickets, sensitive results, or keys.
  Consult the source of the pinned pypsrp version before changing the transport.
