# Security

## Reporting a vulnerability

Please report it privately: **Security → Report a vulnerability** on this GitHub repository, or a ticket in your
WinServers billing account marked "security". Do not open a public issue. We answer within 3 working days.

## Trust model, in short

- The service runs as LocalSystem, because managing a Windows server needs administrator rights. That is why every
  command must carry a grant signed by the WinServers access server, checked on your machine (README, "Grants").
- The grant signing keys are compiled into the binary. The relay (`mcp.winservers.net`) only forwards messages and
  cannot sign grants; a compromised relay can delay or drop commands but cannot run its own.
- A grant names this machine's key, your node, billing, customer and order, and lives at most 5 minutes. A grant for
  another server or another order is refused even if it is validly signed.
- The service makes only an outgoing connection, opens no ports and does not read other credentials on the server.
- You can stop or uninstall the service at any time; nothing else depends on it.

## Verifying what you run

Release binaries are built by GitHub Actions from a tagged commit, with a build provenance attestation
(`gh attestation verify client-link.exe --repo winserversnet/mcp-client-link`), and the build is reproducible: see
README, "Build and verify".
