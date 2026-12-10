# Security

## Trust boundaries

The connector runs operator-supplied PowerShell with the effective identity
and permissions of the remote endpoint. It provides neither a sandbox nor a
read-only mode. A script can change the system, read sensitive data, launch
processes, or send data wherever that identity has access.

- **Linux:** Use a trusted operator account, working directory, inventory,
  Kerberos configuration, and CA bundle. Anyone who can modify them may be
  able to redirect commands, change which certificates are trusted, use
  existing tickets, or read returned data. Keep the inventory and CA bundle
  in a directory controlled by the operator.
- **Network:** The client requires HTTPS with certificate chain and hostname
  verification, and Kerberos for `HTTP/<FQDN>`. It disables HTTP redirects,
  proxies, `.netrc`, and certificate trust overrides from Requests’
  environment. It does not automatically check certificate revocation via
  CRL or OCSP.
- **Windows:** WinRM and the PowerShell endpoint enforce access. Use an
  authorized lab identity with permission to execute on the endpoint and
  read the sources you need; Domain Admin is not required. Check the
  endpoint ACL and resource permissions. A `RunAs` endpoint can execute
  under an identity other than the caller.
- **Results:** Remote output is data and may contain credentials, private
  information, or misleading text. The CLI does not redact output. Review
  it before sharing it or passing it to an AI system.

## Credentials and local audit

Run `kinit` as your Linux user before starting the connector. The inventory
does not accept passwords, tokens, client certificates, or keytabs. Do not
run the CLI with `sudo` to reuse tickets. Protect the ticket cache, and use
a separate lab identity rather than a shared, production, or domain admin
account.

The connector does not log ticket material, HTTP authorization, WSMan
traffic, full library exceptions, scripts, or response contents. Avoid
putting secrets in scripts. Positional commands may appear in shell history
and the process list; `--file` and `--stdin` keep the script out of the CLI's
arguments.

The audit directory and log are created with modes `0700` and `0600`.
The connector rejects symlinked or hard-linked logs, incorrect ownership,
and permissions for other users. The recorded identity is the effective
Linux user, not the Windows principal. Use server logs when you need to
confirm remote attribution. A script hash can reveal repeated or guessable
scripts. The audit log does not rotate automatically and can be modified or
deleted by its owner or root.

## Supported use

Use the connector only on authorized Windows lab hosts. Keep the listener
off the public Internet and start with an isolated domain member server.
Testing a lab domain controller requires separate authorization for its
endpoint, identity, and commands.

The connector does not offer WinRM over HTTP, alternate authentication,
Kerberos delegation, tunnels, certificate validation bypass, automatic
privilege elevation, or persistent interactive sessions. An uncertain
execution outcome does not trigger an automatic replay.

## Report a security issue

Contact the maintainer privately with the connector version, environment,
and steps that use sample data. Omit real hostnames, authentication traces,
tickets, private scripts, and secrets.
