# Windows Infrastructure Expert

Administer, diagnose, audit, and review the security of authorized Windows infrastructure from Linux, including production. `winrm-connect` runs PowerShell over WinRM HTTPS using your existing Kerberos ticket and returns structured JSON.

Use it with Windows Server roles such as Active Directory Domain Services and domain controllers, Active Directory Certificate Services, DNS, DHCP, Group Policy, file services, IIS, Hyper-V, and other enterprise services. It can query Kerberos and NTLM configuration through PowerShell; the connector itself authenticates with Kerberos.

| Command | When to use it |
| --- | --- |
| `winrm-connect hosts` | Check which aliases are in your private inventory without connecting to Windows. |
| `winrm-connect test windows-server` | Check that you can authenticate, open the PowerShell endpoint, run a harmless probe, and close the session. |
| `winrm-connect exec windows-server 'Get-Date'` | Run a command or a saved script and get structured output, warnings, and errors. |
| `winrm-connect audit windows-server` | Run the bundled read-only Active Directory audit and generate Markdown and HTML reports. |

## Quick start

You need Linux with **Python 3.11+** and [MIT Kerberos/GSSAPI packages](docs/winrm-setup.md#install-on-linux). Use an authorized server with **Windows PowerShell 5.1**, a WinRM HTTPS listener, a certificate that matches its DNS name, and a PowerShell endpoint that permits your domain account. Windows does not need Python.

```bash
git clone https://github.com/binaryTob/windows-infraestructure-expert.git windows-infrastructure-expert
cd windows-infrastructure-expert
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints-linux.txt .

test -e config/hosts.toml || cp config/hosts.example.toml config/hosts.toml
chmod 600 config/hosts.toml
```

Open `config/hosts.toml`, keep the entry for your authorized host, and set `hostname` to the **full DNS name on its certificate**. If the listener uses a private CA, set `ca_bundle` to its public PEM file. Use your domain account, Kerberos realm, and inventory alias in the examples:

```bash
kinit -F operator@EXAMPLE.TEST
winrm-connect hosts
winrm-connect test windows-server
```

On success, the probe returns `status: "success"`, `output: ["winrm-connect:ok"]`, and `metadata.cleanup_confirmed: true`. If it fails, check [DNS, TLS, and Kerberos](docs/winrm-setup.md#check-the-connection-from-linux).

## Inspect a server

These read-only examples report the Windows version and last boot time, then check two services:

```bash
winrm-connect exec windows-server \
  'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime'

winrm-connect exec windows-server \
  'Get-Service -Name WinRM,W32Time | Select-Object Name, Status'
```

See [more examples](docs/connector.md#read-only-powershell-examples) for disk space, recent System events, and running a script from a file or standard input. For a full read-only review of an authorized Active Directory domain, see [the audit command](docs/connector.md#active-directory-audit).

Results separate `output`, `errors`, `warnings`, `verbose`, and `information`. Check `status` first; check `metadata.truncated` and `metadata.serialization_loss` before relying on the output. After an interruption, check `metadata.remote_state` and `metadata.cause`. If the remote state is unknown, verify the outcome on Windows before repeating the operation.

```mermaid
flowchart LR
    Operator --> CLI["Linux: winrm-connect"]
    Inventory["Private TOML inventory"] --> CLI
    CLI <--> Worker["One worker per command"]
    Ticket["Kerberos ticket cache"] --> Worker
    Worker <-->|"WinRM over HTTPS"| Endpoint["Windows PowerShell endpoint"]
    CLI --> Result["JSON result"]
    CLI --> Audit["Local audit log"]
```

## Security and scope

Routine read-only work on an authorized production server can proceed within the agreed scope. Administrative changes require approval for the specific action; assess replication effects before changing Active Directory in production. The CLI executes scripts with the endpoint's effective permissions; it does not enforce a read-only mode. It opens a fresh session for each command and records operation metadata and a script hash locally.

Development tests and connector experiments belong in an authorized non-production lab. The [`test` command](docs/connector.md#commands) is an operational connectivity probe, separate from the development test suite. Keep real inventories, ticket caches, sensitive scripts, and saved results out of version control.

## Documentation

- [WinRM HTTPS and Kerberos setup](docs/winrm-setup.md)
- [Commands, examples, and JSON results](docs/connector.md)
- [Local checks and lab validation instructions](docs/lab-validation.md)
- [Security and reporting](SECURITY.md)

The repository ships the standalone connector. It does not bundle an OpenCode agent or an automated scanner.
