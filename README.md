# Windows Infrastructure Expert

Connect to a Windows Server from Linux and inspect system health with PowerShell. `winrm-connect` uses WinRM over HTTPS and your existing Kerberos ticket to run a command or script on an authorized lab host and return structured JSON.

| Command | When to use it |
| --- | --- |
| `winrm-connect hosts` | Check which aliases are in your private inventory without connecting to Windows. |
| `winrm-connect test windows-lab` | Check that you can authenticate, open the PowerShell endpoint, run a harmless probe, and close the session. |
| `winrm-connect exec windows-lab 'Get-Date'` | Run a command or a saved script and get structured output, warnings, and errors. |

## Quick start

You need Linux with **Python 3.11+** and [MIT Kerberos/GSSAPI packages](docs/winrm-setup.md#install-on-linux). Start with an authorized lab server running **Windows PowerShell 5.1**. It needs a WinRM HTTPS listener, a certificate that matches its DNS name, and a PowerShell endpoint that permits your domain account. Windows does not need Python.

```bash
git clone https://github.com/binaryTob/windows-infraestructure-expert.git windows-infrastructure-expert
cd windows-infrastructure-expert
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints-linux.txt .

test -e config/hosts.toml || cp config/hosts.example.toml config/hosts.toml
chmod 600 config/hosts.toml
```

Open `config/hosts.toml`, keep the entry for your authorized host, and set `hostname` to the **full DNS name on its certificate**. If the listener uses a private CA, set `ca_bundle` to the lab CA’s public PEM file. Then use your actual domain account and Kerberos realm:

```bash
kinit -F operator@EXAMPLE.TEST
winrm-connect hosts
winrm-connect test windows-lab
```

On success, the probe returns `status: "success"`, `output: ["winrm-connect:ok"]`, and `metadata.cleanup_confirmed: true`. If it fails, check [DNS, TLS, and Kerberos](docs/winrm-setup.md#check-the-connection-from-linux).

## Inspect a server

These read-only examples report the Windows version and last boot time, then check two services:

```bash
winrm-connect exec windows-lab \
  'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime'

winrm-connect exec windows-lab \
  'Get-Service -Name WinRM,W32Time | Select-Object Name, Status'
```

See [more examples](docs/connector.md#read-only-powershell-examples) for disk space, recent System events, and running a script from a file or standard input.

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

Use a least-privileged lab account. The CLI runs scripts with the endpoint’s effective permissions, so a script can make changes even though the examples only read data. Each command opens a fresh session rather than an interactive shell. The local audit log records operation metadata and a script hash. The default `config/hosts.toml` is ignored by Git; keep ticket caches, sensitive scripts, and saved results out of version control.

## Documentation

- [WinRM HTTPS and Kerberos setup](docs/winrm-setup.md)
- [Commands, examples, and JSON results](docs/connector.md)
- [Local checks and lab validation instructions](docs/lab-validation.md)
- [Security and reporting](SECURITY.md)

AI-assisted analysis and OpenCode integration are outside the current scope.
