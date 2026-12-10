# Connect to Windows with WinRM HTTPS and Kerberos

Use an authorized Windows server, including a production server within the
operator's scope, and a least-privileged domain account. Run `winrm-connect`
from Linux on the management network. Use the approved WinRM HTTPS listener
and PowerShell endpoint. Install the client, [get a ticket](#get-a-kerberos-ticket),
and [check the connection from Linux](#check-the-connection-from-linux).

`windows-server.example.test`, `dc.example.test`, and `EXAMPLE.TEST` are
placeholders. Replace them with the approved values for your environment.
The separate [lab validation guide](lab-validation.md) is for testing the
connector itself.

## Install on Linux

Install Python 3.11 or later and the MIT Kerberos client and build headers.
On Debian or Ubuntu:

```bash
sudo apt-get install git python3 python3-venv python3-dev gcc libkrb5-dev \
  krb5-user dnsutils netcat-openbsd openssl ca-certificates
```

On Arch Linux:

```bash
sudo pacman -S --needed git python gcc krb5 bind openbsd-netcat openssl ca-certificates
```

The Kerberos bindings may need to build `gssapi` and `krb5` from source.
The packages above provide the compiler, headers, and `krb5-config`. The
Linux client can stay outside the domain; Windows does not need Python.

```bash
git clone https://github.com/binaryTob/windows-infraestructure-expert.git windows-infrastructure-expert
cd windows-infrastructure-expert
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints-linux.txt .
winrm-connect --help
```

## Get a Kerberos ticket

Linux needs to resolve the server's full DNS name, reach the authorized KDC
on TCP or UDP 88 as configured, and keep its clock in sync with the domain.
Use the domain's DNS on the management network:

```bash
getent ahosts windows-server.example.test
getent ahosts dc.example.test
dig +short SRV _kerberos._tcp.example.test
timedatectl status
```

The SRV lookup is relevant when the domain uses DNS discovery for Kerberos.
If you use chrony, `chronyc tracking` is another clock check. On Windows,
use `w32tm /query /status` to compare synchronization.

Request a non-forwardable ticket. Use the exact realm spelling supplied by
your administrator; for Active Directory it is commonly the full DNS
domain in uppercase, rather than the short Windows domain name.

```bash
kinit -F operator@EXAMPLE.TEST
klist -s
kvno -S HTTP windows-server.example.test
```

`klist -s` checks the ticket cache without printing its contents. `kvno -S`
requests a service ticket using Kerberos's host-based name and realm
resolution. WinRM uses `HTTP/<FQDN>` as its service principal even when
the transport is HTTPS; the SPN does not include the port. A service ticket
alone does not confirm that the Windows endpoint can accept it.

If your environment requires custom Kerberos settings, use its approved configuration
or select a private config with `KRB5_CONFIG`. The following example uses an
explicit KDC instead of DNS discovery:

```ini
[libdefaults]
    default_realm = EXAMPLE.TEST
    dns_lookup_kdc = false
    dns_lookup_realm = false
    dns_canonicalize_hostname = false
    rdns = false

[realms]
    EXAMPLE.TEST = {
        kdc = dc.example.test
    }

[domain_realm]
    .example.test = EXAMPLE.TEST
    example.test = EXAMPLE.TEST
```

## Check the connection from Linux

Use the same hostname, port, and CA that `winrm-connect` will use. In this
example, `example-ca.pem` contains the public CA certificate from the issuing PKI.
The TLS command should report `Verify return code: 0 (ok)`.

```bash
nc -vz -w 5 windows-server.example.test 5986
openssl s_client -connect windows-server.example.test:5986 \
  -servername windows-server.example.test -verify_hostname windows-server.example.test \
  -verify_return_error -CAfile ./example-ca.pem </dev/null
```

Create your own inventory. Remove example entries you won't use. If you place
the public CA at `config/example-ca.pem`, set `ca_bundle = "example-ca.pem"` for your
host. The path is resolved relative to the inventory file.

```bash
test -e config/hosts.toml || cp config/hosts.example.toml config/hosts.toml
chmod 600 config/hosts.toml
# Set hostname and, if needed, ca_bundle in config/hosts.toml.
winrm-connect --inventory config/hosts.toml test windows-server
winrm-connect --inventory config/hosts.toml exec windows-server '$PSVersionTable.PSVersion.ToString()'
```

The `test` command is a connection probe: it verifies HTTPS, Kerberos,
endpoint access for the probe, PowerShell execution, and a runspace close
acknowledgment. Permissions for specific read-only queries still depend on
the endpoint and the resources queried. See the [connector reference](connector.md)
for authorized operations and results. Use `kdestroy` when finished if you
used a dedicated ticket cache.

### Troubleshoot a failed connection

| Symptom | Check first |
| --- | --- |
| `kinit: KDC reply did not match expectations` | Confirm the account and exact realm spelling. An AD realm commonly uses the uppercase DNS domain. |
| `dns_error` | Resolve the inventory FQDN from Linux; substituting an IP will not preserve the Kerberos and certificate identity. |
| `certificate_error` | Check the CA bundle, certificate chain, DNS SAN, expiry, and listener certificate. |
| `authentication_error` | Check the ticket cache, the host-based `kvno` result, SPN ownership, clock sync, and whether Kerberos is enabled. |
| `authorization_error` | Check both the WinRM/PowerShell endpoint ACL and permission to read the requested Windows resources. |
| `connection_error` | Check the WinRM service, listener, firewall, network route, port, and endpoint name. |
| `timeout` or `remote_state_unknown` | Read `metadata.phase` and `metadata.cause`; check the server before repeating the command. |

The client reports HTTP 401 as an authentication failure. Some deployments
use that response for authorization denials as well; check server-side
events to distinguish them.

## Windows administrator reference

Use these read-only checks through an authorized PowerShell endpoint or from
a local administrator console when a check requires local access:

```powershell
$PSVersionTable.PSVersion
Get-Service -Name WinRM
winrm enumerate winrm/config/listener
winrm get winrm/config/service
winrm get winrm/config/service/auth
Get-PSSessionConfiguration | Select-Object Name, Permission
Get-NetConnectionProfile
Get-NetFirewallPortFilter | Where-Object LocalPort -in '5985','5986' |
    Get-NetFirewallRule | Select-Object Name, Enabled, Profile, Direction, Action
Get-ChildItem Cert:\LocalMachine\My |
    Select-Object Subject, DnsNameList, EnhancedKeyUsageList, NotAfter, Thumbprint, HasPrivateKey
setspn -Q HTTP/windows-server.example.test
setspn -Q HOST/windows-server.example.test
w32tm /query /status
```

Look for an enabled HTTPS listener on the configured port (normally `5986`)
with `URLPrefix = wsman` and the expected certificate thumbprint. Confirm
Kerberos is enabled and `AllowUnencrypted` is `false`. Check effective
firewall policy, including Group Policy and source-address filters, with
`Get-NetFirewallAddressFilter`.

Active Directory can map an HTTP request to a `HOST` SPN, so the absence
of an explicit HTTP entry does not alone prove the service is missing.
Keep DNS, the SPN, and the certificate aligned. Ask the AD administrator
to investigate a conflicting owner, such as an IIS service account, before
changing any SPNs or using a DNS alias.

### Set up a listener in an authorized lab

This example is for an authorized lab member server. In production, use the
existing approved configuration. If a listener, endpoint, firewall rule, or
SPN needs to change, follow the [approval and verification rules](../SECURITY.md#production-operations-and-development-tests).
Review existing listeners, effective firewall policy, and Group Policy
before making changes.

1. Obtain a valid certificate from the lab PKI. It needs the server FQDN
   in its DNS SAN, a trusted chain, the Server Authentication EKU
   (`1.3.6.1.5.5.7.3.1`), and its private key in `Cert:\LocalMachine\My`.
   Copy only the public CA certificate to Linux.
2. If an HTTPS listener is missing, limit its firewall exposure to the
   management source before creating it with the verified thumbprint.
3. Use a registered, enabled PowerShell endpoint and grant `Execute` to
   the lab group that needs access. On a server with a GUI, an administrator
   can review the ACL via `Set-PSSessionConfiguration -Name Microsoft.PowerShell -ShowSecurityDescriptorUI`.
   On Server Core, use the administrator-approved session configuration.
   Endpoint changes can restart WinRM; plan them separately. If you change
   group membership, obtain a new ticket before testing.

This example uses documentation IP `192.0.2.10`. Replace it with the actual
management source address and replace the certificate thumbprint. The
listener's `Address='*'` binds interfaces; the firewall restricts clients.
Check for existing firewall rules that grant broader access.

```powershell
$fqdn = 'windows-lab.example.test'
$thumbprint = '<VERIFIED-THUMBPRINT>'
$adminSource = '192.0.2.10'

New-NetFirewallRule -Name 'WinRM-HTTPS-Lab' -DisplayName 'WinRM HTTPS (lab)' `
    -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5986 `
    -RemoteAddress $adminSource -Profile Domain

# Start WinRM only if it is stopped and the change has been approved.
# Start-Service -Name WinRM

New-WSManInstance -ResourceURI 'winrm/config/Listener' `
    -SelectorSet @{ Transport = 'HTTPS'; Address = '*' } `
    -ValueSet @{ Hostname = $fqdn; CertificateThumbprint = $thumbprint }
```

Recheck TLS and endpoint access afterwards. Leave the firewall and TLS
verification enabled. The connector needs neither an HTTP listener nor
`TrustedHosts`. A restricted or JEA endpoint may reject scripts, including
the literal probe. Use an authorized endpoint and report its restrictions if
they prevent the requested check.

## References

- [Microsoft: WinRM installation and configuration](https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management)
- [Microsoft: Configure WinRM for HTTPS](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/configure-winrm-for-https)
- [Microsoft: PowerShell remoting security](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/winrm-security)
- [Microsoft: HTTP SPNs and the 0x80090322 error](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)
- [Microsoft: JEA overview](https://learn.microsoft.com/en-us/powershell/scripting/learn/remoting/jea/overview)
- [MIT Kerberos: krb5.conf](https://web.mit.edu/kerberos/krb5-latest/doc/admin/conf_files/krb5_conf.html)
- [pypsrp v0.9.1](https://github.com/jborean93/pypsrp/tree/v0.9.1)
