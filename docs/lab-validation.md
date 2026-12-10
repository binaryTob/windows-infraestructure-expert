# Development tests and lab validation

Use this guide when testing or changing the connector. Keep unit tests
offline. Live development tests, connector experiments, and disruptive or
destructive validation require explicit opt-in and an authorized,
non-production lab. Start with a lab member server running Windows
PowerShell 5.1 and keep live test results private.

For authorized production operations, use the [connector reference](connector.md#investigate-an-authorized-system).
The `winrm-connect test` connection probe can be used on an authorized
production endpoint. The opt-in suite described here must stay in the lab.

## Local checks for contributors

From an activated Linux virtual environment with the
[Kerberos headers and toolchain](winrm-setup.md#install-on-linux):

```bash
python -m pip install pip==26.3.1
python -m pip install -c constraints-linux.txt --build-constraint constraints-linux.txt '.[test]'
python -m pip check
python -m pytest -q tests/unit
python -m pip install ruff==0.17.6
python -m ruff check --select E4,E7,E9,F src tests
```

The unit suite does not connect to the network. It checks the process
supervisor, transport settings and retry behavior, and decodes synthetic PSRP
frames using the installed pypsrp 0.9.1. These checks do not establish
Windows compatibility.

## First lab connection

1. Confirm the target, authorized operator, and listener with the lab owner.
   Use a non-production server, preferably an isolated member server. Follow
   the [WinRM setup guide](winrm-setup.md#check-the-connection-from-linux) to verify DNS,
   `HTTP/<FQDN>` Kerberos tickets, and HTTPS certificate name and trust.
2. Create a separate private inventory, such as `config/hosts.lab.toml`, from
   `config/hosts.example.toml`. Replace the sample entries with authorized lab
   hosts; these examples use the alias `windows-lab`. With the lab ticket in
   the Linux cache, run `winrm-connect --inventory config/hosts.lab.toml test windows-lab`.
   Check `status: success`, the probe marker, `remote_state: completed`, and
   `cleanup_confirmed: true`.
3. Run the opt-in suite from the same Linux environment. Replace all example
   values below with locally confirmed lab values. Omit optional arguments for
   which there is no prepared fixture; the corresponding tests will skip.
   A skipped case is not evidence of acceptance.

```bash
python -m pytest -q tests/integration --winrm-lab \
  --winrm-inventory config/hosts.lab.toml --winrm-host windows-lab \
  --winrm-expected-identity 'EXAMPLE\operator' --winrm-expected-computer WINLAB \
  --winrm-untrusted-ca /path/to/unrelated-ca.pem \
  --winrm-wrong-name-host windows-lab-wrong-name \
  --winrm-denied-ccache FILE:/path/to/denied-identity-cache
```

- **Streams and identity:** The tests emit fixed markers, inspect structured
  information payloads, and compare Windows’ effective identity, computer
  name, platform and PowerShell edition/version to the expected lab values.
- **Timeout and cancellation:** The tests wait on an innocuous `Start-Sleep`
  pipeline, using a short deadline, SIGINT, or SIGTERM across separate
  invocations. They require a remote `entered-pipeline` marker, no final wait
  marker, `remote_state_unknown` with the matching cause, and a Delete
  acknowledgment followed by a fresh successful probe. If the marker is
  missing or cleanup times out, record that result; it does not prove a
  running pipeline was interrupted.
- **TLS negative cases:** Supply a valid CA PEM unrelated to the trusted
  listener. For the name-mismatch case, add an authorized lab DNS alias
  resolving to that same listener on the same port, with a name the actual
  certificate does not cover. This test keeps the authorized host’s CA and
  changes only the FQDN. Verify the endpoint is the same before running it.
- **Authorization:** Prepare a separate, already authenticated Kerberos
  cache for a lab identity denied access to the selected endpoint. The test
  checks for a valid ticket and expects `authorization_error` before
  dispatch. Some deployments mask authorization denial as HTTP 401, which
  the client reports as `authentication_error`. Confirm the distinction on
  Windows rather than treating a generic authentication failure as a pass.

## What to observe on Windows

Coordinate these checks with a lab observer who has read access to shell
inventory and relevant events. Record baseline, in-flight and after-run
observations. On the lab server, `winrm enumerate shell` can help identify
shells by owner and time. Correlate a test’s UTC interval and identity with
available events in `Microsoft-Windows-WinRM/Operational` and
`Microsoft-Windows-PowerShell/Operational`; the CLI request ID is local.

| Case | Server-side evidence |
| --- | --- |
| Successful probe and script | The expected identity opens the intended endpoint, and the specific shell disappears on close. |
| Timeout, SIGINT, SIGTERM | The wait pipeline was active, terminates after the interruption, and its shell disappears. Confirm no orphaned shell or pipeline for the test; a fresh client probe only proves new connections still work. |
| TLS rejection | The same lab listener presented the expected certificate; no shell was created for the negative attempt. Distinguish CA rejection from name mismatch in the TLS preflight. |
| Denied identity | Kerberos identified the expected test account and the endpoint denied it. No pipeline was dispatched. |

Record Windows version/build, PowerShell/PSRP versions if observed, endpoint,
Linux/Python and library versions, and pass/fail/skip for each check. Keep
identities, ticket output, inventory, and raw event records private. If
server-side evidence is missing, record which outcomes are unconfirmed.
