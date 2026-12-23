# Playbook: Endurecimiento LDAP en DCs (firma obligatoria + channel binding)

Procedimiento para exigir firma LDAP y channel binding en controladores de dominio
Windows Server, con prueba por fases y rollback de un comando. Destilado de un
despliegue real sobre Server 2019 con clientes: firewall LDAP (LDAPS), terminal de
acceso remoto, file servers y workstations.

> Ventana de cambio: sin reinicio. `LDAPServerIntegrity` y `LdapEnforceChannelBinding`
> se aplican en caliente. Los cambios son inmediatos y reversibles.

## Prerrequisitos

- [ ] LDAPS funcionando en ambos DCs (cert del CA con SAN `DNS:<fqdn-dc>`; ver
      `docs/winrm-setup.md` para el cert y el listener).
- [ ] Inventario de clientes LDAP por 389: fuentes típicas son appliances de
      seguridad (terminal/acceso remoto), NAS, escáneres y apps legadas.
- [ ] Telemetría activada en los dos DCs (ver abajo) y una ventana de observación
      (idealmente una noche completa con la carga real de trabajo).

## Fase 0 — Telemetría de diagnóstico

```powershell
# En cada DC: registrar eventos 1644 (binds sin firma) y 1535 (sin CBT)
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics" `
  -Name "15 Field Engineering" -Value 5 -Type DWord
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics" `
  -Name "16 LDAP Interface Events" -Value 2 -Type DWord
```

Leer con `Get-WinEvent -LogName "Directory Service"` filtrando Id 1644/1535.
Consultar el visor de eventos del DC para ver el registro detallado por cliente.

## Fase 1 — Firma obligatoria (piloto en UN DC)

```powershell
# Backup de las claves actuales (rollback inmediato)
reg export "HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  C:\Windows\Temp\ldap-pilot\ntds_parameters.reg /y

# Aplicar (sin reinicio)
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LDAPServerIntegrity" -Value 2 -Type DWord
```

Pruebas sintéticas (en el DC piloto):

```powershell
# 1) Simple bind EN CLARO (389 sin TLS): debe FALLAR
try {
  $de = New-Object System.DirectoryServices.DirectoryEntry(
    "LDAP://localhost:389/DC=Example,DC=test", "usuario", "ClaveIncorrecta!",
    [System.DirectoryServices.AuthenticationTypes]::None)
  $dummy = $de.Properties["distinguishedName"].Value
  Write-Host "ALERTA: el bind en claro fue aceptado"
} catch { Write-Host "OK: rechazado ($($_.Exception.GetBaseException().Message))" }

# 2) Bind Kerberos firmado: debe FUNCIONAR
Get-ADUser -Filter { sAMAccountName -eq "cuenta_existente" } | Out-Null

# 3) Simple bind sobre TLS (636): debe FUNCIONAR (mecanismo de appliances)
$de = New-Object System.DirectoryServices.DirectoryEntry(
  "LDAP://localhost:636/RootDSE", $null, $null,
  [System.DirectoryServices.AuthenticationTypes]::SecureSocketsLayer)
$de.Properties["defaultNamingContext"].Value
```

Soak 24 h: revisar 1644 en el DC piloto. Si un cliente binda en claro, migrarlo a
LDAPS (conexión 636) antes de continuar; si el appliance usa LDAP + TLS propio
(startTLS), probarlo también. Validar el flujo real del appliance (login VPN /
acceso de usuario) antes de pasar al segundo DC.

## Fase 2 — Channel binding en el DC piloto

```powershell
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LdapEnforceChannelBinding" -Value 2 -Type DWord
```

Repetir la prueba del cliente real (login VPN, bind del appliance). Eventos 1535
`NO_OBJECT` sobre dominios DNS externos son lookups benignos; los rechazos reales
aparecen como error de autenticación `0x80090346`.

## Fase 3 — Segundo DC (los mismos pasos) y cierre

Aplicar ambas claves al resto de DCs, repetir la validación y revertir la
telemetría de diagnóstico (valores 0/eliminados).

## Rollback

```powershell
# Restaurar backup
reg import C:\Windows\Temp\ldap-pilot\ntds_parameters.reg
# o manualmente:
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LDAPServerIntegrity" -Value 1 -Type DWord
Remove-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" `
  -Name "LdapEnforceChannelBinding" -ErrorAction SilentlyContinue
```

## Renovación de certificados de DC (LDAPS/WinRM)

Los autoenroll silenciosos fallan silenciosamente. Camino confiable:

```powershell
Get-Certificate -Template KerberosAuthentication -CertStoreLocation Cert:\LocalMachine\My
# Verificar SAN real exportando el PEM y leyéndolo con openssl:
#   openssl x509 -text -noout | grep -A1 "Subject Alternative Name"
```

El parser de extensiones de PowerShell devolvió campos vacíos en pruebas reales;
`openssl` es el árbitro confiable. Cambiar el certificado del listener WinRM 5986
sin matar la sesión remota: una tarea programada (SYSTEM, ONCE) que actualiza el
thumbprint en `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Listener\*+HTTPS`,
reinicia WinRM y se desregistra sola.
