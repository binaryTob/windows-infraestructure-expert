# Playbook: Rotación doble de `krbtgt`

Para invalidar Golden Tickets forjadas con un hash de `krbtgt` robado (o con
deshabilitar la última rotación), se requiere **dos resets consecutivos del
password de la cuenta `krbtgt`**, con una separación mínima mayor al lifetime
máximo de tickets (10-12 h es un criterio aceptado) y con el reinicio de los DCs
*entre* ambos si coincide.

## Reglas

1. Ejecutar contra el DC con **rol PDC Emulator** (dueño de los FSMO — verificar
   con `netdom query fsmo`).
2. **Nunca más de 2 resets en una ventana de 24 h** (la disponibilidad del KDC
   depende de que la replicación capture el estado).
3. Password generado en memoria, usado y descartado: nunca guardar en disco.
4. Verificar replicación a los demás DCs tras cada reset y que Kerberos siga vivo.

## Procedimiento

```powershell
# 1. Confirmar el PDC
netdom query fsmo

# 2. Reset #1 (en el PDC, como admin del dominio)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 64
$rng.GetBytes($bytes)
$secure = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword $secure -Server localhost
$bytes.Clear(); $secure = $null

# 3. Verificar replicación en CADA DC
Get-ADUser -Identity krbtgt -Properties pwdLastSet |
  Select-Object sAMAccountName,
    @{ n = "pwd"; e = { [DateTime]::FromFileTime($_.pwdLastSet) } }
# El timestamp debe coincidir en todos los DCs.

# 4. Verificar que la autenticación viva sigue funcionando
Get-ADUser -Filter { sAMAccountName -eq "cuenta_existente" } | Out-Null

# 5. Reset #2 (idéntico) tras >= 10-12 h — idealmente después de un reinicio
#    planificado de los DCs. Repetir verificación de replicación + autenticación.
```

## Después

- Confirmar en los logs del DC (eventos de Kerberos) que no hay errores masivos de
  preautenticación tras cada reset.
- La clave de la era anterior queda invalidada: los tickets forjados con hash
  filtrado en el pasado dejan de ser aceptados.
