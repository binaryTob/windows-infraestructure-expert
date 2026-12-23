# Playbook: Higiene de cuentas, equipos y grupos en AD

Criterios conservadores para deshabilitar objetos sin uso y depurar grupos, con
reversibilidad garantizada. Los criterios de **doble y triple señal** existen
porque la señal ingenua (`lastLogon` solo) produce falsos positivos.

## Usuarios sin autenticación

`lastLogon` **no se replica**: cada DC guarda su propio valor. El criterio seguro
combina dos señales:

1. **`lastLogon` exacto**, consultado en **cada DC** por separado, y tomado el
   **máximo** de ambos.
2. **`lastLogonTimestamp`** (replicado, latencia de hasta ~14 días por diseño):
   una sola consulta alcanza.

```powershell
# Por DC: exact lastLogon por lotes (evita timeouts en dominios grandes)
$users = Get-ADUser -Filter { Enabled -eq $true } -Properties lastLogon
foreach ($u in $users) {
  "{0}|{1}" -f $u.SamAccountName, [DateTime]::FromFileTime($u.lastLogon).ToString("yyyy-MM-dd")
}
```

**Regla de deshabilitación:** solo si el máximo de las señales muestra que el
último uso fue anterior al corte elegido (p. ej. 90 días o una fecha fija).
**Excepciones que deben salvarse del barrido:** cuentas que las *aplicaciones*
autentican sin login interactivo (escáneres, auditoría automática, jobs, servicios
de tercero). El `lastLogonTimestamp` reciente las salva del criterio doble.

```powershell
Disable-ADAccount -Identity <sam>   # reversible: Enable-ADAccount <sam>
```

## Equipos

Tres señales por equipo:

1. `lastLogon` exacto en cada DC (máximo),
2. `lastLogonTimestamp` replicado,
3. **`pwdLastSet`** (la contraseña de la cuenta de máquina se renueva ~30 días
   desde que el equipo entra a la red).

Deshabilitar solo si **las tres** señales son anteriores al corte. No tocar DCs,
file servers, servidores de impresión ni servidores de aplicación aunque estén
stale: primero confirmar con el dueño.

## Cuentas muertas históricas

Residuos de IIS 6 / SQL Server 2000 / Terminal Services / NetShow tienen firma
conocida: nombres `IUSR_*`, `IWAM_*`, `TsInternetUser`, `NetShowServices`,
`SQLAgentCmdExec`. Fundamento citable de la documentación de Microsoft para cada
uno (instalados por IIS 5.1/6, SQL, RDP-TS). Deshabilitarlas es seguro salvo que
la versión del software siga en uso.

## Grupos

- Enumerar vacíos y grupos con **solo miembros deshabilitados**: los vacíos son
  candidatos a eliminar **con export previo** (JSON con miembros, scope, descripción);
  los built-in vacíos son **normales, no tocar**.
- Los `*CNF:*` en el nombre son **conflictos de replicación** (`\0ACNF:`): basura
  eliminable tras export.
- Al eliminar un grupo, revisar si estaba anidado en otros o tenía GPO de
  seguridad filtrada (ACEs sobre el objeto GPO).

## Auditoría de privilegiados (mínimo viable)

| Grupo | Qué mirar |
|---|---|
| Admins. del dominio | quien no administre el dominio a diario, fuera (usar roles por infraestructura con admin local, no DA) |
| Administradores de esquema / administración de empresas | solo el built-in Administrator |
| adminCount=1 con pwd nunca caduca | revisar caso por caso |

Puntos de atención habituales: built-in `Administrator` con contraseña de años,
cuentas de desarrollo con DA, cuentas de servicio humanas heredadas.
