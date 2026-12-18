# Runbook de Recuperación ante Desastres — Plantilla (nombres ficticios .test)

> **Documento operativo de recuperación.** Cubre los dos Domain Controllers de producción
> (ServerAD3 y ServerAD1) y el servidor de backups (backupserver1).
> Última revisión: 2026-12-18. Mantener actualizado ante cualquier cambio de infraestructura.
>
> **Regla de oro:** en un desastre, ejecutar solo lo que este runbook indica, en el orden indicado,
> y verificar cada paso antes de continuar. Nunca improvisar sobre Active Directory en producción.

---

## 1. Objetivo y alcance

Este runbook permite recuperar la infraestructura de identidad del dominio **Example.test**
frente a: pérdida de un DC, corrupción lógica de Active Directory, ransomware con
repicado al bosque, borrado masivo de objetos, y fallas de SYSVOL/DHCP/DNS.

**Cubre:** Active Directory (NTDS.dit), SYSVOL/GPOs, DNS AD-integrado, DHCP,
configuración del sistema de los DCs (System State), y la cadena de backups que
los protege (UrBackup sobre backupserver1).

**No cubre:** servidores miembros de dominio (cada uno con su propio tratamiento),
el servidor de backups como máquina (ver §11), ni la replicación hacia el host
RAFAM provincial.

---

## 2. Arquitectura de referencia

### 2.1 Domain Controllers

| | **ServerAD3** | **ServerAD1** |
|---|---|---|
| FQDN | `ServerAD3.Example.test` | `ServerAD1.Example.test` |
| IP | 192.0.2.11 | 192.0.2.12 |
| SO | Windows Server 2019 Standard | Windows Server 2019 Datacenter |
| Hardware | **Físico** (RAID SAS (genérico), 998 GB) | **VM KVM/VirtIO** (disco 99 GB) |
| Roles | AD DS, DNS, DHCP (running), File/SYSVOL, DFS-N, FSRM (sin config) | AD DS, DNS, DHCP (running), File/SYSVOL, Windows-Server-Backup |
| FSMO | — | **Todos** (PDC, RID, Infrastructure, Schema, Domain Naming) |
| Fuente horaria | — | PDC = time source del dominio |
| UrBackup client id | 1536 (`Serverad3`) | 1537 (`ServerAD1`) |
| Tarea System State | `DR-SysStateBackup` **20:00** (keep 7 locales) | `DR-SysStateBackup` **21:00** (keep 1 local) |

- Dominio/Forest: `Example.test`, nivel funcional **2008R2** (domain y forest).
- Tombstone lifetime: **180 días** (default, atributo no personalizado).
- **AD Recycle Bin: habilitado 2026-12-18** (ver §6.1).
- No hay AD CS en el dominio; no hay datos de archivo en los DCs (solo SYSVOL).
- DNS: todas las zonas reales son **AD-integradas** (viajan con la AD DB). Solo las
  tres zonas default (`0.in-addr.arpa`, `127.`, `255.`) son de archivo.

### 2.2 Cadena de backups

```
[wbadmin System State]           [UrBackup file backup]
  AD3 20:00 / AD1 21:00     →      ventana 22:00–05:30
  C:\WindowsImageBackup            SYSVOL + DHCP + WindowsImageBackup
  (staging local)                  ↓
                            backupserver1 (192.0.2.27)
                            /copias/datos/Serverad3|ServerAD1/
                            capacidad total · verificar espacio libre mensualmente
```

- Servidor UrBackup: **backupserver1** 192.0.2.27, web UI `http://192.0.2.27:55414`.
  Server **2.4.13**. Regla operativa: **la versión de cliente NUNCA debe superar la del
  server** (2.4.11 instalado en ambos DCs por esta razón; un 2.5.x sobre server 2.4.x
  no respalda y falla sin errores claros).
- Retención del server (defaults por cliente): **2–5 fulls de archivos**,
  2–10 incrementales → ~5 días de puntos de restauración por cliente.
  Los sets antiguos viven en `/copias/datos/<cliente>/<fecha>-<hora>/`.
- Staging local: AD3 conserva 7 versiones (~14 GB c/u, 864 GB libres);
  AD1 conserva **1** (disco de 99 GB, ~45 libres) — el histórico de AD1 vive solo
  en backupserver1.
- Autenticación de acceso: WinRM HTTPS + Kerberos (conector del repo, alias
  `windows-lab` = ServerAD3, `serverad1` = ServerAD1) y SSH a backupserver1.
  CA del listener: `Example.test-WIN-FOREST-CA` (self-signed root, vence 2036-01-16).

### 2.3 Evidencia verificada (2026-12-17/18)

| Set en backupserver1 | Contenido | Tamaño |
|---|---|---|
| `/copias/datos/ServerAD1/261217-2203/` | SYSVOL + DHCP + WindowsImageBackup (SS 12/18 00:00 UTC) | 16.3 GB |
| `/copias/datos/Serverad3/261218-0924/` | SYSVOL + DHCP + **2 versiones** de SS (12/17 14:21 y 23:00) | 30.2 GB |
| `/copias/datos/Serverad3/261217-1027/` | SYSVOL + DHCP (primer full) | 48 MB |

---

## 3. Datos críticos y dónde viven

| Dato | Ubicación | Viaja en |
|---|---|---|
| **NTDS.dit** (base AD: usuarios, grupos, equipos, DNS AD-int.) | `C:\Windows\NTDS\ntds.dit` | System State (VSS, consistente) |
| SYSVOL / GPOs / scripts | `C:\Windows\SYSVOL\sysvol` | System State + file backup |
| DHCP | `C:\Windows\System32\dhcp\backup\` (auto-backup cada 60 min por defecto) | file backup + System State |
| Registro, boot, EFI, COM+ | sistema | System State |
| Config de shares/SMB | registro (LanmanServer) | System State |
| FSRM | sin configuración (rol idle) | — |
| Certificados DC (Kerberos auth) | store de máquina, autoenroll desde `Example.test-WIN-FOREST-CA` | se re-enrollan solos tras rebuild |

---

## 4. Preparación previa (checklist de acceso)

Antes de cualquier recuperación, verificar:

- [ ] Ticket Kerberos válido desde Linux: `klist` (vence ~18:50 local; renovar con
      `kinit -F operator@EXAMPLE.TEST`).
- [ ] Conector: `winrm-connect test windows-lab` y `winrm-connect test serverad1`
      → ambos `status: success`.
- [ ] SSH a backupserver1 (clave del agente; ver §10.3).
- [ ] Web UI de UrBackup: `http://192.0.2.27:55414` con usuario con permisos
      `all` (usuario con permisos completos).
- [ ] **Password del DSRM** de cada DC — no está documentado acá por backup_admin;
      el operador a cargo debe conocerlo ANTES de necesitarlo. Verificarlo con
      una prueba anual (§7.4).
- [ ] Espacio en `/copias/datos` (≥ 100 GB libres para operar con margen).

---

## 5. Inventario de tareas instaladas (verificación de que "está andando")

Verificar semanalmente (o tras cambios):

| Check | Comando | Esperado |
|---|---|---|
| Servicio cliente | `winrm-connect exec <alias> 'Get-Service UrBackupClientBackend'` | Running |
| Tarea wbadmin | `schtasks /query /tn "DR-SysStateBackup" /v /fo LIST` | Última ejecución < 24 h, resultado 0 |
| Versión SS local | `wbadmin get versions -backupTarget:C:` | ≥ 1 versión < 24 h |
| Backup UrBackup del día | ver en web UI o en la BD del server (`lastbackup`) | dentro de ventana nocturna |
| Espacio staging | AD1: ≥ 15 GB libres; AD3: ≥ 30 GB libres | — |
| Espacio backupserver1 | `df -h /copias/datos` | ≥ 100 GB libres |

**Ubicación de logs:** DC: `C:\Program Files\UrBackup\debug.log`,
`C:\SysStateBackups\sysstate_task.log`; server: `/var/log/urbackup.log`.

---

## 6. Escenarios de recuperación

> Orden de lectura: §6.1 → §6.7 de menor a mayor gravedad. Los escenarios B, C, D
> comparten el paso previo "descargar el System State desde backupserver1" (§6.8).

### 6.1 Objeto(s) borrado(s) por error — Papelera de AD Recycle Bin

**Síntoma:** falta un usuario/grupo/OU (borrado puntual o masivo moderado).

1. Recuperar con PowerShell desde cualquier DC (requiere módulo AD):
   ```powershell
   # Listar objetos borrados
   Get-ADObject -Filter 'isDeleted -eq $true -and isRecycled -eq $false' `
     -IncludeDeletedObjects -Properties lastKnownParent, whenDeleted |
     Sort-Object whenDeleted -Descending | Select-Object -First 20 Name, whenDeleted

   # Restaurar uno (restaura con su lastKnownParent y sus links)
   Get-ADObject -Filter {samAccountName -eq "usuario_X"} -IncludeDeletedObjects |
     Restore-ADObject
   ```
2. Verificar: el objeto reaparece con sus atributos; forzar replicación
   (`repadmin /syncall /AdeP`) y revisar en el otro DC.
3. **Límites:** dentro del tombstone lifetime (180 días). Objetos "recycled"
   (ya pasaron a isRecycled) requieren restore autoritativo (§6.2, modo puntual).

### 6.2 Ransomware / corrupción lógica de AD — Restore autoritativo completo

**Síntoma:** la corrupción se replicó a ambos DCs (los DCs se replican entre sí:
lo corrupto está en los dos). Objetivo: volver AD a un punto anterior al ataque
y descartar los cambios posteriores.

> ⚠️ Este procedimiento descarta TODO el cambio de AD posterior a la versión
> elegida (usuarios creados, passwords cambiados, GPOs, etc. después del punto).
> Elegir la versión más nueva posible ANTES del ataque. Máximo alcance: 180 días.

**Paso 1 — Elegir la versión.** En backupserver1:
```bash
sqlite3 -readonly /var/urbackup/backup_server.db \
  "SELECT name,lastbackup FROM clients WHERE id IN (1536,1537);"
ls /copias/datos/Serverad3/   # sets disponibles <fecha>-<hora>
```
Cada set contiene las versiones de System State subidas (subdir
`WindowsImageBackup\<DC>\Backup <fecha> <hora>\`). Los IDs de versión de
wbadmin están en UTC (`wbadmin get versions` muestra ambos).

**Paso 2 — Bajar el System State al DC.** Desde la web UI de UrBackup:
`Backups → <cliente> → seleccionar el set con fecha correcta → File Restore →
marcar la carpeta WindowsImageBackup → Restore → destino original
(C:\WindowsImageBackup)`. Verificar que la estructura quedó completa:
`C:\WindowsImageBackup\<DC>\Backup ...\.vhdx` presentes y catálogo.

**Paso 3 — Boot en DSRM.** En el DC a restaurar (usar el que tenga la versión
más nueva; el OTRO DC se detiene y apaga — evita que re-replique lo corrupto):
```powershell
bcdedit /set {default} safeboot dsrepair
Restart-Computer -Force
```
Loguearse como `.\Administrator` con el password DSRM.

**Paso 4 — Recovery del System State (non-authoritative primero):**
```bat
wbadmin get versions -backupTarget:C:\WindowsImageBackup
wbadmin start systemstaterecovery -version:<MM/DD/AAAA-HH:MM> ^
  -backupTarget:C:\WindowsImageBackup -restoreSysvol -quiet
```
(`-restoreSysvol` deja SYSVOL listo para el paso autoritativo de §6.2-bis).
Al terminar, el sistema **NO** reinicia solo: continuar en DSRM.

**Paso 5 — Autoritativo de la base AD:**
```bat
ntdsutil
  activate instance NTDS
  authoritative restore
    restore subtree "DC=Example.test,DC=..."
    quit
  quit
```
Restore subtree del dominio entero revierte todo al punto de backup.
Para alcance parcial (solo una OU comprometida): `restore subtree "OU=...,DC=..."`.

**Paso 5-bis — SYSVOL autoritativo (DFSR):** en el mismo DC, aún en DSRM:
```powershell
# En ADSIEdit/PowerShell: marcar el DFSRSubscription de Domain System Volume
# msDFSR-Enabled=FALSE, luego:
dfsrdiag pollad
# revertir a msDFSR-Enabled=TRUE en el MISMO objeto y:
dfsrdiag pollad
```
(Doble pollad para que este DC sea el miembro autoritativo de SYSVOL y
replique su contenido al resto.)

**Paso 6 — Reboot normal + replicar:**
```bat
bcdedit /deletevalue {default} safeboot
shutdown -r -t 0
```
Después del boot: `repadmin /syncall /AdeP` y verificar que el otro DC
(al re-detallearlo y conectarlo) converge con la versión restaurada.

**Paso 7 — Verificación post-restore:** §7.1 completa. Además revisar los
`whenChanged` de objetos críticos y que no queden restos del ransomware
(los endpoints del DC: si el ransomware persiste en el SO, el System State
restaurado también lo trae — preferir DC reconstruido, §6.3, si hubo
compromiso de SO además de AD).

### 6.3 Un DC muerto / irrecuperable

**Caso A — muere ServerAD3** (no tiene FSMO):
1. Verificar que ServerAD1 está sano (§7.1). El dominio sigue funcionando.
2. Limpiar metadatos del DC muerto:
   ```powershell
   # En ServerAD1:
   ntdsutil "metadata cleanup" "remove selected server"   # o GUI ADUC
   ```
   (Active Directory Users and Computers → eliminar el objeto computer del DC
   también limpia DNS/replication links en 2008R2+.)
3. Rebuild: si es el físico, reinstalar SO con el mismo nombre/IP (físico) o
   crear VM nueva. **Opción preferida hoy: promover un DC NUEVO con otro nombre**
   y limpiar el viejo — evita restaurar sobre SO posiblemente comprometido.
4. Promover: `Install-ADDSDomainController -DomainName Example.test ...`
   (réplica: la AD data fluye de ServerAD1). Reinicializar el DHCP del DC nuevo
   (§6.5) y verificar autoenroll de cert Kerberos.
5. Reinstalar el cliente UrBackup 2.4.11 y re-aplicar la config (§6.7-attach).

**Caso B — muere ServerAD1** (tiene FSMO):
1. ServerAD3 sigue operando el dominio. Migrar los FSMO:
   ```powershell
   Move-ADDirectoryServerOperationMasterRole "ServerAD3" `
     -OperationMasterRole 0,1,2,3,4
   ```
   (si ServerAD1 no vuelve: agregar `-Force` para **seize**).
2. Metadata cleanup del DC muerto (igual que caso A).
3. Rebuild: ServerAD1 es VM → crear VM nueva con el mismo nombre o nuevo,
   promover como réplica, y (si corresponde) devolver roles o dejarlos en AD3.
4. Recordar: el PDC es fuente horaria — configurar NTP del nuevo PDC.

### 6.4 Ambos DCs perdidos (escenario extremo)

1. Rebuild ServerAD1 (VM, rápido): SO limpio → boot DSRM → restaurar el System
   State **más nuevo disponible** desde backupserver1 (procedimiento §6.2 pasos 2–6,
   con restore autoritativo completo del dominio).
2. Promover ServerAD3 como réplica desde el primero (SO limpio, no restaurar
   su System State sobre SO comprometido).
3. Verificación completa §7.1 y re-import de DHCP en el segundo (§6.5).

> En este escenario el RPO es la versión de System State disponible en
> backupserver1 (~últimas 24 h). Los cambios de AD de las últimas horas se pierden.

### 6.5 DHCP roto / servidor DHCP perdido

Los backups diarios incluyen `C:\Windows\System32\dhcp\backup\` (copia automática
del servicio). Para restaurar en el DC:
```bat
net stop dhcpserver
xcopy "\\ruta\del\backup\dhcp\backup" "C:\Windows\System32\dhcp\backup\" /E /Y
net start dhcpserver
```
O export/import explícito (preferible, incluye todo el config):
```bat
:: Export (DC origen):
netsh dhcp server export C:\Temp\dhcp.exp all
:: Import (DC destino):
netsh dhcp server import C:\Temp\dhcp.exp all
```
Si DHCP corre en ambos DCs (failover o split), **regenerar el failover** tras
un restore (MMC DHCP → configurar failover de nuevo).

### 6.6 SYSVOL / GPO dañado (sin tocar AD)

Si solo SYSVOL está dañado (o faltan GPOs):
1. Elegir el DC con SYSVOL sano (revisar DFSR: `dfsrmig /getglobalstate`,
   eventos DFSR 1206/4102/5008).
2. Restore de los archivos de GPO desde UrBackup (§6.8) a
   `C:\Windows\SYSVOL\sysvol\Example.test\Policies\`.
3. Si el daño se replicó: procedimiento autoritativo DFSR de §6.2 paso 5-bis
   (solo SYSVOL; la AD DB queda como está).

### 6.7 Restauración de archivos genérica desde UrBackup

Para cualquier archivo/carpeta de un DC (o de cualquier cliente):
1. Web UI → `Backups → <cliente>` → set por fecha.
2. `File Restore` → navegar el árbol → marcar → `Restore` a destino original
   o carpeta temporal.
3. **Attach de un DC reconstruido al server UrBackup:** instalar cliente 2.4.11,
   dejar que el server lo descubra, y re-configurar los paths por cliente
   (SYSVOL, DHCP, WindowsImageBackup + modo internet OFF). Si el cliente nuevo
   trae un client-id distinto, configurar los paths en la nueva entrada.

### 6.8 Descarga de una versión de System State desde backupserver1 (manual)

Alternativa por SSH si la web UI falla — los sets son archivo plano:
```bash
# Ver qué hay en el set:
ls "/copias/datos/Serverad3/<set>/WindowsImageBackup/Serverad3/"
# Copiar la versión elegida a un share accesible por el DC o usar la web UI.
# El DC necesita la carpeta con estructura: WindowsImageBackup\<nombreDC>\Backup <fecha> <hora>\
```
Si el DC puede mapear un share de backupserver1, copiar directo y luego apuntar
`wbadmin -backupTarget:<carpeta-que-contiene-WindowsImageBackup>`.

---

## 7. Verificación post-recuperación

### 7.1 Checklist de sanidad del dominio

```powershell
repadmin /replsummary                      # 0 errores, latencias normales
repadmin /showrepl * /csv                  # parsing por posición (ver notas)
dcdiag /v /e /q                            # sin errores críticos
Get-Service NTDS,DNS,DHCPServer,DFSR,kdc   # Running en cada DC
Get-ADDomain | fl Name,PDCEmulator,DomainMode
Get-ADForest | fl ForestMode,SchemaMaster
# Test de autenticación real:
Get-ADUser -Filter * -ResultSetSize 1      # consulta OK
nltest /sc_query:Example.test                    # secure channel OK
```

### 7.2 SYSVOL/DFSR
```powershell
dfsrmig /getglobalstate                    # "Start" / estado consistente
Get-WinEvent -LogName "DFS Replication" -MaxEvents 20 | ? Id -in 1206,4102,5008
# 0 instancias = sano
```

### 7.3 DNS y DHCP
```powershell
Resolve-DnsName ServerAD1.Example.test           # responde contra ambos DCs
Get-DnsServerZone | ft ZoneName,IsDsIntegrated
Get-DhcpServerv4Scope                      # scopes presentes tras restore
```

### 7.4 Prueba anual de DSRM (preventiva)

En una ventana de mantenimiento (una vez al año por DC):
1. `bcdedit /set {default} safeboot dsrepair` → reboot → login `.\Administrator`
   con el password DSRM → **si entra, el password es correcto** →
   `bcdedit /deletevalue {default} safeboot` → reboot.
2. Documentar quién lo verificó y cuándo. Si falla: reset DSRM
   (`ntdsutil "set dsrm password"` con cuenta admin) y re-probar.

---

## 8. Reglas y restricciones duras

1. **Tombstone 180 días:** una versión de System State más vieja que 180 días
   **no puede** usarse para restore autoritativo (AD la rechaza). Restaurar más
   viejo que eso = promover DC nuevo limpio y reconstruir, no restaurar.
2. **Versión de cliente UrBackup ≤ versión del server** (2.4.x sobre 2.4.13).
   Al actualizar el server a 2.5.x se puede subir los clientes.
3. **Modo internet OFF** en ambos DCs (la config de internet apuntaba a un IP
   público que ya no responde y exigía cifrado no habilitado en el server).
4. No editar `/var/urbackup/*.db` en backupserver1 mientras `urbackupsrv` corre.
5. Nunca restaurar un System State de DC sobre un SO que se sabe comprometido
   por ransomware: reconstruir y promover (el SO venía en el backup).
6. Toda restauración en AD: documentar versión elegida, hora, operador y resultado.

---

## 9. Troubleshooting conocido (síntoma → causa → acción)

| Síntoma | Causa | Acción |
|---|---|---|
| `Constructing of filelist failed: no backup dirs` | paths por cliente vacíos en el server | Configurar default_dirs del cliente en la UI |
| Cliente 2.5.x no respalda contra server 2.4.x | incompatibilidad de versiones | downgrade cliente a 2.4.11 (procedimiento usado 2026-12-17) |
| `wbadmin: ubicación no admitida` | target de system state no puede ser carpeta | usar `-backupTarget:C:` (volumen) + `AllowSSBToAnyVolume=1` |
| `wbadmin delete` no encuentra versiones | carrera: corre antes de que cierre el catálogo | `timeout /t 30` antes del delete (ya aplicado en ambos scripts) |
| wbadmin abre GUI y no hace nada | feature Windows-Server-Backup no instalado | `Install-WindowsFeature Windows-Server-Backup` |
| `VSS_E_INSUFFICIENT_STORAGE` | sin espacio para snapshot | liberar espacio; en DCs de este dominio no ocurre con ~40 GB libres |
| `Error while enumerating DC user groups: 234` en el debug.log del cliente | bug conocido del indexado en DCs | benigno; no bloquea backups (verificado 18/12) |
| Backup de UrBackup no arranca pese a cola vacía | job colgado o versión incompatible | revisar §6.2 de la cadena y versión cliente/server |
| Ventana nocturna no alcanza para todos los clientes | cola saturada | lanzar backup manual desde la UI o revisar clientes pesados (FTPIMAGENES etc.) |

---

## 10. Anexos

### 10.1 Puertos que deben estar abiertos

| Origen → Destino | Puerto | Uso |
|---|---|---|
| DCs → backupserver1 | TCP 55415 | transferencia file backup |
| backupserver1 → DCs | TCP 35623 | control del cliente (modo LAN) |
| Linux admin → backupserver1 | TCP 22 (SSH) | operación del server |
| Linux admin → DCs | TCP 5986 (WinRM HTTPS) | conector (Kerberos) |
| DCs ↔ DCs | RPC/AD | replicación, DFSR, ADWS |

### 10.2 Tareas programadas en los DCs

```
DR-SysStateBackup (SYSTEM, más alto)
  AD3: 20:00 → C:\Scripts\sysstate_daily.cmd
       wbadmin start systemstatebackup -backupTarget:C: -quiet
       timeout /t 30
       wbadmin delete systemstatebackup -backupTarget:C: -keepversions:7 -quiet
  AD1: 21:00 → ídem, keepversions:1
  Log: C:\SysStateBackups\sysstate_task.log
  Registro requerido: HKLM\SYSTEM\CurrentControlSet\Services\wbengine\
       SystemStateBackup\AllowSSBToAnyVolume = 1 (DWORD)
```

### 10.3 Accesos (sin secretos — los secretos viven en el sistema del operador)

| Destino | Cómo |
|---|---|
| ServerAD3 | `winrm-connect exec windows-lab '...'` (Kerberos HTTPS, cuenta `operator@EXAMPLE.TEST`) |
| ServerAD1 | `winrm-connect exec serverad1 '...'` |
| backupserver1 | `ssh root@192.0.2.27` (clave ED25519 del agente, fingerprint `<huella de la clave del operador>`) |
| Web UI UrBackup | `http://192.0.2.27:55414` |

### 10.4 Línea de tiempo de instalación (trazabilidad)

- 2026-12-17: diagnóstico de versión (2.5.32→2.4.11 en ServerAD3), modo internet
  off, cliente registrado (1536), primer full SYSVOL+DHCP, wbadmin + tarea en AD3,
  primer System State AD3 (14 GB), winrm HTTPS en ServerAD1, cliente UrBackup AD1
  (1537), primer System State AD1 (15.2 GB), corrección keepversions AD1.
- 2026-12-18: primer full completo de AD3 con WindowsImageBackup (30.2 GB),
  corrección cleanup AD3, habilitación AD Recycle Bin (ver §6.1), este runbook.

---

## 11. Mejoras pendientes (roadmap DR)

1. **Off-site del storage de backupserver1** (el punto único restante): copia
   sincronizada a NAS remoto o disco rotativo offline. Propuesta: rsync nocturno
   del directorio de sets de los DCs (30–60 GB) a un destino fuera del site.
2. **Retención de sets en backupserver1**: definir política (ej. mantener fulls de
   los DCs ≥ 30 días) — hoy el default del server es ~5 fulls.
3. **Upgrade del server UrBackup a 2.5.27+** cuando haya ventana (habilita
   clientes 2.5.x y destraba los otros dos clientes con problemas).
4. **Monitoreo**: alerta diaria de `lastbackup` > 24 h y de espacio en
   `/copias/datos` < 100 GB (zabbix ya existe como usuario del server).
5. **Prueba de restauración real** (restore de prueba de un archivo del System
   State a una carpeta temporal) — DR no está probado hasta que se restaure.
6. **Documentar el password DSRM en el gestor de secretos** de la organización
   (no en este documento).
