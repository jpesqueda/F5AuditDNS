# F5AuditDNS — Guía de uso (Español)

**Versión de desarrollo:** `0.5.4` | **Python:** 3.9 o superior | **Plataformas:** Windows, Linux y macOS.

[Repositorio](https://github.com/jpesqueda/F5AuditDNS) · [English user guide](USER_GUIDE_EN.md)

F5AuditDNS es un auditor de F5 BIG-IP DNS/GSLB **de solo lectura**. Utiliza iControl REST para capturar un snapshot JSON de la configuración, analiza sus referencias sin conexión, cruza los destinos de GSLB con los RAW originales de F5Audit LTM y genera un Excel o CSV para revisión de cleanup. No altera el estado de los F5.

**Regla de seguridad:** ningún comando `tmsh` se ejecuta; todos los comandos de cambio en el reporte llevan `NOT RUN:`. Un `Verdict`, una IP en FreedIP o una celda amarilla **nunca** constituyen autorización para borrar. Todas las aprobaciones inician en `PENDING`.

## 1. Arquitectura y conceptos

```text
Wide IP → GSLB Pool → Pool Member → GSLB Server → GSLB Virtual Server
                                                  ↓
                                   Destination IP + Port + Route Domain
                                                  ↓
                                   RAW opcionales de uno o más F5 LTM
```

Un GSLB Virtual Server vive **dentro de un `gtm server`**; no es un objeto `ltm virtual`. El miembro de un pool GSLB referencia al VS GSLB, no a un nodo backend de LTM. Un VS puede estar referenciado por varios pools. Presencia en configuración, salud, referencias y tráfico efectivo son evidencias distintas.

## 2. Instalación

En PowerShell, dentro del proyecto:

```powershell
py -m pip install .
py -m f5auditdns --version
py -m f5auditdns --help
```

Para pruebas y desarrollo:

```powershell
py -m pip install -e ".[dev]"
py -m pytest -q
```

Dependencias: `requests` e `openpyxl`. `pytest` es opcional y se utiliza en desarrollo. Si instalas desde una rama local, no confundas la versión instalada con la publicada en PyPI.

## 3. Comandos y opciones

### Validar permisos REST

```powershell
f5auditdns validate -ho 192.0.2.20 -u auditor
f5auditdns validate -ho dns01.example.test -u auditor --insecure
```

`-ho` acepta IP de administración o FQDN. `-u` indica el usuario. La contraseña se solicita sin mostrarse, salvo que uses `-p` o la variable `F5AUDITDNS_PASSWORD`. La validación TLS está activa por defecto; `--insecure` se debe reservar para entornos autorizados con certificados no verificables.

### Recolectar el RAW DNS

```powershell
f5auditdns collect -ho dns01.example.test -u auditor
f5auditdns collect -ho 192.0.2.20 -u auditor -o .\dns_raw
f5auditdns collect -ho dns01.example.test -u auditor --scope core --no-stats -o .\dns_config
```

Sin `-o`, crea una carpeta única `f5auditDNS_raw_<hostname>_<YYYYMMDD_HHMM>`. `--scope core` limita los datasets a los objetos principales; `all` (predeterminado) incluye reglas, monitores, topología y auxiliares. `--no-stats` omite estados operativos/counters; **no** equivale a marcar los servicios offline. Los errores de API quedan documentados en `Collection Health`.

### Analizar el RAW sin conectarse al BIG-IP

```powershell
f5auditdns analyze --from-raw .\dns_raw -o .\DNS_Audit.xlsx

f5auditdns analyze `
  --from-raw ".\dns_raw" `
  --ltm-raw-dir ".\ltm_raws" `
  -o ".\DNS_LTM_Correlation.xlsx"
```

`--from-raw` lee el snapshot DNS, `--ltm-raw-dir` busca recursivamente RAW originales de F5Audit LTM y `-o` establece el Excel. Puedes repetir `--ltm-raw-dir` para varias carpetas o utilizar `--ltm-raw GSLB_SERVER=PATH` para una correspondencia explícita. `--format csv` crea archivos CSV individuales.

El flag **`--ltm-coverage-complete`** es una declaración del operador de que incluyó **todos los LTM relevantes**. No comprueba por sí mismo la cobertura, no significa que la VIP esté retirada y no aprueba cambios. La diferencia máxima entre timestamps es 48 horas por defecto (`--max-snapshot-gap-hours`).

### Buscar un solo Virtual Server y resaltarlo

```powershell
f5auditdns analyze `
  --from-raw ".\dns_raw" `
  --virtual-server "vs_app" `
  -o ".\VS_Resaltado.xlsx"
```

Para evitar colisiones entre GSLB Servers, usa el identificador completo:

```powershell
f5auditdns analyze --from-raw ".\dns_raw" `
  --virtual-server "/Common/GDL-F5:/Common/vs_app" `
  -o ".\VS_Especifico.xlsx"
```

`--vs` es un alias de `--virtual-server`. Para buscar cualquier objeto, pool, Wide IP, nombre o IP utiliza `--object` (alias `--search`). Ambos flags aceptan repeticiones.

### Buscar una lista desde TXT, CSV o Excel

```powershell
f5auditdns analyze `
  --from-raw ".\DNS_RAW" `
  --ltm-raw-dir ".\LTM_RAW" `
  --file ".\freed_ips.txt" `
  -o ".\F5DNS_Resaltado.xlsx"
```

`--file` acepta `.txt`, `.csv` y `.xlsx`, lee varias columnas y pestañas y admite varias apariciones del flag. Ignora encabezados comunes y deduplica criterios. Puedes mezclar nombres de Virtual Servers, nombres completos de objetos, IPs, e IP:puerto/Route Domain.

**Resultado:** conserva todas las hojas y datos; solo resalta **celdas de identidad/destino que coinciden** en amarillo. La nueva pestaña `Search Results` indica el criterio, hoja, fila, columnas, fuente y estado `FOUND`/`NOT FOUND`. Las coincidencias no se convierten en objetos eliminables ni modifican `Verdict` o `Approval Status`. Si no pasas criterios de búsqueda, no aparece esta hoja.

La coincidencia de `192.0.2.4` **no** identifica `192.0.2.42`. Una búsqueda por `192.0.2.42%3:8443` requiere el puerto y Route Domain indicados. Un nombre corto de VS puede coincidir con varios objetos: utiliza el nombre compuesto para acotar la búsqueda.

**Actualizado:** `--file` resalta amarillo y, si contiene IPs válidas, las incluye como **evidencia NO aprobada para simular cleanup**. `--search-only` conserva el uso de resaltado exclusivo. `--freed-ip-file` permite aportar más IPs. Los valores de VS/pool en la lista solo se resaltan.

### FreedIP y simulación de cleanup

```powershell
f5auditdns analyze `
  --from-raw ".\dns_raw" `
  --ltm-raw-dir ".\ltm_raws" `
  --file ".\freed_ips.txt" `
  -o ".\DNS_Cleanup_Resaltado.xlsx"
```

FreedIP admite TXT/CSV/XLSX y varias columnas de IP. Las marcas **no certifican la decomisión**; una IP sola se cataloga como `IP ONLY - REVIEW`. `Pool Impact` calcula un escenario de remoción hipotético; deja `Approval Status` en `PENDING`. Un pool vacío aún podría depender de Wide IPs, Last Resort Pools, iRules, DR, topología o descubrimiento automático.

## 4. Hojas del Excel

| Pestaña | Para qué sirve |
| --- | --- |
| Summary | Conteos, estados, calidad de captura y métricas |
| Wide IP Findings | Wide IPs, reglas, pools directos y Last Resort |
| GSLB Pool Findings | Pools, miembros, health, métodos y referencias |
| Pool Members | Cada miembro por pool; destino, LTM, referencias y checks |
| GSLB Servers | Servidores GSLB, Data Center, dependencias y VS |
| GSLB Virtual Servers | VS definidos, IP, puerto, Route Domain, monitor y LTM |
| Data Centers | Data Centers, GSLB Servers y dependencias |
| DNS Chains | Cadena Wide IP → Pool → Member → Server → VS |
| Cleanup Candidates | Candidatos conservadores sin aprobación |
| LTM Inventories | RAW LTM usados, timestamps, roles HA, cobertura |
| Manual Review | Inconsistencias y relaciones que requieren inspección |
| Auxiliary Inventory | Monitores, iRules, listeners, topology y prober pools |
| Collection Health | Resultado de cada consulta iControl REST |
| Reference Map | Grafo de relaciones en ambas direcciones y vacíos |
| Object Inventory | Todos los objetos recolectados, incluso sin cadena DNS |
| Pool Impact | Simulación de members marcados/restantes, sin ejecutar cambios |
| Cleanup Procedure | Procedimiento ordenado de checks/cambio/rollback como referencia |
| FreedIP (opcional) | Inventario de IPs decomisionadas como evidencia no aprobada |
| Search Results (opcional) | Coincidencias por celda y términos no encontrados |

Las primeras 13 hojas se conservan en su orden original. Sin lista FreedIP ni búsqueda hay 17 hojas. Con FreedIP hay 18, con búsqueda hay 18; con ambas hay 19.

## 5. Interpretar los hallazgos

- `IN USE`: hay dependencias o una VIP LTM sigue registrada; **no borrar**.
- `MANUAL REVIEW`: información conflictiva, no concluyente o dependencias posibles.
- `UNRELIABLE`: faltan datos de inventario, permisos o relación unívoca.
- `OFFLINE (decommission candidate)`: candidato bajo reglas conservadoras; no es un permiso de eliminación.
- `ORPHAN`: pool sin referencias directas tras comprobaciones estrictas; revisar iRules, fallback y DR.
- `UNKNOWN` es un estado reportado; `NOT OBSERVED` significa que falta un estado usable en el snapshot.
- `ADDRESS_PRESENT_DIFFERENT_NAME`: la IP y puerto están en LTM bajo otro nombre.
- `IP_PRESENT_DIFFERENT_PORT`: la IP existe, pero **no** se comprobó el mismo servicio.
- `NOT_FOUND_IN_SCANNED_LTMS`: no está en los inventarios revisados; no demuestra ausencia global.

Los contadores de `/stats` son acumulados: un valor sin incremento medido entre capturas no es prueba de falta de tráfico. Los contadores de HA Active/Standby no se suman automáticamente.

## 6. Seguridad y rollback

El programa realiza llamadas GET de lectura y un POST exclusivamente para obtener token de acceso, no ejecuta comandos `tmsh`. Los comandos de `Delete`, `Create`, `Modify`, precheck y postcheck se guardan como referencias **`NOT RUN:`**. Cuando falta configuración fiel de `tmsh list ... all-properties`, se muestra **`ROLLBACK INCOMPLETE`**; jamás reconstruir propiedades no observadas o inventar monitores, ratios, member order, dependencias o valores no predeterminados.

No publiques RAW reales, Excel de producción, tokens, credenciales ni nombres/IPs confidenciales en GitHub, PyPI, issues o capturas compartidas. Los ejemplos utilizan bloques IP documentales y nombres ficticios. No se puede garantizar compatibilidad exacta de todas las rutas REST/propiedades `tmsh` entre versiones TMOS sin pruebas de laboratorio.

## 7. Ejemplos y mantenimiento

Generar un Excel con fixtures ficticios, sin conectar ningún F5:

```powershell
f5auditdns analyze --from-raw .\examples\raw_cleanup_simulado `
  --ltm-raw-dir .\examples\ltm_raws_multi_simulado `
  --virtual-server vs_app --file .\examples\decommissioned_ips_SIMULATED.txt `
  -o .\DNS_Ejemplo_Resaltado.xlsx
```

Para compilar y validar el paquete:

```powershell
py -m pytest -q
py -m pip install --upgrade build twine
py -m build
py -m twine check dist/*
```

La publicación a TestPyPI y PyPI se realiza **solo después** de revisar el código, ejecutar las pruebas y validar el comportamiento contra TMOS reales. Consulta [Guía de publicación (ES)](PUBLISHING_GITHUB_ACTIONS_ES.md), [Reference Engine (ES)](REFERENCE_ENGINE_ES.md) y [English user guide](USER_GUIDE_EN.md).

## v0.5.3 — Visualizador de topología GSLB

Con `f5auditdns diagram --from-raw ".\DNS_RAW" --ltm-raw-dir ".\LTM_RAW" -o ".\GSLB_Topology"` obtienes el HTML interactivo y el grafo JSON sin conectarte al F5. Para practicar usa `--mock`. Consulta [DIAGRAM_GUIDE_ES.md](DIAGRAM_GUIDE_ES.md) para referencias entre particiones, validación de posibles huérfanos, salud operativa y D3.js v7 local.

### v0.5.4 Vista enfocada del mapa GSLB

El HTML abre en **Focused View** (un solo Wide IP), con 25 elementos por página en Service Explorer, búsqueda de dependencias, Overview plegado/paginado y **Show Dependencies** en el inspector. No requiere opciones adicionales del CLI ni repetir `collect`. El JSON conserva el inventario completo.

### Rollback TMSH y TXT de cambios (v0.6.0)

1. Captura la configuración original con lectura SSH: `f5auditdns backup-tmsh -ho dns01.example.test -u auditor --insecure-ssh -o .\DNS_TMSH_Backup`.
2. Completa el Excel con `--tmsh-backup-dir .\DNS_TMSH_Backup` durante `analyze`.
3. Selecciona únicamente los cambios aprobados en `Approved_Changes.txt`, como `APPROVED|MEMBER|a|/Common/pool_app|/Common/GDL-F5:/Common/vs_app|CHG-12345`.
4. Genera el plan TXT con `--approval-file .\Approved_Changes.txt --procedure-txt .\Cleanup_Procedure.txt`.

Los comandos `NOT RUN` son referencias que requieren validación de sintaxis, dependencias, equipo y respaldo. El estado `CAPTURED - VERIFY TMSH SYNTAX` no garantiza una recuperación exacta. El proyecto no borra ni modifica configuraciones. Los respaldos originales pueden contener credenciales; no subirlos a repositorios públicos.


### v0.6.0 — IPs a retirar: candidatos y procedimiento compacto (READ ONLY)

Envía un TXT/CSV/XLSX con **una IP por línea** (opcional `IP:puerto` o `IP%route_domain:puerto`).
La lista **no es aprobación**. F5AuditDNS correlaciona las IPs con GSLB Pool Members
y genera un manifiesto `PENDING` y un procedimiento compacto agrupado por pool:

```powershell
f5auditdns analyze `
  --from-raw ".\DNS_RAW" `
  --tmsh-backup-dir ".\DNS_TMSH_Backup" `
  --ip-file ".\IPs_To_Delete.txt" `
  --change-id "CHG-12345" `
  --candidates-txt ".\Cleanup_Candidates.txt" `
  --procedure-txt ".\Cleanup_Procedure_DRAFT.txt" `
  -o ".\Cleanup_Impact.xlsx"
```

Los archivos TXT son **no ejecutables**. `Cleanup_Candidates.txt` contiene
líneas `PENDING|MEMBER|tipo|pool|member|ticket` y `PENDING|POOL|tipo|pool||ticket`.
Tras verificar las coincidencias, dependencias y el cambio, guarda una **copia**
con solo las líneas autorizadas cambiadas explícitamente a `APPROVED`,
y vuelve a generar el procedimiento:

```powershell
f5auditdns analyze `
  --from-raw ".\DNS_RAW" `
  --tmsh-backup-dir ".\DNS_TMSH_Backup" `
  --ip-file ".\IPs_To_Delete.txt" `
  --approval-file ".\Cleanup_Approvals.txt" `
  --compact-procedure `
  --procedure-txt ".\Cleanup_Procedure_APPROVED.txt" `
  -o ".\Cleanup_Reviewed.xlsx"
```

El TXT agrupa miembros por pool (sin repetir prechecks extensos), calcula miembros
restantes y **solo propone borrar pools vacíos cuando hay aprobación separada,
respaldo TMSH y sin dependencias estáticas o dinámicas inciertas**. Las IPs sin
correspondencia quedan identificadas, y la falta de backup bloquea la propuesta.
La restauración se genera primero por pool completo (si se borró), o por miembros
para pools conservados, sin duplicar recreaciones. `NOT RUN` significa que ningún
comando se ejecuta. Es indispensable confirmar configuración, sincronización,
respuestas DNS y ventana autorizada en el BIG-IP real.

También puede usarse `--file .\IPs_To_Delete.txt` en lugar de `--ip-file`;
`--file` mantiene su función original de búsqueda y resaltado en Excel.

**Protección del último miembro:** no se permite vaciar un pool vinculado a un Wide IP/Last Resort o con referencias dinámicas inciertas, aunque sus IPs estén aprobadas. Se bloquea el grupo de eliminación hasta resolver las dependencias mediante un procedimiento aparte.


### Windows y SecureCRT — `backup-tmsh` mediante Netmiko

`backup-tmsh` usa **Netmiko** de forma predeterminada. No necesita `ssh.exe` ni depende de SecureCRT.
La contraseña se solicita de forma oculta o puede facilitarse mediante la variable `F5AUDITDNS_SSH_PASSWORD` (no escribirla como argumento).

```powershell
f5auditdns backup-tmsh -ho dns01.example.test -u auditor --insecure-ssh -o ".\DNS_TMSH_Backup"
```

**Advertencia:** `--insecure-ssh` desactiva por completo la validación de la identidad SSH del servidor; permite suplantación y posible exposición de contraseñas y configuración. Omitir el argumento exige claves de host confiables en el almacén SSH que utiliza Netmiko. SecureCRT tiene su propio almacén y Netmiko no lo importa automáticamente. `--ssh-port` cambia el puerto; `--ssh-backend openssh` conserva el modo anterior cuando `ssh.exe` esté disponible y siempre valida las claves del host.

```powershell
f5auditdns backup-tmsh -ho dns01.example.test -u auditor --ssh-port 22 -o ".\DNS_TMSH_Backup_Seguro"
```

Netmiko detecta Bash/TMSH automáticamente (o permite `--ssh-shell bash|tmsh`) y evita modificaciones de preferencias CLI. Opcionalmente se mantiene `--ssh-backend paramiko|openssh`. La captura es de **solo lectura**; todos los resultados `all-properties` pueden contener secretos y deben mantenerse en una carpeta local protegida. Verificar las entradas `FAILED`/`EMPTY OR UNRECOGNIZED` en `_tmsh_manifest.json` antes del cleanup.
