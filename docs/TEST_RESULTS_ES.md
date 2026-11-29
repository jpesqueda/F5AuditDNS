## Validación SSH de Netmiko en Windows — v0.6.1 (datos ficticios)

- 194 pruebas pytest aprobadas localmente (181 anteriores + 7 Paramiko + 6 Netmiko). Conexiones SSH simuladas, sin ejecutar nada en BIG-IP.
- Comprobada detección de Bash/TMSH, `--ssh-shell`, validación estricta de claves SSH por defecto y bypass explícito con `--insecure-ssh`, contraseña oculta y desconexión.
- Pendiente validación real de TMOS y publicación separada en PyPI.

# F5AuditDNS v0.5.4 — Resumen de pruebas

- **145 pruebas de pytest aprobadas localmente**, incluidas las 136 de la v0.5.3.
- Prueba visual de Chromium sin interfaz: simulación de 295 Wide IPs, paginación de 25 servicios, búsqueda, selector Focused/Overview, dependencias compartidas y grupos paginados. Sin errores JavaScript.
- Sintaxis JavaScript verificada con Node.js; wheel y sdist compilados.
- Matriz GitHub Actions Windows y Linux (Python 3.9 y 3.12): pendiente al preparar el paquete.
- El código no realiza operaciones de escritura en BIG-IP ni utiliza datos de producción en los tests.

### v0.6.0

164 pruebas locales aprobadas (145 anteriores + 19 nuevas). Se validó la reconstrucción por bloques TMSH, el TXT de cambios controlados y el bloqueo de pools con dependencias. La captura SSH se simuló con mocks: **no se ha validado contra un BIG-IP real** ni se ha probado recuperación real en TMOS.

- Procedimiento compacto por IPs: pruebas sintéticas con 50 IPs y 15 miembros; solo referencias NOT RUN, sin autorizaciones inferidas.

- 181 pruebas aprobadas localmente, incluidas las validaciones de referencias GTM Topology e iRules.
