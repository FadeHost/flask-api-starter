# L9 Scanner API — inspecciones remotas

Se añadió `api/inspections.py` y endpoints en `api/app.py`:
- `POST /api/staff/inspections` crea un código de un solo uso para la licencia Staff autenticada.
- `POST /api/inspections/redeem` canjea el código con consentimiento explícito.
- `POST /api/inspections/<id>/events` recibe eventos secuenciados del portable.
- `GET /api/staff/inspections` lista únicamente expedientes de la licencia autenticada.
- `GET /api/owner/inspections` lista expedientes globales para Owner.
- `GET /api/inspections/<id>/events` permite consultar eventos a Owner o al Staff propietario.

Los códigos vencen en 15 minutos; la sesión remota en 4 horas. La base de datos se guarda en el DATA_DIR ya usado por el backend. Se filtran los campos de los eventos para evitar guardar rutas, inventarios y hashes.

La prueba de integración HTTP no pudo ejecutarse en el entorno de edición porque Flask no está instalado. Instala `requirements.txt` y ejecuta los tests antes de desplegar.


## Eventos de clasificación

La API admite eventos `finding` (amarillo/rojo, con ruta y descripción acotadas) y `findings_summary` (conteos verde/amarillo/rojo). El servidor filtra los campos permitidos antes de persistirlos.
