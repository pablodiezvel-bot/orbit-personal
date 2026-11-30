# orbit.

Cada instalación usa su propio Worker, su base de datos D1 y su clave de SerpApi. Cloudflare solicita los secretos durante el despliegue y ejecuta la migración que crea las tablas.

El código de todas las instalaciones se mantiene en `worker.js`. Comparte la página de instalación de GitHub Pages y guarda tu dirección personal de Cloudflare para tu propio uso. Las peticiones a un Worker se contabilizan en la cuenta que lo aloja. Las búsquedas usan la clave SerpApi configurada en ese Worker.

Si actualizas un Worker antiguo:

- Configura el secreto `PASSWORD` con una clave nueva (ver [Acceso y usuarios](#acceso-y-usuarios)).
- Comprueba que `ORBIT_DB` apunta a tu propia base con la migración aplicada.
- Crea la tabla `usuarios` si no existe (ver más abajo).
- La tabla `busquedas` ya no se usa. Puedes eliminarla con `DROP TABLE IF EXISTS busquedas;`.

## Publicar la página de instalación

1. Crea un repositorio público en GitHub. Coloca el **contenido** de esta carpeta en la raíz del repositorio. Incluye los archivos ocultos `.dev.vars.example` y `.gitignore`. Mantén vacíos los valores del archivo de ejemplo.
2. En el repositorio abre **Settings → Pages**, selecciona **Deploy from a branch**, la rama donde subiste los archivos y la carpeta **/docs**. Guarda.
3. Abre la dirección de GitHub Pages que muestra GitHub y compártela. En el dominio predeterminado de GitHub Pages el botón «Crear mi Orbit» enlaza automáticamente con la plantilla de ese repositorio.

Quien pulse el botón completará el despliegue en su propia cuenta. Para ver las sugerencias y los accesos de una instalación, su administrador puede abrir la base D1 vinculada como `ORBIT_DB` y consultar las tablas `sugerencias` y `usuarios`.

## Acceso y usuarios

Orbit no guarda ni envía las búsquedas de nadie. Para controlar quién usa tu instalación, cada persona entra con su propia clave.

- `PASSWORD` es la clave de administrador (usuario `admin`). No la compartas.
- `USERS` es un secreto con un JSON de nombre → clave. Los nombres solo pueden llevar letras, números o guiones (sin puntos):

```json
{"ana":"clave-larga-de-ana","luis":"otra-clave-de-luis"}
```

Configúralo en **Worker → Settings → Variables and Secrets** o con `npx wrangler secret put USERS`.

Cada inicio de sesión se registra en la tabla `usuarios` (nombre, fecha del último acceso y número de accesos). No se guardan IPs ni búsquedas. Si no existe, créala una sola vez en **D1 → Console**:

```sql
CREATE TABLE IF NOT EXISTS usuarios (
  nombre TEXT PRIMARY KEY,
  ultima_vez TEXT,
  accesos INTEGER DEFAULT 0
);
```

Consultas útiles:

```sql
SELECT nombre, accesos, ultima_vez FROM usuarios ORDER BY ultima_vez DESC;
SELECT COUNT(*) FROM usuarios WHERE ultima_vez > datetime('now', '-30 days');
```

Para bloquear a una persona, elimina su entrada del secreto `USERS`: su sesión deja de ser válida de inmediato y las demás no se ven afectadas. Para dar acceso a alguien, añade una entrada con una clave larga y única. Las sesiones duran 30 días. Si dos personas comparten clave, aparecerán como un único usuario.

Avisa a quienes usen tu instalación de que cuentas sus accesos.

## Buzón del creador

La plantilla incluye el destino `https://orbit.alvarodv33.workers.dev`. Publica el Worker actualizado en esa dirección con una base D1 vinculada como `ORBIT_DB`. La tabla `buzon_orbit` se crea al aplicar las migraciones o al recibir el primer mensaje. Puedes leerla en **D1 → Tables → buzon_orbit**.

Las instalaciones envían al buzón únicamente las sugerencias, y solo cuando la persona pulsa **Enviar sugerencia**. El buzón recibe el texto y el tipo de entrada y guarda la fecha de recepción. Las búsquedas, los enlaces visitados y el historial nunca se envían: el buzón rechaza cualquier entrada que no sea una sugerencia. Si una instalación antigua sigue ejecutando una versión anterior, actualízala para que deje de intentar enviar búsquedas.

El buzón central es público para escritura y admite hasta 120 entradas por minuto en total. Las entradas pueden proceder de cualquier remitente. La lectura requiere acceso a la base D1 del creador. La recepción consume cuota del creador y la búsqueda utiliza la clave SerpApi de cada instalación.

## Orbit Shield

Se activa por defecto. En `/settings`, dentro de **Privacy and sign-ins**, puedes apagar **Orbit Shield** y recargar la página si falla un reproductor. El contador muestra las solicitudes bloqueadas que el navegador ha podido observar en esa pestaña. Los espacios ocultos por CSS se filtran también cuando aparecen después de cargar la página.

Las reglas locales funcionan desde la primera solicitud. El Worker carga en segundo plano los dominios de [AdAway](https://github.com/AdAway/adaway.github.io/) (Kicelo, Dominik Schuermann y colaboradores, [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)) y comprueba la lista al volver a recibir tráfico tras 24 horas. En vídeo HLS, Shield puede omitir intersticiales externos identificados cuyo recurso pertenece a un dominio publicitario. Los patrocinios grabados y los anuncios mezclados en los segmentos del vídeo pueden seguir apareciendo.
