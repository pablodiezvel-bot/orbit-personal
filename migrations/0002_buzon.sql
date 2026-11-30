CREATE TABLE IF NOT EXISTS buzon_orbit (
  id INTEGER PRIMARY KEY,
  fecha_utc TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  tipo TEXT NOT NULL CHECK (tipo IN ('sugerencia', 'busqueda')),
  texto TEXT NOT NULL
);
