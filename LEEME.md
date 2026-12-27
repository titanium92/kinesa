# Kinesa · kinesa.online

App web (PWA) para la jornada del consultorio: pacientes, terapias con tiempo, boxes, grupos de fisios y superadmin.

## Instalar en Hostinger (una sola vez)
1. hPanel → **Sitios web → Añadir sitio web** → `kinesa.online` (PHP/HTML, vacío).
2. hPanel → **Bases de datos → MySQL** → crear base y usuario (anotá nombre, usuario y contraseña).
3. hPanel → **Avanzado → Git** → repositorio `https://github.com/titanium92/kinesa.git`, rama `main`, carpeta vacía (public_html) → Crear → **Implementar**. Activá **Implementación automática** y pegá la URL del webhook en GitHub (Settings → Webhooks).
4. **Administrador de archivos** → public_html → copiá `config.ejemplo.php` como `config.php` y poné los datos de la base.
5. hPanel → **Avanzado → Cron jobs** → cada minuto: `php /home/USUARIO/domains/kinesa.online/public_html/cron.php`
6. hPanel → **Seguridad → SSL** → activar para kinesa.online.
7. Entrá a `https://kinesa.online/admin.php`, creá tu contraseña de superadmin con el código de instalación y armá los grupos.

## Archivos
- `index.html` app · `sw.js` / `manifest.json` PWA · `sync.php` grupos y conectados · `push.php` avisos web
- `admin.php` superadmin · `cron.php` + `enviar.php` avisos programados · `lib.php` base común
