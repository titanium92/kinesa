<?php
declare(strict_types=1);
// Kinesa · avisos programados (⏰ ¡TIEMPO!). Lo corre el cron del hosting cada minuto:
//    php /home/USUARIO/domains/kinesa.online/public_html/cron.php
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/lib.php';
require __DIR__ . '/enviar.php';
nkEnviar();
