<?php
// Kinesa · avisos al celular aunque la app esté cerrada o la pantalla apagada.
//   GET  push.php?a=clave                       → clave pública VAPID (la misma del panel)
//   POST push.php?a=sync   {sub, avisos:[...]}  → reemplaza los avisos pendientes de este celular
//   POST push.php?a=prueba {sub}                → manda un aviso de prueba ya
// Los manda cron.php (cada minuto) con kinesa/enviar.php.
declare(strict_types=1);
require __DIR__ . '/lib.php';
require __DIR__ . '/enviar.php';
$a = (string)($_GET['a'] ?? '');
if ($a === 'clave') n7json(200, ['publica' => n7vapid()['publica']]);
if ($_SERVER['REQUEST_METHOD'] !== 'POST') n7json(405, ['error' => 'Método inválido.']);
$b = json_decode((string)file_get_contents('php://input'), true) ?: [];
$sub = $b['sub'] ?? []; $ep = (string)($sub['endpoint'] ?? '');
$h = (string)parse_url($ep, PHP_URL_HOST);
if (!preg_match('#^https://#', $ep) || strlen($ep) > 700 || !preg_match('/(^|\.)(fcm\.googleapis\.com|push\.services\.mozilla\.com|push\.apple\.com|notify\.windows\.com|push\.microsoft\.com)$/', $h))
    n7json(400, ['error' => 'Este navegador no es compatible con los avisos.']);
$p = (string)($sub['keys']['p256dh'] ?? ''); $au = (string)($sub['keys']['auth'] ?? '');
if (strlen(n7b64ud($p)) !== 65 || strlen(n7b64ud($au)) < 16) n7json(400, ['error' => 'Suscripción inválida.']);
nkTabla(); $eh = sha1($ep); $t = (int)(microtime(true) * 1000);
$fila = ['endpoint' => $ep, 'p256dh' => $p, 'auth' => $au, 'base' => 'https://kinesa.online'];
if ($a === 'prueba') {
    $c = n7webpush($fila, json_encode(['titulo' => '🔔 Kinesa', 'texto' => 'Listo: los avisos de sacar terapia te llegan acá.', 'tag' => 'kinesa-prueba', 'url' => NK_URL], JSON_UNESCAPED_UNICODE));
    n7json(200, $c >= 200 && $c < 300 ? ['ok' => true] : ['error' => "El servicio de avisos contestó $c."]);
}
if ($a === 'sync') {
    $av = array_slice(is_array($b['avisos'] ?? null) ? $b['avisos'] : [], 0, 40);
    n7q('DELETE FROM n7k_avisos WHERE ep_hash = ?', [$eh]);
    foreach ($av as $x) {
        $cu = (int)($x['cuando'] ?? 0); if ($cu < $t - 60000 || $cu > $t + 12 * 3600000) continue;
        n7q('INSERT INTO n7k_avisos (ep_hash, endpoint, p256dh, auth, tag, cuando, titulo, texto) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [$eh, $ep, $p, $au, mb_substr((string)($x['tag'] ?? ''), 0, 60), $cu, mb_substr((string)($x['titulo'] ?? 'Kinesa'), 0, 120), mb_substr((string)($x['texto'] ?? ''), 0, 300)]);
    }
    n7json(200, ['ok' => true]);
}
n7json(404, ['error' => 'No existe.']);
