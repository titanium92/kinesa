<?php
// Kinesa · envío de los avisos programados (lo llama cron.php cada minuto).
// Si hay avisos para el próximo minuto, se queda revisando cada 5 s para que lleguen en hora.
declare(strict_types=1);
const NK_URL = '/index.html';
function nkTabla(): void {
    static $ok = false; if ($ok) return;
    n7db()->exec("CREATE TABLE IF NOT EXISTS n7k_avisos (id BIGINT AUTO_INCREMENT PRIMARY KEY, ep_hash CHAR(40) NOT NULL, endpoint VARCHAR(700) NOT NULL, p256dh VARCHAR(200) NOT NULL,
        auth VARCHAR(60) NOT NULL, tag VARCHAR(60) NOT NULL, cuando BIGINT NOT NULL, titulo VARCHAR(120) NOT NULL, texto VARCHAR(300) NOT NULL, KEY (cuando), KEY (ep_hash)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $ok = true;
}
function nkEnviarYa(): void {
    $t = (int)(microtime(true) * 1000);
    $l = n7q('SELECT * FROM n7k_avisos WHERE cuando <= ? ORDER BY cuando LIMIT 100', [$t + 2500])->fetchAll(); if (!$l) return;
    n7q('DELETE FROM n7k_avisos WHERE id IN (' . implode(',', array_map(fn($x) => (int)$x['id'], $l)) . ')');
    foreach ($l as $x) {
        if ($x['cuando'] < $t - 15 * 60000) continue;   // muy viejo: ya no sirve
        $c = n7webpush(['endpoint' => $x['endpoint'], 'p256dh' => $x['p256dh'], 'auth' => $x['auth'], 'base' => 'https://kinesa.online'],
            json_encode(['titulo' => $x['titulo'], 'texto' => $x['texto'], 'tag' => $x['tag'], 'url' => NK_URL], JSON_UNESCAPED_UNICODE));
        if ($c === 404 || $c === 410) n7q('DELETE FROM n7k_avisos WHERE ep_hash = ?', [$x['ep_hash']]);
    }
}
function nkEnviar(): void {
    try {
        nkTabla(); $fin = microtime(true) + 54;
        while (true) {
            nkEnviarYa();
            $t = (int)(microtime(true) * 1000);
            $hay = n7q('SELECT COUNT(*) FROM n7k_avisos WHERE cuando <= ?', [$t + 60000])->fetchColumn();
            if (!$hay || microtime(true) + 5 > $fin) break;
            sleep(5);
        }
    } catch (Throwable $e) { /* sin avisos de Kinesa no se corta el resto del cron */ }
}
