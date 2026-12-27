<?php
// ============================================================
//  Kinesa · base común (base de datos, sesiones, avisos push). La usan sync.php, push.php, admin.php y cron.php.
//  Los datos de la base van en config.php (NO está en el repo: copiá config.ejemplo.php y completalo en el hosting).
// ============================================================
declare(strict_types=1);
if (!is_file(__DIR__ . '/config.php')) { http_response_code(500); header('Content-Type: text/plain; charset=utf-8'); exit("Falta config.php: copiá config.ejemplo.php como config.php y poné los datos de tu base MySQL.\n"); }
ob_start(); require_once __DIR__ . '/config.php'; ob_end_clean();   // si config.php tuviera texto suelto (por ejemplo sin «<?php»), nunca se muestra en la página
if (!defined('DB_NAME')) { http_response_code(500); header('Content-Type: text/plain; charset=utf-8'); exit("config.php está mal: la primera línea tiene que ser <?php\n"); }
date_default_timezone_set('America/Argentina/Buenos_Aires');

function n7db(): PDO {
    static $pdo = null;
    if ($pdo) return $pdo;
    $pdo = new PDO('mysql:host=' . DB_HOST . ';port=' . (defined('DB_PORT') ? DB_PORT : '3306') . ';dbname=' . DB_NAME . ';charset=utf8mb4', DB_USER, DB_PASS,
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC, PDO::ATTR_EMULATE_PREPARES => false]);
    nkInstalar($pdo);
    return $pdo;
}
function n7q(string $sql, array $p = []): PDOStatement { $st = n7db()->prepare($sql); $st->execute($p); return $st; }
// Tablas de Kinesa (se crean solas la primera vez)
function nkInstalar(PDO $pdo): void {
    $marca = sys_get_temp_dir() . '/kinesa-tablas-' . md5(DB_NAME . DB_HOST) . '-v5';
    if (is_file($marca)) return;
    $o = 'ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    foreach ([
        "CREATE TABLE IF NOT EXISTS n7_clave (k VARCHAR(40) PRIMARY KEY, v TEXT NOT NULL) $o",
        "CREATE TABLE IF NOT EXISTS n7k_sync (code CHAR(10) PRIMARY KEY, data MEDIUMTEXT NOT NULL, t BIGINT NOT NULL) $o",
        "CREATE TABLE IF NOT EXISTS n7k_grupos (code CHAR(10) PRIMARY KEY, nombre VARCHAR(60) NOT NULL, miembros TEXT NOT NULL, creado BIGINT NOT NULL) $o",
        "CREATE TABLE IF NOT EXISTS n7k_online2 (dev CHAR(16) PRIMARY KEY, nombre VARCHAR(20) NOT NULL, grupo CHAR(12) NOT NULL DEFAULT '', t BIGINT NOT NULL, oculto TINYINT NOT NULL DEFAULT 0, KEY (t)) $o",
        "CREATE TABLE IF NOT EXISTS n7k_avisos (id BIGINT AUTO_INCREMENT PRIMARY KEY, ep_hash CHAR(40) NOT NULL, endpoint VARCHAR(700) NOT NULL, p256dh VARCHAR(200) NOT NULL, auth VARCHAR(60) NOT NULL, tag VARCHAR(60) NOT NULL, cuando BIGINT NOT NULL, titulo VARCHAR(120) NOT NULL, texto VARCHAR(300) NOT NULL, KEY (cuando), KEY (ep_hash)) $o",
        "CREATE TABLE IF NOT EXISTS nk_clinicas (id INT AUTO_INCREMENT PRIMARY KEY, nombre VARCHAR(80) NOT NULL, creado BIGINT NOT NULL) $o",
        "CREATE TABLE IF NOT EXISTS nk_usuarios (id INT AUTO_INCREMENT PRIMARY KEY, clinica_id INT NOT NULL, usuario VARCHAR(30) NOT NULL UNIQUE, nombre VARCHAR(20) NOT NULL, rol VARCHAR(10) NOT NULL DEFAULT 'kine', grupo CHAR(10) NULL, pass_hash VARCHAR(255) NULL, activo TINYINT NOT NULL DEFAULT 1, inv_hash CHAR(64) NULL, inv_exp BIGINT NULL, creado BIGINT NOT NULL, ultimo BIGINT NULL, KEY (clinica_id)) $o",
        "CREATE TABLE IF NOT EXISTS nk_lugares (clinica_id INT NOT NULL, lugar VARCHAR(10) NOT NULL, equipos VARCHAR(80) NOT NULL, PRIMARY KEY (clinica_id, lugar)) $o",
        "CREATE TABLE IF NOT EXISTS nk_tokens (hash CHAR(64) PRIMARY KEY, usuario_id INT NOT NULL, creado BIGINT NOT NULL, ultimo BIGINT NOT NULL, KEY (usuario_id)) $o",
    ] as $sql) $pdo->exec($sql);
    try { $pdo->exec("ALTER TABLE n7k_grupos ADD COLUMN clinica_id INT NULL"); } catch (Throwable $e) {}
    try { $pdo->exec("ALTER TABLE nk_clinicas ADD COLUMN layout TEXT NULL"); } catch (Throwable $e) {}
    try { $pdo->exec("ALTER TABLE n7k_online2 ADD COLUMN ua VARCHAR(220) NULL, ADD COLUMN ip VARCHAR(45) NULL"); } catch (Throwable $e) {}
    $pdo->exec("CREATE TABLE IF NOT EXISTS nk_ipgeo (ip VARCHAR(45) PRIMARY KEY, lugar VARCHAR(120) NOT NULL, t BIGINT NOT NULL) $o");
    $pdo->exec("CREATE TABLE IF NOT EXISTS nk_trafico (dia CHAR(10) PRIMARY KEY, req INT NOT NULL DEFAULT 0, bin BIGINT NOT NULL DEFAULT 0, bout BIGINT NOT NULL DEFAULT 0) $o");
    @touch($marca);
}
function n7sesion(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    session_name('kinesa');
    session_start(['cookie_httponly' => true, 'cookie_samesite' => 'Lax', 'cookie_secure' => n7https()]);
}
function n7https(): bool { return (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https'); }
function n7csrf(): string { n7sesion(); if (empty($_SESSION['n7_csrf'])) $_SESSION['n7_csrf'] = bin2hex(random_bytes(16)); return $_SESSION['n7_csrf']; }
function n7csrfOk(?string $t): bool { n7sesion(); return !empty($_SESSION['n7_csrf']) && is_string($t) && hash_equals($_SESSION['n7_csrf'], $t); }
function n7json(int $c, $o): never { http_response_code($c); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); $j = json_encode($o, JSON_UNESCAPED_UNICODE); echo $j; nkTrafico(strlen($j)); exit; }
// tráfico de la app (lo que piden y reciben los celus por la API), por día
function nkTrafico(int $out): void { try { if (!function_exists('n7db')) return; $d = gmdate('Y-m-d', time() - 3 * 3600); $in = (int)($_SERVER['CONTENT_LENGTH'] ?? 0) + 400; $out += 300;
    n7q('INSERT INTO nk_trafico (dia, req, bin, bout) VALUES (?, 1, ?, ?) ON DUPLICATE KEY UPDATE req = req + 1, bin = bin + VALUES(bin), bout = bout + VALUES(bout)', [$d, $in, $out]); } catch (Throwable $e) {} }
function nkIP(): string { foreach (['HTTP_CF_CONNECTING_IP', 'REMOTE_ADDR'] as $k) { $v = trim((string)($_SERVER[$k] ?? '')); if ($v !== '' && filter_var($v, FILTER_VALIDATE_IP)) return $v; } return ''; }
// qué aparato es, a partir del navegador
function nkDispo(?string $ua): array { $ua = (string)$ua; if ($ua === '') return ['t' => '?', 'n' => 'Sin datos', 'i' => 'celular'];
    $br = preg_match('/Edg\//', $ua) ? 'Edge' : (preg_match('/OPR\//', $ua) ? 'Opera' : (preg_match('/SamsungBrowser/', $ua) ? 'Samsung Internet' : (preg_match('/Firefox\//', $ua) ? 'Firefox' : (preg_match('/Chrome\//', $ua) ? 'Chrome' : (preg_match('/Safari\//', $ua) ? 'Safari' : 'Navegador')))));
    if (preg_match('/; wv\)|KinesaApp/', $ua)) return ['t' => 'Celular', 'n' => 'App Kinesa (Android)', 'i' => 'celular'];
    if (preg_match('/Android[^;)]*;\s*([^;)]+)/', $ua, $m)) { $mod = trim($m[1]); $mod = ($mod === 'K' || stripos($mod, 'Linux') !== false) ? '' : ' · ' . $mod; return ['t' => preg_match('/Mobile/', $ua) ? 'Celular' : 'Tablet', 'n' => 'Android' . $mod . ' · ' . $br, 'i' => 'celular']; }
    if (preg_match('/iPhone/', $ua)) return ['t' => 'Celular', 'n' => 'iPhone · ' . $br, 'i' => 'celular'];
    if (preg_match('/iPad/', $ua)) return ['t' => 'Tablet', 'n' => 'iPad · ' . $br, 'i' => 'celular'];
    $so = preg_match('/Windows/', $ua) ? 'Windows' : (preg_match('/Mac OS X|Macintosh/', $ua) ? 'Mac' : (preg_match('/CrOS/', $ua) ? 'Chromebook' : (preg_match('/Linux/', $ua) ? 'Linux' : 'PC')));
    return ['t' => 'PC', 'n' => $so . ' · ' . $br, 'i' => 'pc']; }
// ubicación aproximada de una IP (ciudad, provincia, país), guardada para no preguntar dos veces
function nkGeo(string $ip, bool $buscar = true): string {
    if ($ip === '') return ''; if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) return 'Red local';
    try { $r = n7q('SELECT lugar FROM nk_ipgeo WHERE ip = ?', [$ip])->fetchColumn(); if ($r !== false) return (string)$r; } catch (Throwable $e) { return ''; }
    if (!$buscar) return '';
    $j = null; $url = 'http://ip-api.com/json/' . rawurlencode($ip) . '?fields=status,city,regionName,country&lang=es';
    if (function_exists('curl_init')) { $c = curl_init($url); curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_CONNECTTIMEOUT => 2]); $j = json_decode((string)curl_exec($c), true); curl_close($c); }
    else { $j = json_decode((string)@file_get_contents($url, false, stream_context_create(['http' => ['timeout' => 2]])), true); }
    $l = (is_array($j) && ($j['status'] ?? '') === 'success') ? implode(', ', array_filter([$j['city'] ?? '', $j['regionName'] ?? '', $j['country'] ?? ''])) : '';
    try { n7q('REPLACE INTO nk_ipgeo (ip, lugar, t) VALUES (?, ?, ?)', [$ip, mb_substr($l, 0, 120), (int)(microtime(true) * 1000)]); } catch (Throwable $e) {}
    return $l; }
function n7b64u(string $s): string { return rtrim(strtr(base64_encode($s), '+/', '-_'), '='); }
function n7b64ud(string $s): string { return (string)base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4)); }
function n7ecPublico($k): string { $d = openssl_pkey_get_details($k)['ec']; return "\x04" . str_pad($d['x'], 32, "\0", STR_PAD_LEFT) . str_pad($d['y'], 32, "\0", STR_PAD_LEFT); }
function n7ecDesdePunto(string $punto) {   // punto P-256 sin comprimir (65 bytes) → clave pública de OpenSSL
    $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $punto;
    return openssl_pkey_get_public("-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PUBLIC KEY-----\n");
}
// Claves VAPID de Kinesa (se crean una vez y quedan en la base)
function n7vapid(): array {
    $v = n7q("SELECT v FROM n7_clave WHERE k = 'vapid'")->fetchColumn();
    if ($v && ($j = json_decode($v, true))) return $j;
    $k = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]); openssl_pkey_export($k, $pem);
    $j = ['pem' => $pem, 'publica' => n7b64u(n7ecPublico($k))];
    n7q("INSERT IGNORE INTO n7_clave (k, v) VALUES ('vapid', ?)", [json_encode($j)]);
    return json_decode((string)n7q("SELECT v FROM n7_clave WHERE k = 'vapid'")->fetchColumn(), true);
}
// Manda un aviso a una suscripción. Devuelve el código HTTP (201 = ok; 404/410 = el celular ya no está)
function n7webpush(array $sub, string $payload): int {
    $vap = n7vapid(); $ua = n7b64ud($sub['p256dh']); $authS = n7b64ud($sub['auth']);
    if (strlen($ua) !== 65 || strlen($authS) < 16) return 410;
    $eph = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]); $asPub = n7ecPublico($eph);
    $compartido = openssl_pkey_derive(n7ecDesdePunto($ua), $eph, 32); if ($compartido === false) return 410;
    $ikm = hash_hmac('sha256', "WebPush: info\0" . $ua . $asPub . "\x01", hash_hmac('sha256', $compartido, $authS, true), true);
    $sal = random_bytes(16); $prk = hash_hmac('sha256', $ikm, $sal, true);
    $cek = substr(hash_hmac('sha256', "Content-Encoding: aes128gcm\0\x01", $prk, true), 0, 16);
    $nonce = substr(hash_hmac('sha256', "Content-Encoding: nonce\0\x01", $prk, true), 0, 12);
    $ct = openssl_encrypt($payload . "\x02", 'aes-128-gcm', $cek, OPENSSL_RAW_DATA, $nonce, $tag);
    $cuerpo = $sal . pack('N', 4096) . chr(65) . $asPub . $ct . $tag;
    // VAPID: JWT firmado con ES256 (OpenSSL firma en DER: se pasa a r||s)
    $u = parse_url($sub['endpoint']); $aud = $u['scheme'] . '://' . $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
    $jwt = n7b64u('{"typ":"JWT","alg":"ES256"}') . '.' . n7b64u(json_encode(['aud' => $aud, 'exp' => time() + 43200, 'sub' => preg_match('#^https://#', $sub['base'] ?? '') ? $sub['base'] : 'mailto:avisos@kinesa.online']));
    openssl_sign($jwt, $der, openssl_pkey_get_private($vap['pem']), OPENSSL_ALGO_SHA256);
    $o = 3; $lr = ord($der[$o]); $r = substr($der, $o + 1, $lr); $o += 2 + $lr; $ls = ord($der[$o]); $s = substr($der, $o + 1, $ls);
    $firma = str_pad(ltrim($r, "\0"), 32, "\0", STR_PAD_LEFT) . str_pad(ltrim($s, "\0"), 32, "\0", STR_PAD_LEFT);
    $ch = curl_init($sub['endpoint']);
    curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => $cuerpo, CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10,
        CURLOPT_HTTPHEADER => ['Content-Type: application/octet-stream', 'Content-Encoding: aes128gcm', 'TTL: 86400', 'Urgency: high',
            'Authorization: vapid t=' . $jwt . '.' . n7b64u($firma) . ', k=' . $vap['publica']]]);
    curl_exec($ch); $c = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    return $c;
}
// Encolar un aviso: quien = 'staff' (admins y moderadores), 'todos', o un SteamID (ese jugador). Lo manda cron.php.

// ---------- cuentas (superadmin aparte; acá: admins de clínica y kines) ----------
function nkAhora(): int { return (int)(microtime(true) * 1000); }
function nkNorm(string $s, int $max): string { return mb_strtoupper(mb_substr(trim(preg_replace('/\s+/', ' ', $s)), 0, $max)); }
function nkUsuarioSlug(string $s): string { $s = strtolower(iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $s) ?: $s); return substr(preg_replace('/[^a-z0-9._-]/', '', $s), 0, 30); }
// token de la app: va en el encabezado X-Kinesa-Token; en la base solo queda su hash
function nkTokenNuevo(int $uid): string { $tok = bin2hex(random_bytes(32)); n7q('INSERT INTO nk_tokens (hash, usuario_id, creado, ultimo) VALUES (?, ?, ?, ?)', [hash('sha256', $tok), $uid, nkAhora(), nkAhora()]); n7q('UPDATE nk_usuarios SET ultimo = ? WHERE id = ?', [nkAhora(), $uid]); return $tok; }
function nkYo(bool $obligatorio = true): ?array {
    $tok = (string)($_SERVER['HTTP_X_KINESA_TOKEN'] ?? '');
    $u = null;
    if (strlen($tok) === 64) {
        $u = n7q('SELECT u.*, k.ultimo AS tok_ultimo FROM nk_tokens k JOIN nk_usuarios u ON u.id = k.usuario_id WHERE k.hash = ?', [hash('sha256', $tok)])->fetch() ?: null;
        if ($u && !$u['activo']) $u = null;
        if ($u && (int)$u['tok_ultimo'] < nkAhora() - 60000) { n7q('UPDATE nk_tokens SET ultimo = ? WHERE hash = ?', [nkAhora(), hash('sha256', $tok)]); n7q('UPDATE nk_usuarios SET ultimo = ? WHERE id = ?', [nkAhora(), $u['id']]); }
    }
    if (!$u && $obligatorio) n7json(401, ['error' => 'Tu sesión se cerró. Volvé a entrar.', 'salir' => true]);
    return $u;
}
function nkYoPublico(array $u): array {
    $cl = n7q('SELECT id, nombre FROM nk_clinicas WHERE id = ?', [$u['clinica_id']])->fetch() ?: null;
    $g = $u['grupo'] ? (n7q('SELECT code, nombre FROM n7k_grupos WHERE code = ?', [$u['grupo']])->fetch() ?: null) : null;
    $lay = nkLayout($cl ? (int)$cl['id'] : 0);
    $eq = []; if ($cl) foreach (n7q('SELECT lugar, equipos FROM nk_lugares WHERE clinica_id = ?', [$cl['id']])->fetchAll() as $r) $eq[$r['lugar']] = $r['equipos'];
    return ['usuario' => $u['usuario'], 'nombre' => $u['nombre'], 'rol' => $u['rol'], 'clinica' => $cl ? ['id' => (int)$cl['id'], 'nombre' => $cl['nombre']] : null, 'grupo' => $g ? ['code' => $g['code'], 'nombre' => $g['nombre']] : null, 'equipos' => (object)$eq, 'layout' => $lay];
}
// link para activar la cuenta o resetear la contraseña (vale 7 días, una sola vez)
function nkInvitar(int $uid): string { $tok = bin2hex(random_bytes(16)); n7q('UPDATE nk_usuarios SET inv_hash = ?, inv_exp = ? WHERE id = ?', [hash('sha256', $tok), nkAhora() + 7 * 86400000, $uid]); return $tok; }
function nkFallos(string $que): array { $f = sys_get_temp_dir() . '/nk-' . $que . '-' . md5($_SERVER['REMOTE_ADDR'] ?? ''); $l = is_file($f) ? (json_decode((string)file_get_contents($f), true) ?: []) : []; return [$f, array_values(array_filter($l, fn($x) => $x > time() - 900))]; }

// ---------- espacios del consultorio (cada clínica arma los suyos) ----------
// área: id · n (nombre del área) · u (nombre de cada espacio) · c (cantidad) · t ('i' = un paciente por espacio, 'c' = compartida)
function nkLayoutDef(): array { return [
    ['id' => 'B', 'n' => 'Boxes', 'u' => 'Box', 'c' => 15, 't' => 'i'], ['id' => 'C', 'n' => 'Camillas del gym', 'u' => 'Camilla', 'c' => 6, 't' => 'i'],
    ['id' => 'Magneto', 'n' => 'Magneto', 'u' => 'Magneto', 'c' => 1, 't' => 'c'], ['id' => 'Gym', 'n' => 'Gym', 'u' => 'Gym', 'c' => 1, 't' => 'c']]; }
function nkLayout(int $cid): array {
    if (!$cid) return nkLayoutDef();
    try { $j = n7q('SELECT layout FROM nk_clinicas WHERE id = ?', [$cid])->fetchColumn(); } catch (Throwable $e) { $j = null; }
    $l = $j ? json_decode((string)$j, true) : null; return is_array($l) && $l ? $l : nkLayoutDef();
}
// código de cada espacio: área de 1 lugar compartida = su id ('Magneto'); si no, id + número ('B3', 'x7k-2')
function nkLugares(array $lay): array { $o = [];
    foreach ($lay as $a) { $c = max(1, (int)$a['c']);
        if ($c === 1 && $a['t'] === 'c') $o[$a['id']] = ['a' => $a['id'], 'nom' => $a['u'], 'num' => $a['u'], 't' => 'c'];
        else for ($i = 1; $i <= $c; $i++) $o[$a['id'] . $i] = ['a' => $a['id'], 'nom' => $a['u'] . ' ' . $i, 'num' => (string)$i, 't' => $a['t']]; }
    return $o; }
