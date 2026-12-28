<?php
// Kinesa · sincronizar entre celulares con un código (sin cuentas).
//   POST sync.php?a=nuevo                → crea un código nuevo
//   POST sync.php?a=sync {code, p:[...]}  → junta los pacientes (gana el cambio más nuevo de cada uno) y devuelve todo
declare(strict_types=1);
require __DIR__ . '/lib.php';
function nkSyncTabla(): void {
    n7db()->exec("CREATE TABLE IF NOT EXISTS n7k_sync (code CHAR(10) PRIMARY KEY, data MEDIUMTEXT NOT NULL, t BIGINT NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') n7json(405, ['error' => 'Método inválido.']);
$a = (string)($_GET['a'] ?? ''); if ($a !== 'online') nkSyncTabla(); $t = (int)(microtime(true) * 1000);
$b = json_decode((string)file_get_contents('php://input'), true) ?: [];
if ($a === 'nuevo') { n7json(403, ['error' => 'Los grupos se crean desde el superadmin.']);
    $abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    for ($i = 0; $i < 5; $i++) {
        $c = ''; for ($k = 0; $k < 10; $k++) $c .= $abc[random_int(0, strlen($abc) - 1)];
        try { n7q('INSERT INTO n7k_sync (code, data, t) VALUES (?, ?, ?)', [$c, '[]', $t]); n7json(200, ['code' => $c]); } catch (Throwable $e) {}
    }
    n7json(500, ['error' => 'No se pudo crear el código.']);
}
if ($a === 'online') {   // quién tiene la app: verde = usándola, naranja = ausente (minimizada hace poco), rojo = desconectado
    $mk = fn() => n7db()->exec("CREATE TABLE IF NOT EXISTS n7k_online2 (dev CHAR(16) PRIMARY KEY, nombre VARCHAR(20) NOT NULL, grupo CHAR(12) NOT NULL DEFAULT '', t BIGINT NOT NULL, oculto TINYINT NOT NULL DEFAULT 0, KEY (t)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");
    $yo = nkYo(empty($b['fuera']));   // con la cuenta: el nombre y el grupo salen de ahí
    $dev = preg_replace('/[^a-z0-9]/', '', (string)($b['dev'] ?? '')); $nom = $yo ? $yo['nombre'] : '';
    $c = $yo ? (string)$yo['grupo'] : ''; $g = $c !== '' ? substr(sha1('kinesa' . $c), 0, 12) : '';
    if (strlen($dev) !== 16) n7json(400, ['error' => 'Dispositivo inválido.']);
    $fuera = !empty($b['fuera']) ? 1 : 0;
    $ins = fn() => $fuera
        ? n7q('UPDATE n7k_online2 SET oculto = 1, t = ? WHERE dev = ?', [$t, $dev])
        : n7q('INSERT INTO n7k_online2 (dev, nombre, grupo, t, oculto, ua, ip) VALUES (?, ?, ?, ?, 0, ?, ?) ON DUPLICATE KEY UPDATE nombre = VALUES(nombre), grupo = VALUES(grupo), t = VALUES(t), oculto = 0, ua = VALUES(ua), ip = VALUES(ip)', [$dev, $nom, $g, $t, mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 220), nkIP()]);
    try { $ins(); } catch (Throwable $e) { $mk(); $ins(); }   // la tabla se crea sola la primera vez
    if ($fuera) n7json(200, ['ok' => true]);
    if (random_int(1, 50) === 1) n7q('DELETE FROM n7k_online2 WHERE t < ?', [$t - 7 * 86400000]);
    // los kines que hoy son de tu grupo (cuentas activas): los borrados o desactivados ya no aparecen
    $kg = []; if ($c !== '') foreach (n7q('SELECT nombre FROM nk_usuarios WHERE grupo = ? AND activo = 1', [$c])->fetchAll() as $r) $kg[mb_strtoupper($r['nombre'])] = $r['nombre'];
    // por nombre: el aparato más activo de cada kine
    $por = [];
    foreach (n7q('SELECT dev, nombre, grupo, t, oculto FROM n7k_online2 WHERE t > ? ORDER BY t DESC LIMIT 300', [$t - 12 * 3600000])->fetchAll() as $r) {
        $sync = $g !== '' && $r['grupo'] === $g; $yo = $r['dev'] === $dev;
        $est = ((!$r['oculto'] && $r['t'] > $t - 32000) || ($r['oculto'] && $r['t'] > $t - 180000)) ? 'on' : ($r['t'] > $t - 600000 ? 'aus' : 'off');   // al salir de la app queda verde 3 min
        if (!$sync && !$yo && $est !== 'on') continue;   // de los que no son de tu grupo, solo los que están usando la app
        if ($sync && !$yo && !isset($kg[mb_strtoupper($r['nombre'])])) continue;   // ya no tiene cuenta en tu grupo
        $k = mb_strtoupper($r['nombre']) . '|' . ($sync ? 1 : 0); $rank = ['on' => 3, 'aus' => 2, 'off' => 1][$est];
        if (!isset($por[$k]) || $rank > $por[$k]['r'] || $yo) $por[$k] = ['n' => $r['nombre'], 'yo' => $yo || !empty($por[$k]['yo']), 'sync' => $sync, 'e' => $yo ? 'on' : $est, 'r' => $rank, 'v' => (int)$r['t']];
    }
    $l = array_values(array_map(fn($x) => ['n' => $x['n'], 'yo' => $x['yo'], 'sync' => $x['sync'], 'e' => $x['e'], 'v' => $x['v']], $por));
    usort($l, fn($a, $b) => [$b['yo'], ['on' => 3, 'aus' => 2, 'off' => 1][$b['e']], $a['n']] <=> [$a['yo'], ['on' => 3, 'aus' => 2, 'off' => 1][$a['e']], $b['n']]);
    n7json(200, ['l' => $l, 'kg' => array_values($kg), 't' => (int)(microtime(true) * 1000)]);
}
if ($a === 'sync') {
    $yo = nkYo(); $c = (string)$yo['grupo'];
    if (!preg_match('/^[A-Z2-9]{10}$/', $c)) n7json(409, ['error' => 'Todavía no tenés grupo asignado. Pedile al admin que te sume a uno.', 'singrupo' => true]);
    $in = is_array($b['p'] ?? null) ? array_slice($b['p'], 0, 600) : [];
    $pdo = n7db(); $pdo->beginTransaction();
    $row = n7q('SELECT data FROM n7k_sync WHERE code = ? FOR UPDATE', [$c])->fetch();
    if (!$row) { $pdo->rollBack(); n7json(404, ['error' => 'Ese código no existe.']); }
    $m = [];
    foreach (json_decode($row['data'], true) ?: [] as $p) if (isset($p['id'])) $m[(string)$p['id']] = $p;
    foreach ($in as $p) {
        if (!is_array($p) || !isset($p['id'])) continue; $k = (string)$p['id'];
        if (!isset($m[$k])) { $p['_s'] = $t; $m[$k] = $p; continue; }   // _s: cuándo lo recibió el server
        // el más nuevo gana… pero un BORRADO siempre gana, salvo que después lo hayan recuperado con «Deshacer» (rev)
        $old = $m[$k]; $uo = (int)($old['u'] ?? 0); $un = (int)($p['u'] ?? 0); $new = $un > $uo ? $p : $old; unset($new['_s']);
        $dT = fn($x) => empty($x['del']) ? 0 : max(1, (int)$x['del']); $D = max($dT($p), $dT($old)); $Rv = max((int)($p['rev'] ?? 0), (int)($old['rev'] ?? 0));
        if ($D && $D > $Rv) { if (empty($new['del'])) { $new['del'] = $D; $new['u'] = max($un, $uo) + 1; } }
        elseif ($Rv && $Rv > $D && !empty($new['del'])) { unset($new['del']); $new['u'] = max($un, $uo) + 1; }
        if ($Rv) $new['rev'] = $Rv;
        $o2 = $old; unset($o2['_s']); if ($new != $o2) { $new['_s'] = $t; $m[$k] = $new; }
    }
    // el diagnóstico es solo del día: a las 16 h de la llegada (o si se borró) el server lo quita. Kinesa no arma historia clínica.
    foreach ($m as $k => $p) if (isset($p['dx']) && (!empty($p['del']) || (int)($p['lleg'] ?? 0) < $t - 16 * 3600000)) { unset($m[$k]['dx']); $m[$k]['u'] = max((int)($p['u'] ?? 0), $t) + 1; $m[$k]['_s'] = $t; }
    $desde = (int)($b['desde'] ?? 0);
    // limpieza: borrados de hace más de 3 días y pacientes de hace más de 30
    $m = array_filter($m, fn($p) => !(!empty($p['del']) && (int)($p['u'] ?? 0) < $t - 10 * 86400000) && (int)($p['lleg'] ?? $t) > $t - 30 * 86400000);
    $data = json_encode(array_values($m), JSON_UNESCAPED_UNICODE);
    if (strlen($data) > 2000000) { $pdo->rollBack(); n7json(413, ['error' => 'Demasiados datos.']); }
    n7q('UPDATE n7k_sync SET data = ?, t = ? WHERE code = ?', [$data, $t, $c]); $pdo->commit();
    // solo lo que cambió desde la última vez que preguntó este celu (así gasta poquitos datos)
    $out = $desde > 0 ? array_values(array_filter($m, fn($p) => (int)($p['_s'] ?? 0) > $desde)) : array_values($m);
    $gn = null; try { $gn = n7q('SELECT nombre FROM n7k_grupos WHERE code = ?', [$c])->fetchColumn() ?: null; } catch (Throwable $e) {}
    n7json(200, ['p' => $out, 't' => $t, 'g' => $gn]);
}
n7json(404, ['error' => 'No existe.']);
