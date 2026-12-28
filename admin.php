<?php
// Kinesa · SUPERADMIN (con contraseña propia, sin Steam). Se abre en https://kinesa.online/admin
declare(strict_types=1);
require __DIR__ . '/lib.php';
// ---- acceso propio (sin Steam): contraseña de superadmin, creada la primera vez con el código de instalación
const NK_SETUP_SHA = 'dbcad31815cbc113461817880262d53f60bb84ddff812aed8a335f4fc4e9b649';   // sha256 del código de instalación (sirve una sola vez)
n7sesion();
$h0 = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$guardada = null; try { $guardada = n7q("SELECT v FROM n7_clave WHERE k = 'kinesa_admin'")->fetchColumn() ?: null; } catch (Throwable $e) {}
$ipk = sys_get_temp_dir() . '/nk-adm-' . md5($_SERVER['REMOTE_ADDR'] ?? '');
$fallos = is_file($ipk) ? (json_decode((string)file_get_contents($ipk), true) ?: []) : [];
$fallos = array_values(array_filter($fallos, fn($x) => $x > time() - 900));
// «mantener la sesión en esta PC»: token aleatorio en una cookie (en la base solo queda su hash)
$rems = []; try { $rems = json_decode((string)(n7q("SELECT v FROM n7_clave WHERE k = 'kinesa_admin_rem'")->fetchColumn() ?: '[]'), true) ?: []; } catch (Throwable $e) {}
$rems = array_values(array_filter($rems, fn($r) => ($r['e'] ?? 0) > time()));
$guardarRems = function (array $r) { try { n7q("INSERT INTO n7_clave (k, v) VALUES ('kinesa_admin_rem', ?) ON DUPLICATE KEY UPDATE v = VALUES(v)", [json_encode(array_slice($r, -10))]); } catch (Throwable $e) {} };
$ck = (string)($_COOKIE['nk_rem'] ?? '');
if (isset($_GET['salir'])) {
    unset($_SESSION['nk_admin'], $_SESSION['nk_uid']);
    if ($ck !== '') { $guardarRems(array_values(array_filter($rems, fn($r) => $r['h'] !== hash('sha256', $ck)))); setcookie('nk_rem', '', ['expires' => time() - 3600, 'path' => '/', 'secure' => n7https(), 'httponly' => true, 'samesite' => 'Lax']); }
    header('Location: /admin'); exit;
}
if (empty($_SESSION['nk_admin']) && empty($_SESSION['nk_uid']) && $ck !== '') { foreach ($rems as $r) if (hash_equals($r['h'], hash('sha256', $ck))) { session_regenerate_id(true); if (!empty($r['u'])) $_SESSION['nk_uid'] = (int)$r['u']; elseif ($guardada) $_SESSION['nk_admin'] = 1; break; } }
$recordar = function (int $uid = 0) use ($rems, $guardarRems) {
    if (empty($_POST['recordar'])) return;
    $tok = bin2hex(random_bytes(32)); $rems[] = ['h' => hash('sha256', $tok), 'e' => time() + 30 * 86400, 'u' => $uid]; $guardarRems($rems);
    setcookie('nk_rem', $tok, ['expires' => time() + 30 * 86400, 'path' => '/', 'secure' => n7https(), 'httponly' => true, 'samesite' => 'Lax']);
};
$msg = '';
if (empty($_SESSION['nk_admin']) && empty($_SESSION['nk_uid']) && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['clave'])) {
    $usrIn = nkUsuarioSlug((string)($_POST['usuario'] ?? ''));
    if (count($fallos) >= 8) $msg = 'Demasiados intentos. Esperá 15 minutos.';
    elseif (!n7csrfOk($_POST['csrf'] ?? null)) $msg = 'La página quedó vieja: recargala.';
    elseif (!$guardada) {
        $c1 = (string)($_POST['clave'] ?? ''); $c2 = (string)($_POST['clave2'] ?? ''); $cod = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', (string)($_POST['codigo'] ?? '')));
        if (!hash_equals(NK_SETUP_SHA, hash('sha256', $cod))) { $msg = 'El código de instalación no es correcto.'; $fallos[] = time(); }
        elseif (mb_strlen($c1) < 8) $msg = 'La contraseña tiene que tener al menos 8 caracteres.';
        elseif ($c1 !== $c2) $msg = 'Las dos contraseñas no coinciden.';
        else { n7q("INSERT IGNORE INTO n7_clave (k, v) VALUES ('kinesa_admin', ?)", [password_hash($c1, PASSWORD_DEFAULT)]); session_regenerate_id(true); $_SESSION['nk_admin'] = 1; $recordar(); header('Location: /admin'); exit; }
    } elseif ($usrIn !== '' && $usrIn !== 'superadmin') {   // admin de una clínica
        $ua = n7q("SELECT * FROM nk_usuarios WHERE usuario = ? AND rol = 'admin'", [$usrIn])->fetch() ?: null;
        if ($ua && $ua['activo'] && $ua['pass_hash'] && password_verify((string)$_POST['clave'], $ua['pass_hash'])) { session_regenerate_id(true); $_SESSION['nk_uid'] = (int)$ua['id']; n7q('UPDATE nk_usuarios SET ultimo = ? WHERE id = ?', [nkAhora(), $ua['id']]); @unlink($ipk); $recordar((int)$ua['id']); header('Location: /admin'); exit; }
        $msg = $ua && !$ua['activo'] ? 'Tu cuenta está desactivada.' : 'Usuario o contraseña incorrectos.'; $fallos[] = time(); sleep(1);
    } else {
        if (password_verify((string)$_POST['clave'], $guardada)) { session_regenerate_id(true); $_SESSION['nk_admin'] = 1; @unlink($ipk); $recordar(); header('Location: /admin'); exit; }
        $msg = 'Usuario o contraseña incorrectos.'; $fallos[] = time(); sleep(1);
    }
    @file_put_contents($ipk, json_encode($fallos));
}
$ADM = !empty($_SESSION['nk_uid']) ? (n7q("SELECT * FROM nk_usuarios WHERE id = ? AND rol = 'admin' AND activo = 1", [$_SESSION['nk_uid']])->fetch() ?: null) : null;
if (!empty($_SESSION['nk_uid']) && !$ADM) unset($_SESSION['nk_uid']);
if (empty($_SESSION['nk_admin']) && !$ADM) {
    $nuevo = !$guardada; ?><!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Kinesa Admin</title><meta name="theme-color" content="#102228"><link rel="manifest" href="/manifest-admin.json?v=1"><link rel="icon" href="/admin-192.png?v=1"><link rel="apple-touch-icon" href="/admin-192.png?v=1"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="Kinesa Admin"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>*{box-sizing:border-box;margin:0}body{font:15px system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:radial-gradient(120% 80% at 50% 0%,#1c4b47 0%,#102228 70%);min-height:100vh;min-height:100dvh;display:flex;align-items:center;justify-content:center;padding:16px}
form{background:#f3f6f6;border-radius:18px;padding:22px;width:min(380px,100%);display:flex;flex-direction:column;gap:10px;box-shadow:0 20px 60px #0005}img{width:64px;align-self:center;background:#125b50;border-radius:14px;padding:6px}
h1{font-size:19px;text-align:center;color:#17302f}p{font-size:13px;color:#6b8584;text-align:center}label{font-size:12px;font-weight:700;color:#6b8584;text-transform:uppercase}
input{border:2px solid #d4dfdf;border-radius:10px;padding:11px;font-size:16px;width:100%}input:focus{outline:none;border-color:#14a3a1}button{border:0;border-radius:12px;padding:13px;font-size:16px;font-weight:800;background:#125b50;color:#fff;cursor:pointer}
.e{background:#fde4e4;color:#c03;border-radius:9px;padding:9px;font-size:13.5px;font-weight:600;text-align:center}</style></head><body>
<form method="post"><img src="logo.png" alt=""><h1>Kinesa · <?= $nuevo ? 'Superadmin' : 'Administración' ?></h1>
<?php if ($nuevo): ?><p>Primera vez: creá tu contraseña de superadmin. El código de instalación sirve una sola vez.</p><?php endif; ?>
<?php if ($msg): ?><div class="e"><?= $h0($msg) ?></div><?php endif; ?>
<input type="hidden" name="csrf" value="<?= $h0(n7csrf()) ?>">
<?php if ($nuevo): ?><label>Código de instalación</label><input name="codigo" autocomplete="off" autocapitalize="characters" required><?php endif; ?>
<?php if (!$nuevo): ?><label>Usuario</label><input name="usuario" autocomplete="username" autocapitalize="none" placeholder="tu usuario (superadmin: «superadmin»)" required autofocus><?php endif; ?>
<label><?= $nuevo ? 'Nueva contraseña' : 'Contraseña' ?></label><input type="password" name="clave" autocomplete="<?= $nuevo ? 'new-password' : 'current-password' ?>" required>
<?php if ($nuevo): ?><label>Repetir contraseña</label><input type="password" name="clave2" autocomplete="new-password" required><?php endif; ?>
<label style="display:flex;gap:8px;align-items:center;text-transform:none;font-size:14px;color:#17302f;font-weight:600"><input type="checkbox" name="recordar" value="1" style="width:20px;height:20px;accent-color:#125b50" checked> Mantener la sesión en esta PC (30 días)</label>
<button><?= $nuevo ? 'Crear y entrar' : 'Entrar' ?></button></form><script>if('serviceWorker'in navigator)navigator.serviceWorker.register('/sw-admin.js',{scope:'/admin'}).catch(()=>{});</script></body></html><?php exit;
}
$SUPER = !empty($_SESSION['nk_admin']);
$CL = $SUPER ? ((int)($_GET['cl'] ?? $_SESSION['nk_cl'] ?? 0) ?: null) : (int)$ADM['clinica_id'];
if ($SUPER && isset($_GET['cl'])) $_SESSION['nk_cl'] = (int)$_GET['cl'];
$yo = ['nombre' => $SUPER ? 'Superadmin' : $ADM['nombre']];
$clinicas = []; try { foreach (n7q('SELECT * FROM nk_clinicas ORDER BY nombre')->fetchAll() as $r) $clinicas[(int)$r['id']] = $r; } catch (Throwable $e) {}
$clNom = $CL ? ($clinicas[$CL]['nombre'] ?? 'Clínica') : 'Todas las clínicas';
$t = (int)(microtime(true) * 1000);
$q = function (string $sql, array $p = []) { try { return n7q($sql, $p)->fetchAll(); } catch (Throwable $e) { return []; } };
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$hace = function (int $v) use ($t) { $m = (int)round(($t - $v) / 60000); return $m < 1 ? 'recién' : ($m < 60 ? "hace $m min" : ($m < 1440 ? 'hace ' . round($m / 60) . ' h' : 'hace ' . round($m / 1440) . ' d')); };
$fecha = fn($v) => gmdate('d/m H:i', (int)($v / 1000) - 3 * 3600);
// --- acciones (cada una revisa que lo que toca sea de tu clínica)
$ok = ''; $link = null;
$base = (n7https() ? 'https' : 'http') . '://' . preg_replace('/[^A-Za-z0-9.\-:]/', '', $_SERVER['HTTP_HOST'] ?? '') . rtrim(dirname($_SERVER['SCRIPT_NAME']), '/') . '/inicio';
$grupoMio = function (string $c) use ($SUPER, $CL) { if (!preg_match('/^[A-Z2-9]{10}$/', $c)) return null; $g = n7q('SELECT * FROM n7k_grupos WHERE code = ?', [$c])->fetch() ?: null; if (!$g) return $SUPER ? ['code' => $c, 'clinica_id' => null] : null; return ($SUPER || (int)$g['clinica_id'] === $CL) ? $g : null; };
$usuMio = function ($id) use ($SUPER, $CL, $ADM) { $u = n7q('SELECT * FROM nk_usuarios WHERE id = ?', [(int)$id])->fetch() ?: null; if (!$u) return null; if (!$SUPER && (int)$u['clinica_id'] !== $CL) return null; return $u; };
$nuevoCodigo = function () use ($t) { $abc = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    for ($i = 0; $i < 5; $i++) { $c = ''; for ($k = 0; $k < 10; $k++) $c .= $abc[random_int(0, 31)]; try { n7q('INSERT INTO n7k_sync (code, data, t) VALUES (?, ?, ?)', [$c, '[]', $t]); return $c; } catch (Throwable $e) {} } return ''; };
$crearUsuario = function (int $cl, string $nombre, string $usuario, string $rol, ?string $grupo) use ($t) {
    $nombre = nkNorm($nombre, 20); $usuario = nkUsuarioSlug($usuario !== '' ? $usuario : $nombre);
    if ($nombre === '' || $usuario === '') return [null, 'Poné el nombre y el usuario.'];
    if (n7q('SELECT 1 FROM nk_usuarios WHERE usuario = ?', [$usuario])->fetchColumn()) return [null, "El usuario «{$usuario}» ya existe: elegí otro."];
    if (n7q('SELECT 1 FROM nk_usuarios WHERE clinica_id = ? AND nombre = ?', [$cl, $nombre])->fetchColumn()) return [null, "Ya hay alguien que se llama «{$nombre}» en la clínica: agregale una inicial (ej: {$nombre} R)."];
    n7q('INSERT INTO nk_usuarios (clinica_id, usuario, nombre, rol, grupo, activo, creado) VALUES (?, ?, ?, ?, ?, 1, ?)', [$cl, $usuario, $nombre, $rol === 'admin' ? 'admin' : 'kine', $grupo ?: null, $t]);
    $id = (int)n7db()->lastInsertId(); return [$id, ''];
};
if ($_SERVER['REQUEST_METHOD'] === 'POST' && n7csrfOk($_POST['csrf'] ?? null)) {
    $a = (string)($_POST['a'] ?? '');
    // clínicas (solo superadmin)
    if ($SUPER && $a === 'crear_clinica') {
        $nom = mb_substr(trim((string)($_POST['nombre'] ?? '')), 0, 80);
        if ($nom === '') $ok = 'Poné el nombre de la clínica.';
        else { n7q('INSERT INTO nk_clinicas (nombre, creado) VALUES (?, ?)', [$nom, $t]); $cid = (int)n7db()->lastInsertId(); $_SESSION['nk_cl'] = $cid;
            $ok = "Clínica «{$nom}» creada.";
            if (trim((string)($_POST['admin'] ?? '')) !== '') { [$uid, $err] = $crearUsuario($cid, (string)$_POST['admin'], (string)($_POST['usuario'] ?? ''), 'admin', null);
                if ($uid) { $u = n7q('SELECT * FROM nk_usuarios WHERE id = ?', [$uid])->fetch(); $link = ['n' => $u['nombre'], 'u' => $u['usuario'], 'url' => $base . '#activar=' . nkInvitar($uid), 'adm' => 1]; $ok .= ' Que su admin escanee el QR.'; } else $ok .= ' ' . $err; } }
    }
    if ($SUPER && $a === 'renombrar_clinica' && isset($clinicas[(int)($_POST['id'] ?? 0)])) { n7q('UPDATE nk_clinicas SET nombre = ? WHERE id = ?', [mb_substr(trim((string)$_POST['nombre']), 0, 80) ?: 'Clínica', (int)$_POST['id']]); $ok = 'Clínica guardada.'; }
    if ($SUPER && $a === 'borrar_clinica' && isset($clinicas[(int)($_POST['id'] ?? 0)])) {
        $cid = (int)$_POST['id'];
        foreach (n7q('SELECT code FROM n7k_grupos WHERE clinica_id = ?', [$cid])->fetchAll() as $g) { n7q('DELETE FROM n7k_sync WHERE code = ?', [$g['code']]); }
        n7q('DELETE FROM n7k_grupos WHERE clinica_id = ?', [$cid]); n7q('DELETE k FROM nk_tokens k JOIN nk_usuarios u ON u.id = k.usuario_id WHERE u.clinica_id = ?', [$cid]);
        n7q('DELETE FROM nk_usuarios WHERE clinica_id = ?', [$cid]); n7q('DELETE FROM nk_clinicas WHERE id = ?', [$cid]); unset($_SESSION['nk_cl']); $ok = 'Clínica borrada con sus grupos y cuentas.';
    }
    // grupos / turnos
    if ($a === 'crear_grupo') {
        $nom = mb_substr(trim((string)($_POST['nombre'] ?? '')), 0, 60); $cid = $SUPER ? (int)($_POST['clinica'] ?? $CL) : $CL;
        if ($nom === '') $ok = 'Poné un nombre para el grupo.'; elseif (!$cid || ($SUPER && !isset($clinicas[$cid]))) $ok = 'Elegí la clínica del grupo.';
        elseif ($c = $nuevoCodigo()) { n7q('INSERT INTO n7k_grupos (code, nombre, miembros, creado, clinica_id) VALUES (?, ?, ?, ?, ?)', [$c, $nom, '[]', $t, $cid]); $ok = "Grupo «{$nom}» creado. Sumale kines desde la solapa Kines."; }
    }
    if ($a === 'renombrar_grupo' && ($g = $grupoMio((string)($_POST['code'] ?? '')))) { n7q('UPDATE n7k_grupos SET nombre = ? WHERE code = ?', [mb_substr(trim((string)$_POST['nombre']), 0, 60) ?: 'Grupo', $g['code']]); $ok = 'Grupo guardado.'; }
    if ($a === 'borrar_grupo' && ($g = $grupoMio((string)($_POST['code'] ?? '')))) {
        n7q('DELETE FROM n7k_grupos WHERE code = ?', [$g['code']]); n7q('DELETE FROM n7k_sync WHERE code = ?', [$g['code']]); n7q('UPDATE nk_usuarios SET grupo = NULL WHERE grupo = ?', [$g['code']]);
        $ok = 'Grupo borrado. Sus kines quedaron sin grupo (podés pasarlos a otro desde Kines).';
    }
    // kines y admins
    if ($a === 'crear_kine') {
        $cid = $SUPER ? (int)($_POST['clinica'] ?? $CL) : $CL; $gr = (string)($_POST['grupo'] ?? ''); $gok = $gr === '' ? true : (bool)$grupoMio($gr);
        if (!$cid) $ok = 'Elegí la clínica.'; elseif (!$gok) $ok = 'Ese grupo no es de tu clínica.';
        else { [$uid, $err] = $crearUsuario($cid, (string)($_POST['nombre'] ?? ''), (string)($_POST['usuario'] ?? ''), (string)($_POST['rol'] ?? 'kine'), $gr ?: null);
            if ($uid) { $u = n7q('SELECT * FROM nk_usuarios WHERE id = ?', [$uid])->fetch(); $link = ['n' => $u['nombre'], 'u' => $u['usuario'], 'url' => $base . '#activar=' . nkInvitar($uid), 'adm' => $u['rol'] === 'admin']; $ok = "Cuenta de {$u['nombre']} creada. Que escanee el QR para crear su contraseña."; } else $ok = $err; }
    }
    if ($a === 'link_kine' && ($u = $usuMio($_POST['id'] ?? 0))) { $link = ['n' => $u['nombre'], 'u' => $u['usuario'], 'url' => $base . '#activar=' . nkInvitar((int)$u['id']), 'adm' => $u['rol'] === 'admin', 'reset' => (bool)$u['pass_hash']]; $ok = 'Link nuevo para ' . $u['nombre'] . ' (vale 7 días, una sola vez).'; }
    if ($a === 'grupo_kine' && ($u = $usuMio($_POST['id'] ?? 0))) { $gr = (string)($_POST['grupo'] ?? ''); if ($gr === '' || $grupoMio($gr)) { n7q('UPDATE nk_usuarios SET grupo = ? WHERE id = ?', [$gr ?: null, $u['id']]); $ok = $u['nombre'] . ($gr ? ' pasó de grupo.' : ' quedó sin grupo.'); } }
    if ($a === 'activo_kine' && ($u = $usuMio($_POST['id'] ?? 0)) && (!$ADM || (int)$u['id'] !== (int)$ADM['id'])) {
        $on = !empty($_POST['on']) ? 1 : 0; n7q('UPDATE nk_usuarios SET activo = ? WHERE id = ?', [$on, $u['id']]); if (!$on) n7q('DELETE FROM nk_tokens WHERE usuario_id = ?', [$u['id']]);
        $ok = $u['nombre'] . ($on ? ' volvió a tener acceso.' : ' quedó desactivado: ya no puede entrar.');
    }
    if ($a === 'borrar_kine' && ($u = $usuMio($_POST['id'] ?? 0)) && (!$ADM || (int)$u['id'] !== (int)$ADM['id'])) { n7q('DELETE FROM nk_tokens WHERE usuario_id = ?', [$u['id']]); if ($u['grupo']) n7q('DELETE FROM n7k_online2 WHERE nombre = ? AND grupo = ?', [$u['nombre'], substr(sha1('kinesa' . $u['grupo']), 0, 12)]); n7q('DELETE FROM nk_usuarios WHERE id = ?', [$u['id']]); $ok = 'Cuenta de ' . $u['nombre'] . ' borrada.'; }
    if ($a === 'espacios' && $CL) {
        $viejo = array_column(nkLayout($CL), null, 'id'); $nuevo = []; $ids = [];
        foreach ((array)($_POST['ar'] ?? []) as $r) {
            $id = (string)($r['id'] ?? ''); $n = mb_substr(trim((string)($r['n'] ?? '')), 0, 30);
            if (!empty($r['del']) || $n === '') continue;
            if ($id === '' || !isset($viejo[$id])) { do { $id = 'x' . substr(bin2hex(random_bytes(2)), 0, 3) . '-'; } while (isset($viejo[$id]) || in_array($id, $ids, true)); }
            $ids[] = $id; $u = mb_substr(trim((string)($r['u'] ?? '')), 0, 20) ?: $n;
            $nuevo[] = ['id' => $id, 'n' => $n, 'u' => $u, 'c' => max(1, min(40, (int)($r['c'] ?? 1))), 't' => ($r['t'] ?? 'i') === 'c' ? 'c' : 'i'];
            if (count($nuevo) >= 20) break;
        }
        if (!$nuevo) $ok = 'Tiene que quedar al menos un área.';
        else { n7q('UPDATE nk_clinicas SET layout = ? WHERE id = ?', [json_encode($nuevo, JSON_UNESCAPED_UNICODE), $CL]); $ok = 'Espacios guardados. Los kines los ven en la app en menos de un minuto.'; }
    }
    if ($a === 'equipos' && $CL) {
        $lug = array_keys(nkLugares(nkLayout($CL)));
        foreach ($lug as $l) { $v = mb_substr(trim(preg_replace('/\s+/', ' ', (string)($_POST['eq'][$l] ?? ''))), 0, 80);
            if ($v === '') n7q('DELETE FROM nk_lugares WHERE clinica_id = ? AND lugar = ?', [$CL, $l]); else n7q('INSERT INTO nk_lugares (clinica_id, lugar, equipos) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE equipos = VALUES(equipos)', [$CL, $l, $v]); }
        $ok = 'Equipos de los boxes guardados. Los kines los ven en la app en menos de un minuto.';
    }
    // pasar un paciente a otro kine del mismo grupo
    if ($a === 'pasar' && ($g = $grupoMio((string)($_POST['code'] ?? '')))) {
        $pid = (string)($_POST['pid'] ?? ''); $k = nkNorm((string)($_POST['k'] ?? ''), 20);
        $pdo = n7db(); $pdo->beginTransaction(); $row = n7q('SELECT data FROM n7k_sync WHERE code = ? FOR UPDATE', [$g['code']])->fetch();
        $ps = $row ? (json_decode($row['data'], true) ?: []) : []; $hecho = '';
        foreach ($ps as &$p) if ((string)($p['id'] ?? '') === $pid && $k !== '') { $p['k'] = $k; $p['u'] = $t; $p['_s'] = $t; $hecho = (string)($p['ap'] ?? ''); } unset($p);
        if ($hecho) { n7q('UPDATE n7k_sync SET data = ?, t = ? WHERE code = ?', [json_encode($ps, JSON_UNESCAPED_UNICODE), $t, $g['code']]); $ok = "{$hecho} pasó a {$k}."; }
        $pdo->commit();
    }
    if ($a === 'quitar_pac' && ($g = $grupoMio((string)($_POST['code'] ?? '')))) {   // sacar de la lista un paciente (ej: de un kine que ya no está)
        $pid = (string)($_POST['pid'] ?? '');
        $pdo = n7db(); $pdo->beginTransaction(); $row = n7q('SELECT data FROM n7k_sync WHERE code = ? FOR UPDATE', [$g['code']])->fetch();
        $ps = $row ? (json_decode($row['data'], true) ?: []) : []; $hecho = '';
        foreach ($ps as &$p) if ((string)($p['id'] ?? '') === $pid && empty($p['del'])) { $p['del'] = $t; $p['u'] = max((int)($p['u'] ?? 0), $t) + 1; $p['_s'] = $t; unset($p['rev'], $p['dx']); $hecho = (string)($p['ap'] ?? 'El paciente'); } unset($p);
        if ($hecho) { n7q('UPDATE n7k_sync SET data = ?, t = ? WHERE code = ?', [json_encode($ps, JSON_UNESCAPED_UNICODE), $t, $g['code']]); $ok = "{$hecho} se quitó de la lista."; }
        $pdo->commit();
    }
    if ($a === 'olvidar' && preg_match('/^[a-f0-9]{16}$/', (string)($_POST['dev'] ?? ''))) { n7q('DELETE FROM n7k_online2 WHERE dev = ?', [$_POST['dev']]); $ok = 'Dispositivo quitado de la lista.'; }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') { $_SESSION['nk_ok'] = $ok; $_SESSION['nk_link'] = $link; header('Location: /admin', true, 303); exit; }
if (!empty($_SESSION['nk_ok'])) { $ok = $_SESSION['nk_ok']; unset($_SESSION['nk_ok']); }
if (!empty($_SESSION['nk_link'])) { $link = $_SESSION['nk_link']; unset($_SESSION['nk_link']); }
// --- datos (solo lo de tu clínica; el superadmin elige clínica arriba)
$gmeta = []; foreach ($q('SELECT code, nombre, miembros, clinica_id FROM n7k_grupos' . ($CL ? ' WHERE clinica_id = ' . (int)$CL : '')) as $r) $gmeta[$r['code']] = ['n' => $r['nombre'], 'm' => [], 'cl' => (int)$r['clinica_id']];
$grupos = array_values(array_filter($q('SELECT code, data, t FROM n7k_sync ORDER BY t DESC LIMIT 500'), fn($g) => isset($gmeta[$g['code']]) || ($SUPER && !$CL)));
$gh = []; foreach ($grupos as $g) $gh[substr(sha1('kinesa' . $g['code']), 0, 12)] = $g['code'];
$dev = array_values(array_filter($q('SELECT dev, nombre, grupo, t, oculto, ua, ip FROM n7k_online2 ORDER BY t DESC LIMIT 500'), fn($r) => isset($gh[$r['grupo']]) || ($SUPER && !$CL)));
$est = fn($r) => ((!$r['oculto'] && $r['t'] > $t - 32000) || ($r['oculto'] && $r['t'] > $t - 180000)) ? 'on' : ($r['t'] > $t - 600000 ? 'aus' : 'off');   // al salir de la app queda verde 3 min
$LAY = nkLayout($CL ?: 0); $LUG = nkLugares($LAY);
$ICV = @filemtime(__DIR__ . '/img/iconos.svg') ?: 1;
$IC = fn($n, $c = '') => '<svg class="ki' . ($c ? ' ' . $c : '') . '" aria-hidden="true"><use href="/img/iconos.svg?v=' . $ICV . '#' . $n . '"/></svg>';
$EQK = [['/onda|diaterm|calor|termo|compresa|microonda/u', 'calor'], ['/^us$|ultra/u', 'us'], ['/tens|electro|corriente|interferen|^ems$|rusa/u', 'tens'], ['/l[aá]ser/u', 'laser'], ['/magnet/u', 'magneto'], ['/infrarr|^ir$|l[aá]mpara/u', 'infrarrojo'], ['/crio|fr[ií]o|hielo/u', 'crio'], ['/bici/u', 'bici'], ['/cinta/u', 'cinta'], ['/pesa|mancuern|gym/u', 'gym']];
$eqH = function ($t) use ($IC, $EQK) { $o = ''; foreach (preg_split('/\s*[·,;\/+]\s*|\s+y\s+/u', (string)$t, -1, PREG_SPLIT_NO_EMPTY) as $x) { $k = mb_strtolower(trim($x)); $ic = null; foreach ($EQK as [$r, $n]) if (preg_match($r, $k)) { $ic = $n; break; }
    $o .= $ic ? '<span class="eqi" title="' . htmlspecialchars($x) . '">' . $IC($ic) . '<small>' . htmlspecialchars($x) . '</small></span>' : '<span class="eqt">' . htmlspecialchars($x) . '</span>'; } return $o; };
$areaIco = fn($a) => $a['id'] === 'Magneto' ? 'magneto' : ($a['id'] === 'Gym' ? 'gym' : (preg_match('/camilla/iu', $a['n'] . $a['u']) ? 'camilla' : (preg_match('/gym|gimnas/iu', $a['n']) ? 'gym' : ($a['t'] === 'c' ? 'sala' : 'box'))));
$EQ = []; if ($CL) foreach ($q('SELECT lugar, equipos FROM nk_lugares WHERE clinica_id = ' . (int)$CL) as $r) $EQ[$r['lugar']] = $r['equipos'];
$usuarios = $q('SELECT * FROM nk_usuarios' . ($CL ? ' WHERE clinica_id = ' . (int)$CL : '') . ' ORDER BY rol, nombre');
$inv = fn($c, $n) => $base;
$avisos = $q('SELECT COUNT(*) n, MIN(cuando) prox FROM n7k_avisos'); $av = $avisos[0] ?? ['n' => 0, 'prox' => null];
$hoy0 = (int)(strtotime(gmdate('Y-m-d', time() - 3 * 3600) . ' 00:00:00 UTC') * 1000) + 3 * 3600000;
$tot = ['hoy' => 0, 'sala' => 0, 'sinevo' => 0, 'ter' => [], 'kine' => [], 'min' => []];
$gdet = [];
foreach ($grupos as $g) {
    $ps = array_filter(json_decode($g['data'], true) ?: [], fn($p) => empty($p['del']));
    $d = ['code' => $g['code'], 't' => (int)$g['t'], 'n' => 0, 'hoy' => 0, 'sala' => 0, 'sinevo' => 0, 'kines' => [], 'bytes' => strlen($g['data']), 'ps' => []];
    foreach ($ps as $p) {
        $d['n']++; $k = (string)($p['k'] ?? '—'); $d['kines'][$k] = ($d['kines'][$k] ?? 0) + 1;
        $esHoy = (int)($p['lleg'] ?? 0) >= $hoy0;
        if ($esHoy) { $d['hoy']++; $tot['hoy']++; $tot['kine'][$k] = ($tot['kine'][$k] ?? 0) + 1; }
        if (empty($p['sal'])) { $d['sala']++; $tot['sala']++; } elseif (empty($p['evo'])) { $d['sinevo']++; $tot['sinevo']++; }
        foreach ($p['ter'] ?? [] as $x) if ($esHoy) $tot['ter'][$x['n'] ?? '?'] = ($tot['ter'][$x['n'] ?? '?'] ?? 0) + 1;
        if ($esHoy && !empty($p['sal'])) $tot['min'][] = ((int)$p['sal'] - (int)$p['lleg']) / 60000;
        $d['ps'][] = $p;
    }
    usort($d['ps'], fn($a, $b) => (int)($b['lleg'] ?? 0) <=> (int)($a['lleg'] ?? 0));
    $gdet[] = $d;
}
arsort($tot['ter']); arsort($tot['kine']);
$sala = []; $pend = []; $evos = [];
foreach ($gdet as $d) foreach ($d['ps'] as $p) {
    if (!empty($p['evo'])) { if ((int)$p['evo'] >= $hoy0) $evos[] = $p; continue; }
    $p['_g'] = $d['code'];
    if (empty($p['sal'])) $sala[] = $p; elseif ((int)($p['lleg'] ?? 0) > $t - 3 * 86400000) $pend[] = $p;
}
$resto = function ($p) use ($t) { $m = PHP_INT_MAX; foreach ($p['ter'] ?? [] as $x) if (empty($x['saq']) && !empty($x['min'])) $m = min($m, (int)$x['ini'] + (int)round((float)$x['min'] * 60000) - $t); return $m; };
usort($sala, fn($a, $b) => $resto($a) <=> $resto($b)); usort($evos, fn($a, $b) => (int)$b['evo'] <=> (int)$a['evo']);
$act = [];   // por grupo|fisio: pacientes en sesión y último movimiento
foreach ($gdet as $d) foreach ($d['ps'] as $p) { $kk = substr(sha1('kinesa' . $d['code']), 0, 12) . '|' . mb_strtoupper((string)($p['k'] ?? ''));
    $act[$kk]['u'] = max($act[$kk]['u'] ?? 0, (int)($p['u'] ?? 0)); if (empty($p['sal']) && empty($p['evo'])) $act[$kk]['sala'][] = $p; if (!empty($p['sal']) && empty($p['evo'])) $act[$kk]['pend'] = ($act[$kk]['pend'] ?? 0) + 1; }
$fis = [];   // un renglón por fisio (su aparato más activo)
foreach ($dev as $r) { if ($r['t'] < $t - 12 * 3600000) continue; $k = $r['grupo'] . '|' . mb_strtoupper($r['nombre']); $e = $est($r); $rk = ['on' => 3, 'aus' => 2, 'off' => 1][$e];
    if (!isset($fis[$k]) || $rk > $fis[$k]['r'] || ($rk === $fis[$k]['r'] && $r['t'] > $fis[$k]['t'])) $fis[$k] = ['n' => $r['nombre'], 'g' => $r['grupo'], 'e' => $e, 'r' => $rk, 't' => (int)$r['t']]; }
uasort($fis, fn($a, $b) => [$b['r'], $b['t']] <=> [$a['r'], $a['t']]);
$ocup = []; foreach ($sala as $p) if (!empty($p['lug'])) $ocup[$p['lug']][] = $p;
$nomL = fn($l) => $LUG[$l]['nom'] ?? $l;
$prom = $tot['min'] ? round(array_sum($tot['min']) / count($tot['min'])) : '–';
$on = count(array_filter($dev, fn($r) => $est($r) === 'on')); $aus = count(array_filter($dev, fn($r) => $est($r) === 'aus'));
$csrf = n7csrf(); $mask = fn($c) => substr($c, 0, 3) . '··-··' . substr($c, -2);
?><!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Kinesa Admin</title>
<meta name="theme-color" content="#102228"><link rel="manifest" href="/manifest-admin.json?v=1"><link rel="icon" href="/admin-192.png?v=1"><link rel="apple-touch-icon" href="/admin-192.png?v=1"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="Kinesa Admin"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>
*{box-sizing:border-box;margin:0;padding:0}body{font:14px/1.35 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#eef3f2;color:#17302f}
header{background:#125b50;color:#fff;padding:14px 18px;display:flex;align-items:center;gap:10px}header img{width:34px}header h1{font-size:19px}header .s{margin-left:auto;font-size:12.5px;opacity:.85;text-align:right}
main{max-width:1100px;margin:0 auto;padding:16px;display:grid;gap:14px}
.kp{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}.kp div{background:#fff;border-radius:12px;padding:12px;box-shadow:0 1px 3px #0001}.kp b{display:block;font-size:26px;color:#125b50}.kp span{font-size:12px;color:#6b8584}
section{background:#fff;border-radius:14px;padding:14px;box-shadow:0 1px 3px #0001}section h2{font-size:15px;margin-bottom:10px;display:flex;gap:8px;align-items:center}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 6px;border-bottom:1px solid #eef1f1;font-size:13px;vertical-align:top}th{font-size:11.5px;color:#6b8584;text-transform:uppercase;letter-spacing:.4px}
.d{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}.d.on{background:#2e9e5b}.d.aus{background:#f0a020}.d.off{background:#e04848}
.chip{display:inline-block;background:#e3f3f2;color:#125b50;border-radius:7px;padding:2px 7px;font-weight:700;font-size:12px;margin:1px}
.mono{font-family:ui-monospace,monospace}.mut{color:#6b8584;font-size:12px}
button{border:0;border-radius:8px;padding:5px 10px;font-weight:700;font-size:12px;cursor:pointer;background:#fde4e4;color:#c03}
details summary{cursor:pointer;font-weight:700;color:#125b50;margin-top:4px}
.ok{background:#e3f6ea;color:#1d6b3c;border-radius:10px;padding:10px 12px;font-weight:600}
.bar{height:8px;background:#eef1f1;border-radius:5px;overflow:hidden;min-width:80px}.bar i{display:block;height:100%;background:#125b50}
.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:760px){.two{grid-template-columns:1fr}}
.tabs{display:flex;gap:6px;max-width:1100px;margin:12px auto 0;padding:0 16px;flex-wrap:wrap}.tabs a{background:#fff;color:#125b50;text-decoration:none;font-weight:800;padding:9px 14px;border-radius:11px;box-shadow:0 1px 3px #0001}.tabs a.on{background:#125b50;color:#fff}
.tab{display:none;gap:14px}.tab.on{display:grid}
.mg{display:grid;gap:6px}.m5{grid-template-columns:repeat(5,1fr)}.m6{grid-template-columns:repeat(6,1fr)}.m2{grid-template-columns:1fr 1fr}
.cel{border:2px solid #d4dfdf;border-radius:10px;padding:7px 6px;min-height:52px;text-align:center;background:#fff}.cel b{display:block;font-size:14px}.cel small{display:block;font-size:11px;font-weight:700;color:#8a4b12;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cel.oc{background:#fde9d6;border-color:#f3c79b}
@media(max-width:600px){.m5{grid-template-columns:repeat(3,1fr)}.m6{grid-template-columns:repeat(3,1fr)}}
.gpie{display:flex;align-items:center;gap:10px;justify-content:space-between;margin-top:10px;padding-top:8px;border-top:1px solid #eef1f1;flex-wrap:wrap}
.fg{display:grid;gap:8px}.fg input,.fg textarea{border:2px solid #d4dfdf;border-radius:10px;padding:10px;font:inherit;font-size:14px;width:100%}
button.prim{background:#125b50;color:#fff;padding:10px 14px;font-size:14px;justify-self:start}
.invs{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:8px}.inv{border:1.5px solid #e1e9e8;border-radius:12px;padding:10px;display:grid;gap:5px}
.inv .fila{display:flex;gap:5px;flex-wrap:wrap}.sec{background:#e3f3f2;color:#125b50;border-radius:8px;padding:6px 9px;font-weight:700;font-size:12px;text-decoration:none;border:0;cursor:pointer}
#qrO{position:fixed;inset:0;background:#000a;display:none;align-items:center;justify-content:center;z-index:50}#qrO>div{background:#fff;border-radius:16px;padding:18px;text-align:center;max-width:320px}
.fis{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:10px}.fi{border:1.5px solid #e1e9e8;border-radius:12px;padding:10px}.fi.on{border-color:#9fd6b4;background:#f4fbf6}.fi.aus{border-color:#f3c79b;background:#fffaf2}.fi.off{opacity:.7}
.fh{display:flex;align-items:center;gap:6px}.fh b{font-size:15px}.fh .mut{margin-left:auto}.fp{font-size:13px;margin:3px 0;display:flex;flex-wrap:wrap;gap:4px;align-items:center}
.fila3{grid-template-columns:repeat(auto-fit,minmax(170px,1fr));align-items:center}.fg select,.inl select{border:2px solid #d4dfdf;border-radius:10px;padding:9px;font:inherit;font-size:14px;background:#fff}
.inl{display:inline-flex;gap:4px;align-items:center;margin:1px}.inl input{border:1.5px solid #d4dfdf;border-radius:8px;padding:6px 8px;font:inherit}.acc2{white-space:nowrap}
.clsel{margin-left:14px}.clsel select{border:0;border-radius:9px;padding:7px 10px;font:inherit;font-weight:700;background:#ffffff22;color:#fff}.clsel option{color:#17302f}
.lnk{border:2px solid #9fd6b4;background:#f4fbf6}.lurl{background:#fff;border:1.5px dashed #9fd6b4;border-radius:9px;padding:9px;word-break:break-all;font-size:12.5px;-webkit-user-select:all;user-select:all}
.mapa2{padding:0;overflow:hidden}.mapa2>.mtit,.mapa2>.mg{margin-left:14px;margin-right:14px}.mapa2>.mg:last-child{margin-bottom:14px}
.mbanner{background:linear-gradient(110deg,#0d4a40 0%,#125b50 55%,#1c7a68 100%);background-size:cover;background-position:center;color:#fff;padding:18px 18px 16px;min-height:96px;display:flex;align-items:flex-end;position:relative}
.mbanner::after{content:"";position:absolute;right:18px;top:12px;width:70px;height:70px;background:url(logo.png) center/contain no-repeat;opacity:.18}
.mbanner h2{color:#fff;font-size:19px;margin:0}.mb2{font-size:13px;opacity:.92;margin-top:4px}.mb2 b{font-size:15px}
.mtit{display:flex;justify-content:space-between;align-items:center;font-weight:800;font-size:13px;margin:14px 0 6px;color:#17302f}
.cel{border:1.5px dashed #cfdcdb;border-radius:12px;padding:8px;min-height:62px;text-align:left;background:#fafcfc;transition:.2s;display:flex;flex-direction:column;gap:4px}
.cel .ct{display:flex;justify-content:space-between;align-items:center}.cel .ct b{font-size:15px;color:#6b8584}.lib{font-size:10.5px;color:#9fb3b1;font-weight:700}
.cel.oc{border:1.5px solid #9fd6c4;background:linear-gradient(160deg,#ffffff,#e6f5ef);box-shadow:0 2px 8px #125b5014}.cel.oc .ct b{color:#125b50}
.cel.pronto{border-color:#f0a020;background:linear-gradient(160deg,#fff,#fff3dd)}.cel.fin{border-color:#e9a08f;background:linear-gradient(160deg,#fff,#fff1ec);animation:celp 1.8s ease-in-out infinite alternate}@keyframes celp{to{box-shadow:0 0 0 3px #e9a08f55}}
.cp{display:flex;flex-wrap:wrap;gap:3px 5px;align-items:center}.cpn{font-weight:800;font-size:13px;color:#17302f}.cpk{font-size:10.5px;font-weight:800;background:#eee6ff;color:#6b3fc4;border-radius:6px;padding:1px 6px}
.cel .chip{font-size:11px;padding:1px 6px}.cnt{background:#125b50;color:#fff;border-radius:10px;font-size:11px;font-weight:800;padding:1px 7px}
.cel.sala{min-height:76px}.cel.sala.magneto.oc{background:linear-gradient(160deg,#fff,#efe6ff);border-color:#cdb8f3}.cel.sala.gym.oc{background:linear-gradient(160deg,#fff,#e8efff);border-color:#b9cbf4}
.eq{font-size:10.5px;font-weight:700;color:#4a6a68;background:#eef4f3;border-radius:6px;padding:2px 6px;align-self:flex-start;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.eqg{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:6px}.eqg label{display:flex;align-items:center;gap:6px;font-size:12.5px;font-weight:700;color:#4a6a68}.eqg label span{min-width:74px}.eqg input{flex:1;border:1.5px solid #d4dfdf;border-radius:8px;padding:7px 8px;font:inherit;font-weight:500;min-width:0}
.mind{grid-template-columns:repeat(auto-fill,minmax(118px,1fr))}.mcomp{grid-template-columns:repeat(auto-fill,minmax(220px,1fr))}
table.lay input,table.lay select{border:1.5px solid #d4dfdf;border-radius:8px;padding:7px 8px;font:inherit;width:100%}table.lay tr.nueva input{border-style:dashed}
.ki{width:1.2em;height:1.2em;vertical-align:-.24em;display:inline-block;flex:none;--ki2:currentColor;--kio:.2}
.mbanner h2 .ki{width:1.1em;height:1.1em}.mtit .ki{color:var(--v,#125b50)}
.eq{display:flex;flex-wrap:wrap;gap:3px;background:none!important;padding:0!important}
.eqi{display:inline-flex;align-items:center;gap:3px;background:#fff3ea;color:#c0532f;border-radius:7px;padding:2px 6px 2px 4px;font-size:11px;font-weight:700}.eqi .ki{width:15px;height:15px;--kio:.28}.eqi small{font-size:10.5px;color:#8a4a2c}
.eqt{display:inline-block;background:#eef4f3;color:#4a6a68;border-radius:7px;padding:2px 6px;font-size:10.5px;font-weight:700}
.kb{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:9px;background:linear-gradient(140deg,#e2f4ef,#cdebe3);color:#0f5a4c;flex:none;box-shadow:inset 0 0 0 1px #0f5a4c14}.kb .ki{width:18px;height:18px;vertical-align:0;--kio:.24}
.mtn{display:flex;align-items:center;gap:7px}.mtit .kb{width:24px;height:24px;border-radius:8px}.mtit .kb .ki{width:15px;height:15px}
.tabs a{display:inline-flex;align-items:center;gap:6px}.tabs a .ki{width:17px;height:17px;vertical-align:0;--kio:.22}
.vac{color:#9fb3b1;font-size:12px;font-weight:700;padding:4px 2px}.cel.sala{min-height:0!important}
.sig{display:block;font-size:10.5px;font-weight:700;color:#2b4c7e;margin-top:2px}
.tg{display:inline-block;border-radius:6px;padding:1px 7px;font-size:11.5px;font-weight:800}.tg.r{background:#fde4e4;color:#b43b30}.tg.a{background:#fff3dc;color:#9a6400}.tg.v{background:#e0f4ea;color:#17784a}.tg.b{background:#e6f0ff;color:#2b4c7e}
button .ki,summary .ki,.inv .ki,td .ki{width:16px;height:16px;vertical-align:-3px}.ib{padding:6px 8px!important}.ib .ki{width:17px;height:17px}
td.ord{white-space:nowrap}.mv{border:0;background:#eef4f3;color:#0f5a4c;border-radius:7px;width:26px;height:26px;font-size:11px;margin-right:3px;cursor:pointer}.mv:hover{background:#d6ebe5}
tr.movida td{animation:movF .7s ease-out}@keyframes movF{from{background:#e3f4ee}}
.fest{font-size:12px;font-weight:700;margin:1px 0 7px;color:#6b8584}.fest.on{color:#2e9e5b}.fest.aus{color:#c27a00}.fest.off{color:#b44a40}
.apa{display:inline-grid;grid-template-columns:auto 1fr;column-gap:6px;align-items:center}.apa .ki{grid-row:span 2;width:20px;height:20px;color:#0f5a4c}.apa small{color:#6b8584;font-size:11.5px}
.trd{display:flex;gap:10px;align-items:flex-end;overflow-x:auto;padding-bottom:4px}.trc{display:flex;flex-direction:column;align-items:center;gap:2px;min-width:64px;font-size:11.5px}.trc b{font-size:12px}.trc span{color:#17302f;font-weight:700}.trc small{color:#8a9b9a}
.trb{width:28px;height:90px;background:#eef4f3;border-radius:6px;display:flex;align-items:flex-end;overflow:hidden}.trb i{display:block;width:100%;background:linear-gradient(#1fa58c,#0f5a4c);border-radius:6px 6px 0 0}

.lqr{display:flex;gap:16px;align-items:center;flex-wrap:wrap}.qrin{background:#fff;border:1.5px solid #cfe5dc;border-radius:14px;padding:8px;line-height:0;flex:none}.qrin svg{width:210px;height:210px;display:block}
.lqt{flex:1;min-width:220px;display:grid;gap:8px}.lqp{font-size:15px}.lqt ol{padding-left:18px;display:grid;gap:3px;font-size:13.5px}
@media (max-width:700px){.lqr{flex-direction:column;align-items:stretch}.qrin{align-self:center}.qrin svg{width:min(70vw,260px);height:min(70vw,260px)}}
button.quitar{background:#fde4e4;color:#b42318;display:inline-flex;align-items:center;gap:5px}button.quitar:hover{background:#fbd0d0}
/* ===== Kinesa Admin: app instalable + diseño responsive ===== */
html{-webkit-text-size-adjust:100%}body{min-height:100dvh}
header{background:#102228;position:sticky;top:0;z-index:30;padding:calc(12px + env(safe-area-inset-top)) calc(18px + env(safe-area-inset-right)) 12px calc(18px + env(safe-area-inset-left));flex-wrap:wrap;box-shadow:0 2px 12px #0003}
header img{width:32px;height:auto}header .s{display:flex;flex-direction:column;align-items:flex-end;gap:1px}
.instalar{margin-left:auto;background:#e07a3a;color:#fff;border-radius:10px;padding:8px 12px;font-size:13px;display:inline-flex;align-items:center;gap:6px}.instalar[hidden]{display:none}.instalar:not([hidden])+.s{margin-left:10px}
.tabs{position:sticky;top:var(--hh,62px);z-index:20;background:#eef3f2;padding-top:10px;padding-bottom:6px;margin-top:0}
.tabs a{transition:background .15s,color .15s}.tabs a:hover{background:#e3f3f2}.tabs a.on:hover{background:#125b50}
section{overflow:hidden}.tab section{min-width:0}
button,.sec,select{min-height:34px}
@media (display-mode: standalone){.instalar{display:none!important}}
/* tablet */
@media (max-width:900px){main{padding:12px}.kp{grid-template-columns:repeat(3,1fr)}}
/* celular */
@media (max-width:700px){
 body{font-size:15px}
 header{padding:calc(10px + env(safe-area-inset-top)) 14px 10px;gap:8px}header h1{font-size:17px}header img{width:28px}
 header .s{font-size:12px}
 .clsel{order:5;flex-basis:100%;margin:2px 0 0}.clsel select{width:100%;padding:9px 10px;background:#ffffff1a}
 .instalar{padding:7px 10px;font-size:12px}
 /* solapas abajo, como app */
 .tabs{position:fixed;top:auto;bottom:0;left:0;right:0;margin:0;padding:6px 6px calc(6px + env(safe-area-inset-bottom));background:#102228;flex-wrap:nowrap;overflow-x:auto;gap:2px;box-shadow:0 -4px 16px #0003;scrollbar-width:none;justify-content:space-between}
 .tabs::-webkit-scrollbar{display:none}
 .tabs a{flex:1 1 0;min-width:0;flex-direction:column;gap:3px;background:none;color:#9fc4bd;box-shadow:none;padding:6px 2px;font-size:10.5px;font-weight:700;border-radius:12px;justify-content:center;letter-spacing:-.2px}
 .tabs a .tl{font-size:0;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tabs a .tl::after{content:attr(data-c);font-size:10.5px}
 .tabs a .ki{width:22px;height:22px}.tabs a.on{background:#ffffff14;color:#fff}.tabs a:hover{background:#ffffff0d}
 main{padding:10px 10px calc(86px + env(safe-area-inset-bottom));gap:10px}
 section{padding:12px;border-radius:14px}section h2{font-size:15px;flex-wrap:wrap}
 .kp{grid-template-columns:1fr 1fr;gap:8px}.kp b{font-size:22px}
 .two{gap:10px}.fis{grid-template-columns:1fr}
 .fg input,.fg select,.fg textarea,.inl input,.inl select,table.lay input,table.lay select,.eqg input{font-size:16px}
 .fila3{grid-template-columns:1fr}button.prim{justify-self:stretch;padding:13px}
 .mind{grid-template-columns:repeat(auto-fill,minmax(96px,1fr))}.mcomp{grid-template-columns:1fr}
 .mapa2>.mtit,.mapa2>.mg{margin-left:10px;margin-right:10px}
 .invs{grid-template-columns:1fr}
 .eqg{grid-template-columns:1fr}
 .gpie{flex-direction:column;align-items:stretch}
 #qrO>div{margin:16px}
 /* tablas → tarjetas */
 table.rt,table.rt tbody{display:block}
 table.rt tr.rh{display:none}
 table.rt tr{display:grid;grid-template-columns:1fr 1fr;gap:6px 12px;padding:10px 2px;border-bottom:1px solid #e6eeed}
 table.rt tr:last-child{border-bottom:0}
 table.rt td{display:block;border:0;padding:0;font-size:14px;min-width:0;overflow-wrap:anywhere}
 table.rt td[data-l]::before{content:attr(data-l);display:block;font-size:10.5px;font-weight:800;color:#8aa09e;text-transform:uppercase;letter-spacing:.4px;margin-bottom:2px}
 table.rt td:first-child{grid-column:1/-1;font-size:15px}table.rt td:first-child::before{display:none}
 table.rt td[colspan]{grid-column:1/-1}table.rt td[colspan]::before{display:none}
 table.rt td.acc2,table.rt td.full{grid-column:1/-1;white-space:normal}
 table.rt td.acc2 .inl{margin:2px 4px 2px 0}
 table.rt td:empty{display:none}
 table.lay.rt tr{grid-template-columns:1fr 1fr;background:#f6f9f9;border-radius:12px;padding:10px;margin-bottom:8px;border:0}
 table.lay.rt td.ord{grid-column:1/-1;display:flex;gap:4px}table.lay.rt td.ord::before{display:none}
 .trc{min-width:52px}
}
@media (max-width:380px){.kp b{font-size:20px}.tabs a .tl::after{font-size:9.5px}.tabs a .ki{width:20px;height:20px}}
</style></head><body>
<header><img src="logo.png" alt=""><h1>Kinesa · <?= $SUPER ? 'Superadmin' : 'Admin' ?></h1>
<?php if ($SUPER): ?><form method="get" class="clsel"><select name="cl" onchange="this.form.submit()"><option value="0">Todas las clínicas</option><?php foreach ($clinicas as $c): ?><option value="<?= (int)$c['id'] ?>"<?= $CL === (int)$c['id'] ? ' selected' : '' ?>><?= $h($c['nombre']) ?></option><?php endforeach; ?></select></form><?php else: ?><span class="clsel" style="font-weight:700"><?= $IC('clinica') ?> <?= $h($clNom) ?></span><?php endif; ?>
<button type="button" id="instalar" class="instalar" hidden><?= $IC('celular') ?> Instalar app</button>
<div class="s"><span class="quien"><?= $h($yo['nombre']) ?> · <a href="/admin?salir=1" style="color:#fff">salir</a></span><span class="mut" style="color:#fffb" id="vivo">en vivo</span></div></header>
<nav class="tabs"><a href="#consultorio"><?= $IC('consultorio') ?> <span class="tl" data-c="Inicio">Consultorio</span></a><a href="#resumen"><?= $IC('resumen') ?> <span class="tl" data-c="Resumen">Resumen</span></a><a href="#kines"><?= $IC('kine') ?> <span class="tl" data-c="Kines">Kines</span></a><a href="#grupos"><?= $IC('grupo') ?> <span class="tl" data-c="Grupos">Grupos</span></a><a href="#fisios"><?= $IC('celular') ?> <span class="tl" data-c="Aparatos">Dispositivos</span></a><?php if ($SUPER): ?><a href="#clinicas"><?= $IC('clinica') ?> <span class="tl" data-c="Clínicas">Clínicas</span></a><a href="#servidor"><?= $IC('servidor') ?> <span class="tl" data-c="Servidor">Servidor</span></a><?php endif; ?></nav>
<main>
<?php if ($ok): ?><div class="ok"><?= $h($ok) ?></div><?php endif; ?>
<?php if ($link): ?><section class="lnk"><h2><span class="kb"><?= $IC('link') ?></span> <?= !empty($link['reset']) ? 'Nueva contraseña para' : 'Cuenta de' ?> <?= $h($link['n']) ?> <span class="mut">· usuario «<?= $h($link['u']) ?>»</span></h2>
 <div class="lqr"><div class="qrin" data-qrin="<?= $h($link['url']) ?>"></div>
 <div class="lqt"><b class="lqp">Que <?= $h($link['n']) ?> escanee este QR con la cámara del celu</b>
 <ol class="mut"><li>Se abre Kinesa en su celu.</li><li><?= !empty($link['reset']) ? 'Elige su contraseña nueva.' : 'Crea su contraseña.' ?></li><li>Listo: entra con el usuario <b class="mono"><?= $h($link['u']) ?></b> <?= !empty($link['adm']) ? 'a la app y al panel de admin' : 'a la app' ?>.</li></ol>
 <details><summary>Ver el link</summary><div class="mono lurl" style="margin-top:6px"><?= $h($link['url']) ?></div></details></div></div>
 <div class="fila" style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px"><button type="button" class="sec" data-copy="<?= $h($link['url']) ?>"><?= $IC('copiar') ?> <span>Copiar link</span></button>
 <a class="sec" target="_blank" rel="noopener" href="https://wa.me/?text=<?= rawurlencode('Hola ' . $link['n'] . '! Tu cuenta de Kinesa: abrí este link en el celu y creá tu contraseña (usuario: ' . $link['u'] . '). ' . $link['url']) ?>">WhatsApp</a>
 <button type="button" class="sec" data-qr="<?= $h($link['url']) ?>">QR en grande</button></div>
 <p class="mut" style="margin-top:6px"><?= !empty($link['reset']) ? 'Con este link elige una contraseña nueva (la anterior deja de andar). ' : '' ?>Vale 7 días y sirve una sola vez. Guardalo ahora: no se vuelve a mostrar (si se pierde, generás otro).<?= !empty($link['adm']) ? ' Como es admin, después entra a ' . $h(preg_replace('#/index\.html$#', '/admin', $base)) . ' con su usuario.' : '' ?></p></section><?php endif; ?>
<div class="tab" id="consultorio">
<section><h2><span class="kb"><?= $IC('grupo') ?></span> Fisios ahora <span class="mut" style="font-weight:600">· <?= count(array_filter($fis, fn($f) => $f['e'] === 'on')) ?> usando la app</span></h2>
<div class="fis">
<?php foreach ($fis as $k => $f): $a = $act[$k] ?? []; $ss = $a['sala'] ?? []; $cn = $gh[$f['g']] ?? ''; ?>
 <div class="fi <?= $f['e'] ?>"><div class="fh"><span class="d <?= $f['e'] ?>"></span><b><?= $h($f['n'] ?: 'Sin nombre') ?></b><span class="mut"><?= $cn ? $h($gmeta[$cn]['n'] ?? 'grupo') : 'sin grupo' ?></span></div>
  <div class="fest <?= $f['e'] ?>"><?= ['on' => 'En la app ahora', 'aus' => 'Salió de la app ' . $h($hace($f['t'])), 'off' => 'Desconectado · ' . $h($hace($f['t']))][$f['e']] ?></div>
  <?php if ($ss): ?>
   <?php foreach ($ss as $p): ?><div class="fp"><b><?= $h($p['ap'] ?? '') ?></b><?= !empty($p['lug']) ? ' <span class="mut">' . $h($nomL($p['lug'])) . '</span>' : '' ?>
    <?php $hay = 0; foreach ($p['ter'] ?? [] as $x) { if (!empty($x['saq'])) continue; $hay = 1; if (!empty($x['min'])) echo '<span class="chip cd" data-fin="' . ((int)$x['ini'] + (int)round((float)$x['min'] * 60000)) . '" data-tot="' . (int)round((float)$x['min'] * 60000) . '">' . $h($x['n'] ?? '') . ' <b>…</b></span>'; else echo '<span class="chip">' . $h($x['n'] ?? '') . '</span>'; }
     if (!$hay) echo '<span class="mut">' . $IC('espera') . ' esperando</span>'; ?></div><?php endforeach; ?>
  <?php elseif ($cn): ?><div class="mut">Sin pacientes en sesión</div><?php endif; ?>
  <?php if (!empty($a['pend'])): ?><div class="mut" style="margin-top:4px"><?= $IC('pendiente') ?> <?= (int)$a['pend'] ?> sin evolucionar</div><?php endif; ?>
 </div>
<?php endforeach; if (!$fis): ?><div class="mut">Nadie abrió Kinesa en las últimas 12 horas.</div><?php endif; ?>
</div></section>
<section class="mapa2"><div class="mbanner"<?= is_file(__DIR__ . '/img/banner_consultorio.jpg') ? ' style="background-image:linear-gradient(90deg,#0d4a40ee 0%,#125b50aa 45%,#125b5000 100%),url(img/banner_consultorio.jpg?v=' . filemtime(__DIR__ . '/img/banner_consultorio.jpg') . ')"' : '' ?>>
 <div><h2>Consultorio ahora</h2><div class="mb2"><b><?= count($sala) ?></b> en sesión · <b><?= count(array_filter(array_keys($ocup), fn($k) => ($LUG[$k]['t'] ?? 'i') === 'i')) ?></b> espacios ocupados · <b><?= count($pend) ?></b> sin evolucionar</div></div></div>
<?php foreach ($LAY as $ar): $ls = array_keys(array_filter($LUG, fn($x) => $x['a'] === $ar['id'])); $nOc = count(array_filter($ls, fn($l) => !empty($ocup[$l]))); $comp = $ar['t'] === 'c'; ?>
 <div class="mtit"><span class="mtn"><span class="kb"><?= $IC($areaIco($ar)) ?></span><?= $h($ar['n']) ?><?= $comp ? ' <span class="mut" style="font-weight:600">· compartida</span>' : '' ?></span><span class="mut"><?= $comp ? array_sum(array_map(fn($l) => count($ocup[$l] ?? []), $ls)) . ' pacientes' : $nOc . '/' . count($ls) . ' ocupados' ?></span></div>
 <div class="mg <?= $comp ? 'mcomp' : 'mind' ?>">
 <?php foreach ($ls as $l): $ps = $ocup[$l] ?? [];
   $estado = ''; foreach ($ps as $p) { $r = $resto($p); if ($r <= 0) { $estado = ' fin'; break; } if ($r <= 120000) $estado = ' pronto'; } ?>
  <div class="cel<?= $ps ? ' oc' : '' ?><?= $estado ?><?= $comp ? ' sala' : '' ?><?= $l === 'Magneto' ? ' magneto' : '' ?>">
   <?php $solo = $comp && count($ls) === 1; ?><?php if ($solo && !$ps): ?><div class="vac">Sin pacientes aún</div><?php elseif (!$solo): ?><div class="ct"><b><?= $comp ? $h($LUG[$l]['num']) : $h($LUG[$l]['num']) ?></b><?php if (!$ps): ?><span class="lib">libre</span><?php elseif ($comp): ?><span class="cnt"><?= count($ps) ?></span><?php endif; ?></div><?php endif; ?>
   <?php if (!empty($EQ[$l])): ?><div class="eq"><?= $eqH($EQ[$l]) ?></div><?php endif; ?>
   <?php foreach ($ps as $p): $prox = null; foreach ($p['ter'] ?? [] as $x) if (empty($x['saq']) && !empty($x['min'])) { $fin = (int)$x['ini'] + (int)round((float)$x['min'] * 60000); if (!$prox || $fin < $prox[0]) $prox = [$fin, $x]; } ?>
    <div class="cp"><span class="cpn"><?= $h($p['ap'] ?? '') ?></span><?php if (!empty($p['k'])): ?><span class="cpk"><?= $h($p['k']) ?></span><?php endif; ?>
    <?php if ($prox): ?><span class="chip cd" data-fin="<?= $prox[0] ?>" data-tot="<?= (int)round((float)$prox[1]['min'] * 60000) ?>"><?= $h($prox[1]['n'] ?? '') ?> <b>…</b></span><?php elseif (!array_filter($p['ter'] ?? [], fn($x) => empty($x['saq']))): ?><span class="mut" style="font-size:11px"><?= $IC('espera') ?> esperando</span><?php endif; ?><?php if (!empty($p['sig'])): ?><span class="sig">sigue <?= $h(implode(' → ', array_map(fn($x) => $x['n'] ?? '', array_slice($p['sig'], 0, 3)))) ?></span><?php endif; ?></div>
   <?php endforeach; ?>
  </div>
 <?php endforeach; ?>
 </div>
<?php endforeach; ?>
<?php $sinL = array_filter($sala, fn($p) => empty($p['lug']) || !isset($LUG[$p['lug']])); if ($sinL): ?><div class="mtit"><span><?= $IC('ingresados') ?> Sin lugar</span><span class="mut"><?= count($sinL) ?></span></div><div class="mut" style="margin:0 14px 14px"><?= $h(implode(' · ', array_map(fn($p) => ($p['ap'] ?? '') . (!empty($p['k']) ? ' (' . $p['k'] . ')' : ''), $sinL))) ?></div><?php endif; ?>
</section>
<?php if ($CL): ?><section><details><summary style="font-size:15px"><?= $IC('lugares') ?> Espacios del consultorio <span class="mut" style="font-weight:600">· nombres, cantidad y salas nuevas</span></summary>
<form method="post" style="margin-top:10px"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="espacios">
<table class="lay"><tr><th style="width:64px">Orden</th><th>Área</th><th>Cada espacio se llama</th><th>Cantidad</th><th>Tipo</th><th>Quitar</th></tr>
<?php foreach (array_merge($LAY, [['id' => '', 'n' => '', 'u' => '', 'c' => 1, 't' => 'i'], ['id' => '', 'n' => '', 'u' => '', 'c' => 1, 't' => 'c']]) as $i => $ar): ?>
<tr<?= $ar['id'] === '' ? ' class="nueva"' : '' ?>><td class="ord"><button type="button" class="mv" data-d="-1" title="Subir">▲</button><button type="button" class="mv" data-d="1" title="Bajar">▼</button></td><td><input type="hidden" name="ar[<?= $i ?>][id]" value="<?= $h($ar['id']) ?>"><input name="ar[<?= $i ?>][n]" value="<?= $h($ar['n']) ?>" maxlength="30" placeholder="<?= $ar['id'] === '' ? '+ nueva área (ej: Pileta)' : '' ?>"></td>
<td><input name="ar[<?= $i ?>][u]" value="<?= $h($ar['u']) ?>" maxlength="20" placeholder="ej: Box, Camilla, Pileta"></td>
<td><input type="number" name="ar[<?= $i ?>][c]" value="<?= (int)$ar['c'] ?>" min="1" max="40" style="width:70px"></td>
<td><select name="ar[<?= $i ?>][t]"><option value="i"<?= $ar['t'] === 'i' ? ' selected' : '' ?>>Un paciente por espacio</option><option value="c"<?= $ar['t'] === 'c' ? ' selected' : '' ?>>Compartida (varios)</option></select></td>
<td><?= $ar['id'] !== '' ? '<input type="checkbox" name="ar[' . $i . '][del]" value="1">' : '' ?></td></tr>
<?php endforeach; ?></table>
<p class="mut" style="margin-top:6px">Ej.: «Boxes» con 15 espacios «Box» (un paciente cada uno) · «Magneto», 1 espacio, compartida. Si quitás un área con pacientes adentro, esos pacientes quedan «sin lugar».</p>
<button class="prim" style="margin-top:8px">Guardar espacios</button></form></details></section>
<section><details><summary style="font-size:15px"><?= $IC('equipo') ?> Equipos de cada espacio <span class="mut" style="font-weight:600">· aparatología fija (ej: Onda corta, US)</span></summary>
<form method="post" style="margin-top:10px"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="equipos">
<div class="eqg"><?php foreach ($LUG as $l => $x): ?>
 <label><span><?= $h($x['nom']) ?></span><input name="eq[<?= $h($l) ?>]" value="<?= $h($EQ[$l] ?? '') ?>" maxlength="80" placeholder="—"></label>
<?php endforeach; ?></div><button class="prim" style="margin-top:10px">Guardar equipos</button></form></details></section>
<?php elseif ($SUPER): ?><section class="mut">Para armar los espacios y cargar los equipos de una clínica, elegila arriba.</section><?php endif; ?>
<section><h2><span class="kb"><?= $IC('reloj') ?></span> En sesión</h2>
<table><tr><th>Paciente</th><th>Fisio</th><th>Lugar</th><th>Terapias</th><th>Llegó</th><th>En sesión</th><th>Pasar a</th></tr>
<?php foreach ($sala as $p): ?>
<tr><td><b><?= $h($p['ap'] ?? '') ?></b></td><td><span class="chip"><?= $h($p['k'] ?? '—') ?></span></td><td><?= !empty($p['lug']) ? $h($nomL($p['lug'])) : '<span class="mut">—</span>' ?></td>
<td><?php $hay = 0; foreach ($p['ter'] ?? [] as $x): if (!empty($x['saq'])) { echo '<span class="chip" style="opacity:.5;text-decoration:line-through">' . $h($x['n'] ?? '') . '</span>'; continue; } $hay = 1;
 if (!empty($x['min'])): ?><span class="chip cd" data-fin="<?= (int)$x['ini'] + (int)round((float)$x['min'] * 60000) ?>" data-tot="<?= (int)round((float)$x['min'] * 60000) ?>"><?= $h($x['n'] ?? '') ?> <b>…</b></span><?php else: ?><span class="chip"><?= $h($x['n'] ?? '') ?></span><?php endif; endforeach;
 if (!$hay) echo '<span class="mut">' . $IC('espera') . ' Esperando…</span>'; ?></td>
<td><?= $h(gmdate('H:i', (int)((int)($p['lleg'] ?? 0) / 1000) - 3 * 3600)) ?></td><td><b class="ses" data-t="<?= (int)($p['lleg'] ?? 0) ?>">…</b></td>
<td><?php $otros = array_filter($usuarios, fn($u) => $u['grupo'] === ($p['_g'] ?? '') && $u['activo'] && $u['nombre'] !== ($p['k'] ?? '')); if ($otros): ?><form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="pasar"><input type="hidden" name="code" value="<?= $h($p['_g']) ?>"><input type="hidden" name="pid" value="<?= $h((string)$p['id']) ?>"><select name="k" onchange="if(this.value&&confirm('¿Pasar a <?= $h($p['ap'] ?? '') ?> a '+this.value+'?'))this.form.submit();else this.value=''"><option value="">→</option><?php foreach ($otros as $u): ?><option><?= $h($u['nombre']) ?></option><?php endforeach; ?></select></form><?php endif; ?></td></tr>
<?php endforeach; if (!$sala): ?><tr><td colspan="7" class="mut">No hay pacientes en sesión ahora.</td></tr><?php endif; ?></table></section>
<section><h2><span class="kb"><?= $IC('pendiente') ?></span> SIN EVOLUCIONAR <span class="mut" style="font-weight:600">· <?= count($pend) ?></span></h2>
<table><tr><th>Paciente</th><th>Fisio</th><th>Horario</th><th>Terapias</th><th>Acciones</th></tr>
<?php foreach ($pend as $p): $kAct = array_filter($usuarios, fn($u) => $u['grupo'] === ($p['_g'] ?? '') && $u['activo']); $existe = (bool)array_filter($kAct, fn($u) => $u['nombre'] === ($p['k'] ?? '')); $otros = array_filter($kAct, fn($u) => $u['nombre'] !== ($p['k'] ?? '')); $apJ = $h(json_encode((string)($p['ap'] ?? ''), JSON_UNESCAPED_UNICODE)); ?><tr><td><b><?= $h($p['ap'] ?? '') ?></b></td><td><span class="chip"<?= $existe ? '' : ' style="background:#fde8e8;color:#b42318"' ?>><?= $h($p['k'] ?? '—') ?></span><?= $existe ? '' : ' <span class="mut" style="font-size:12px">ya no tiene cuenta</span>' ?></td><td><?= $h($fecha((int)$p['lleg'])) ?>–<?= $h(gmdate('H:i', (int)((int)$p['sal'] / 1000) - 3 * 3600)) ?></td>
<td><?php foreach ($p['ter'] ?? [] as $x) echo '<span class="chip">' . $h($x['n'] ?? '') . '</span>'; ?></td>
<td class="acc2"><?php if ($otros): ?><form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="pasar"><input type="hidden" name="code" value="<?= $h($p['_g']) ?>"><input type="hidden" name="pid" value="<?= $h((string)$p['id']) ?>"><select name="k" onchange="if(this.value&&confirm('¿Pasar a '+<?= $apJ ?>+' a '+this.value+'?'))this.form.submit();else this.value=''"><option value="">Pasar a…</option><?php foreach ($otros as $u): ?><option><?= $h($u['nombre']) ?></option><?php endforeach; ?></select></form><?php endif; ?>
<form method="post" class="inl" onsubmit="return confirm('¿Quitar a '+<?= $apJ ?>+' de la lista? Se borra también de los celus de los kines.')"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="quitar_pac"><input type="hidden" name="code" value="<?= $h($p['_g']) ?>"><input type="hidden" name="pid" value="<?= $h((string)$p['id']) ?>"><button class="sec quitar"><?= $IC('borrar') ?> Quitar</button></form></td></tr><?php endforeach; if (!$pend): ?><tr><td colspan="5" class="mut">Todo evolucionado.</td></tr><?php endif; ?></table></section>
<section><h2><span class="kb"><?= $IC('evolucionado') ?></span> EVOLUCIONADOS hoy <span class="mut" style="font-weight:600">· <?= count($evos) ?></span></h2>
<table><tr><th>Paciente</th><th>Fisio</th><th>Horario</th><th>Terapias</th><th>Evolucionado</th></tr>
<?php foreach ($evos as $p): ?><tr><td><b><?= $h($p['ap'] ?? '') ?></b></td><td><span class="chip"><?= $h($p['k'] ?? '—') ?></span></td><td><?= $h(gmdate('H:i', (int)((int)$p['lleg'] / 1000) - 3 * 3600)) ?>–<?= !empty($p['sal']) ? $h(gmdate('H:i', (int)((int)$p['sal'] / 1000) - 3 * 3600)) : '' ?></td>
<td><?php foreach ($p['ter'] ?? [] as $x) echo '<span class="chip">' . $h($x['n'] ?? '') . '</span>'; ?></td><td class="mut"><?= $h($hace((int)$p['evo'])) ?></td></tr><?php endforeach; if (!$evos): ?><tr><td colspan="5" class="mut">Todavía ninguno hoy.</td></tr><?php endif; ?></table></section>

</div>
<div class="tab" id="resumen">
<div class="kp">
 <div><b><?= $on ?></b><span><span class="d on"></span>usando la app ahora</span></div>
 <div><b><?= $aus ?></b><span><span class="d aus"></span>ausentes (≤10 min)</span></div>
 <div><b><?= count($dev) ?></b><span>dispositivos (7 días)</span></div>
 <div><b><?= count($grupos) ?></b><span>grupos sincronizados</span></div>
 <div><b><?= $tot['hoy'] ?></b><span>pacientes hoy (en grupos)</span></div>
 <div><b><?= $tot['sala'] ?></b><span>en sesión ahora</span></div>
 <div><b><?= $tot['sinevo'] ?></b><span>sin evolucionar</span></div>
 <div><b><?= $prom ?></b><span>min promedio por sesión</span></div>
 <div><b><?= (int)$av['n'] ?></b><span>avisos programados<?= $av['prox'] ? ' · próximo ' . $h(gmdate('H:i', (int)($av['prox'] / 1000) - 3 * 3600)) : '' ?></span></div>
</div>
<div class="two">
<section><h2><span class="kb"><?= $IC('grupo') ?></span> Fisios por pacientes hoy</h2>
<?php if (!$tot['kine']): ?><div class="mut">Todavía nada hoy.</div><?php endif; $mx = max([1] + array_values($tot['kine'])); foreach ($tot['kine'] as $k => $n): ?>
 <div style="display:flex;gap:10px;align-items:center;margin:5px 0"><b style="min-width:110px"><?= $h($k) ?></b><div class="bar" style="flex:1"><i style="width:<?= round(100 * $n / $mx) ?>%"></i></div><span><?= $n ?></span></div>
<?php endforeach; ?></section>
<section><h2><span class="kb"><?= $IC('terapias') ?></span> Terapias más usadas hoy</h2>
<?php if (!$tot['ter']): ?><div class="mut">Todavía nada hoy.</div><?php endif; $mx = max([1] + array_values($tot['ter'])); foreach ($tot['ter'] as $k => $n): ?>
 <div style="display:flex;gap:10px;align-items:center;margin:5px 0"><b style="min-width:110px"><?= $h($k) ?></b><div class="bar" style="flex:1"><i style="width:<?= round(100 * $n / $mx) ?>%;background:#f0a020"></i></div><span><?= $n ?></span></div>
<?php endforeach; ?></section>
</div>
</div>
<div class="tab" id="fisios">
<section><h2><span class="kb"><?= $IC('celular') ?></span> Dispositivos</h2>
<table><tr><th>Estado</th><th>Fisio</th><th>Aparato</th><th>IP · ubicación</th><th>Grupo</th><th>Última vez</th><th></th></tr>
<?php $geoN = 0; foreach ($dev as $r): $e = $est($r); $c = $gh[$r['grupo']] ?? ''; $ap = nkDispo($r['ua'] ?? null); $ip = (string)($r['ip'] ?? ''); $geo = $ip !== '' ? nkGeo($ip, $geoN < 3) : ''; if ($ip !== '' && $geo === '') $geoN++; ?>
<tr><td><span class="d <?= $e ?>"></span><?= ['on' => 'usando', 'aus' => 'ausente', 'off' => 'desconectado'][$e] ?></td><td><b><?= $h($r['nombre'] ?: '—') ?></b> <span class="mut mono"><?= $h(substr($r['dev'], 0, 6)) ?></span></td>
<td><span class="apa"><?= $IC($ap['i']) ?><b><?= $h($ap['t']) ?></b><small><?= $h($ap['n']) ?></small></span></td>
<td><?= $ip !== '' ? '<span class="mono">' . $h($ip) . '</span>' . ($geo !== '' ? '<br><small class="mut">' . $h($geo) . '</small>' : '') : '<span class="mut">— (se ve cuando vuelva a abrir la app)</span>' ?></td>
<td><?= $c ? '<span class="chip mono">' . $h($mask($c)) . '</span>' : ($r['grupo'] ? '<span class="mut">grupo borrado</span>' : '<span class="mut">sin sincronizar</span>') ?></td><td><?= $h($hace((int)$r['t'])) ?></td>
<td><form method="post" onsubmit="return confirm('¿Quitar este dispositivo de la lista?')"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="olvidar"><input type="hidden" name="dev" value="<?= $h($r['dev']) ?>"><button>Quitar</button></form></td></tr>
<?php endforeach; if (!$dev): ?><tr><td colspan="7" class="mut">Nadie abrió la app todavía.</td></tr><?php endif; ?></table></section>
</div>
<div class="tab" id="grupos">
<section><h2><span class="kb"><?= $IC('ingresar') ?></span> Crear grupo o turno</h2>
<form method="post" class="fg fila3"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="crear_grupo">
 <input name="nombre" placeholder="Nombre (ej: Turno mañana)" maxlength="60" required>
 <?php if ($SUPER && !$CL): ?><select name="clinica" required><option value="">Clínica…</option><?php foreach ($clinicas as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['nombre']) ?></option><?php endforeach; ?></select><?php endif; ?>
 <button class="prim">Crear grupo</button></form>
<p class="mut" style="margin-top:8px">Los kines de un mismo grupo ven los pacientes y los boxes de los demás. A cada kine lo sumás a un grupo desde la solapa <b>Kines</b>.</p></section>
<?php foreach ($gdet as $d): $gm = $gmeta[$d['code']] ?? null; $ks = array_values(array_filter($usuarios, fn($u) => $u['grupo'] === $d['code']));
 $gHash = substr(sha1('kinesa' . $d['code']), 0, 12); $enG = [];
 foreach ($dev as $r) if ($r['grupo'] === $gHash) { $kk = mb_strtoupper($r['nombre']); $e = $est($r); $rk = ['on' => 3, 'aus' => 2, 'off' => 1][$e]; if (!isset($enG[$kk]) || $rk > $enG[$kk]['r']) $enG[$kk] = ['e' => $e, 'r' => $rk, 't' => (int)$r['t']]; } ?>
<section class="gcard"><h2><span class="kb"><?= $IC('grupo') ?></span> <?= $h($gm['n'] ?? 'Grupo sin nombre') ?><?php if ($SUPER && !$CL && $gm && isset($clinicas[$gm['cl']])): ?> <span class="mut">· <?= $h($clinicas[$gm['cl']]['nombre']) ?></span><?php endif; ?></h2>
 <div class="invs">
 <?php foreach ($ks as $u): $eg = $enG[$u['nombre']] ?? null; $np = $d['kines'][$u['nombre']] ?? 0; ?>
  <div class="inv"><b><?= $IC($u['rol'] === 'admin' ? 'escudo' : 'kine') ?> <?= $h($u['nombre']) ?></b><small class="mut"><?php if (!$u['activo']): ?><span class="tg r">desactivado</span><?php elseif (!$u['pass_hash']): ?><span class="tg a">todavía no creó su contraseña</span><?php elseif ($eg): ?><span class="d <?= $eg['e'] ?>"></span><?= ['on' => 'usando la app', 'aus' => 'ausente', 'off' => 'desconectado'][$eg['e']] ?><?= $eg['e'] !== 'on' ? ' · ' . $h($hace($eg['t'])) : '' ?><?php else: ?>no abrió la app todavía<?php endif; ?> · <?= $np ?> paciente<?= $np === 1 ? '' : 's' ?></small></div>
 <?php endforeach; if (!$ks): ?><div class="mut">Sin kines todavía. Sumalos desde la solapa Kines.</div><?php endif; ?>
 </div>
 <details style="margin-top:8px"><summary>Ver pacientes (<?= count($d['ps']) ?>)</summary>
 <table style="margin-top:6px"><tr><th>Paciente</th><th>Fisio</th><th>Llegó</th><th>Salió</th><th>Lugar</th><th>Terapias</th><th>Estado</th></tr>
 <?php foreach (array_slice($d['ps'], 0, 150) as $p): ?>
 <tr><td><b><?= $h($p['ap'] ?? '') ?></b></td><td><?= $h($p['k'] ?? '—') ?></td><td><?= $h($fecha((int)($p['lleg'] ?? 0))) ?></td><td><?= !empty($p['sal']) ? $h($fecha((int)$p['sal'])) : '…' ?></td><td><?= $h($p['lug'] ?? '') ?></td>
 <td><?php foreach ($p['ter'] ?? [] as $x) echo '<span class="chip"' . (!empty($x['saq']) ? ' style="opacity:.55;text-decoration:line-through"' : '') . '>' . $h($x['n'] ?? '') . '</span>'; ?></td>
 <td><?= !empty($p['evo']) ? '<span class="tg v">evolucionado</span>' : (!empty($p['sal']) ? '<span class="tg a">sin evolucionar</span>' : '<span class="tg b">en sesión</span>') ?></td></tr>
 <?php endforeach; ?></table></details>
 <details style="margin-top:8px"><summary><?= $IC('lapiz') ?> Cambiar nombre</summary>
 <form method="post" class="fg fila3" style="margin-top:6px"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="renombrar_grupo"><input type="hidden" name="code" value="<?= $h($d['code']) ?>">
  <input name="nombre" value="<?= $h($gm['n'] ?? '') ?>" maxlength="60"><button class="prim">Guardar</button></form></details>
 <div class="gpie"><span class="mut"><?= $d['n'] ?> pacientes · <?= $d['hoy'] ?> hoy · <?= $d['sala'] ?> en sesión · <?= $d['sinevo'] ?> sin evolucionar · último cambio <?= $h($hace($d['t'])) ?></span>
 <form method="post" onsubmit="return confirm('¿Borrar el grupo «<?= $h($gm['n'] ?? 'sin nombre') ?>»? Sus kines quedan sin grupo.')"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="borrar_grupo"><input type="hidden" name="code" value="<?= $h($d['code']) ?>"><button><?= $IC('borrar') ?> Borrar grupo</button></form></div>
</section>
<?php endforeach; if (!$gdet): ?><section class="mut">Todavía no hay grupos.</section><?php endif; ?>
</div>
<div class="tab" id="kines">
<section><h2><span class="kb"><?= $IC('ingresar') ?></span> Nueva cuenta</h2>
<form method="post" class="fg fila3"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="crear_kine">
 <input name="nombre" placeholder="Nombre en la app (ej: JOACO)" maxlength="20" required>
 <input name="usuario" placeholder="Usuario para entrar (ej: joaco)" maxlength="30" autocapitalize="none">
 <?php if ($SUPER && !$CL): ?><select name="clinica" required><option value="">Clínica…</option><?php foreach ($clinicas as $c): ?><option value="<?= (int)$c['id'] ?>"><?= $h($c['nombre']) ?></option><?php endforeach; ?></select><?php endif; ?>
 <select name="grupo"><option value="">Sin grupo</option><?php foreach ($gmeta as $c => $gm): ?><option value="<?= $h($c) ?>"><?= $h($gm['n']) ?></option><?php endforeach; ?></select>
 <select name="rol"><option value="kine">Kine</option><option value="admin">Admin de la clínica</option></select>
 <button class="prim">Crear y generar link</button></form>
<p class="mut" style="margin-top:8px">Se genera un QR: el kine lo escanea con la cámara, crea su contraseña y ya entra con su usuario desde cualquier celu. Si se olvida la contraseña, tocá «QR nueva contraseña» en su cuenta. Vale 7 días y sirve una vez.</p></section>
<section><h2><span class="kb"><?= $IC('kine') ?></span> Cuentas <span class="mut" style="font-weight:600">· <?= count($usuarios) ?></span></h2>
<table><tr><th>Nombre</th><th>Usuario</th><th>Rol</th><th>Grupo</th><th>Estado</th><th></th></tr>
<?php foreach ($usuarios as $u): $esYo = $ADM && (int)$u['id'] === (int)$ADM['id']; ?>
<tr><td><b><?= $h($u['nombre']) ?></b><?= $SUPER && !$CL && isset($clinicas[(int)$u['clinica_id']]) ? '<div class="mut">' . $h($clinicas[(int)$u['clinica_id']]['nombre']) . '</div>' : '' ?></td><td class="mono"><?= $h($u['usuario']) ?></td><td><?= $u['rol'] === 'admin' ? $IC('escudo') . ' Admin' : $IC('kine') . ' Kine' ?></td>
<td><form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="grupo_kine"><input type="hidden" name="id" value="<?= (int)$u['id'] ?>">
 <select name="grupo" onchange="this.form.submit()"><option value="">Sin grupo</option><?php foreach ($gmeta as $c => $gm) if (!$SUPER || $CL || $gm['cl'] === (int)$u['clinica_id']): ?><option value="<?= $h($c) ?>"<?= $u['grupo'] === $c ? ' selected' : '' ?>><?= $h($gm['n']) ?></option><?php endif; ?></select></form></td>
<td class="mut"><?= !$u['activo'] ? '<span class="tg r">desactivado</span>' : (!$u['pass_hash'] ? '<span class="tg a">falta crear contraseña</span>' : ($u['ultimo'] ? 'entró ' . $h($hace((int)$u['ultimo'])) : 'nunca entró')) ?></td>
<td class="acc2">
 <form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="link_kine"><input type="hidden" name="id" value="<?= (int)$u['id'] ?>"><button class="sec"><?= $u['pass_hash'] ? $IC('llave') . ' QR nueva contraseña' : $IC('link') . ' QR para activar' ?></button></form>
 <?php if (!$esYo): ?><form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="activo_kine"><input type="hidden" name="id" value="<?= (int)$u['id'] ?>"><input type="hidden" name="on" value="<?= $u['activo'] ? 0 : 1 ?>"><button class="sec"><?= $u['activo'] ? 'Desactivar' : 'Activar' ?></button></form>
 <form method="post" class="inl" onsubmit="return confirm('¿Borrar la cuenta de <?= $h($u['nombre']) ?>?')"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="borrar_kine"><input type="hidden" name="id" value="<?= (int)$u['id'] ?>"><button class="ib" title="Borrar"><?= $IC('borrar') ?></button></form><?php endif; ?>
</td></tr>
<?php endforeach; if (!$usuarios): ?><tr><td colspan="6" class="mut">Todavía no hay cuentas.</td></tr><?php endif; ?></table></section>
</div>
<?php if ($SUPER): ?>
<div class="tab" id="clinicas">
<section><h2><span class="kb"><?= $IC('ingresar') ?></span> Nueva clínica</h2>
<form method="post" class="fg fila3"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="crear_clinica">
 <input name="nombre" placeholder="Nombre de la clínica (ej: Clínica Reina Fabiola)" maxlength="80" required>
 <input name="admin" placeholder="Admin: nombre en la app (opcional)" maxlength="20"><input name="usuario" placeholder="Admin: usuario (opcional)" maxlength="30" autocapitalize="none">
 <button class="prim">Crear clínica</button></form></section>
<section><h2><span class="kb"><?= $IC('clinica') ?></span> Clínicas</h2>
<table><tr><th>Nombre</th><th>Grupos</th><th>Cuentas</th><th></th></tr>
<?php foreach ($clinicas as $c): $cid = (int)$c['id']; $ng = (int)($q('SELECT COUNT(*) n FROM n7k_grupos WHERE clinica_id = ' . $cid)[0]['n'] ?? 0); $nu = (int)($q('SELECT COUNT(*) n FROM nk_usuarios WHERE clinica_id = ' . $cid)[0]['n'] ?? 0); ?>
<tr><td><form method="post" class="inl"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="renombrar_clinica"><input type="hidden" name="id" value="<?= $cid ?>"><input name="nombre" value="<?= $h($c['nombre']) ?>" maxlength="80" style="font-weight:700"> <button class="sec">Guardar</button></form></td>
<td><?= $ng ?></td><td><?= $nu ?></td>
<td class="acc2"><a class="sec" href="/admin?cl=<?= $cid ?>#consultorio">Ver</a>
 <form method="post" class="inl" onsubmit="return confirm('¿Borrar «<?= $h($c['nombre']) ?>» con TODOS sus grupos y cuentas?')"><input type="hidden" name="csrf" value="<?= $h($csrf) ?>"><input type="hidden" name="a" value="borrar_clinica"><input type="hidden" name="id" value="<?= $cid ?>"><button class="ib" title="Borrar"><?= $IC('borrar') ?></button></form></td></tr>
<?php endforeach; if (!$clinicas): ?><tr><td colspan="4" class="mut">Creá la primera clínica.</td></tr><?php endif; ?></table></section>
</div>
<?php
 // ---- recursos del servidor ----
 $fmt = fn($b) => $b >= 1073741824 ? number_format($b / 1073741824, 2, ',', '.') . ' GB' : ($b >= 1048576 ? number_format($b / 1048576, 1, ',', '.') . ' MB' : number_format($b / 1024, 0, ',', '.') . ' KB');
 $tb = []; try { $tb = $q("SELECT table_name n, COALESCE(data_length,0)+COALESCE(index_length,0) b, COALESCE(table_rows,0) r FROM information_schema.tables WHERE table_schema = DATABASE() ORDER BY b DESC"); } catch (Throwable $e) {}
 $dbT = array_sum(array_map(fn($x) => (int)$x['b'], $tb));
 $arch = 0; $nArch = 0; try { $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(__DIR__, FilesystemIterator::SKIP_DOTS)); foreach ($it as $f) { if (strpos($f->getPathname(), '/.git') !== false) continue; $arch += $f->getSize(); $nArch++; } } catch (Throwable $e) {}
 $tr = []; try { $tr = $q("SELECT dia, req, bin, bout FROM nk_trafico ORDER BY dia DESC LIMIT 14"); } catch (Throwable $e) {}
 $hoyT = $tr[0] ?? null; $sem = array_slice($tr, 0, 7); $semB = array_sum(array_map(fn($x) => (int)$x['bin'] + (int)$x['bout'], $sem)); $semR = array_sum(array_map(fn($x) => (int)$x['req'], $sem));
 $mxB = max(1, ...array_map(fn($x) => (int)$x['bin'] + (int)$x['bout'], $sem ?: [['bin' => 0, 'bout' => 0]]));
 $sy = []; try { $sy = $q("SELECT s.code, LENGTH(s.data) b, g.nombre FROM n7k_sync s LEFT JOIN n7k_grupos g ON g.code = s.code ORDER BY b DESC LIMIT 20"); } catch (Throwable $e) {}
 $ld = function_exists('sys_getloadavg') ? @sys_getloadavg() : null;
 $ndev = count(array_filter($dev, fn($r) => $est($r) !== 'off'));
?>
<div class="tab" id="servidor">
<section><h2><span class="kb"><?= $IC('servidor') ?></span> Recursos</h2>
<div class="kp">
 <div><b><?= $fmt($dbT) ?></b><span>base de datos · <?= count($tb) ?> tablas</span></div>
 <div><b><?= $fmt($arch) ?></b><span>archivos del sitio · <?= $nArch ?> archivos</span></div>
 <div><b><?= $hoyT ? $fmt((int)$hoyT['bin'] + (int)$hoyT['bout']) : '0 KB' ?></b><span>tráfico de la app hoy · <?= $hoyT ? number_format((int)$hoyT['req'], 0, ',', '.') : 0 ?> pedidos</span></div>
 <div><b><?= $fmt($semB) ?></b><span>tráfico últimos 7 días · <?= number_format($semR, 0, ',', '.') ?> pedidos</span></div>
</div>
<p class="mut" style="margin-top:10px">El tráfico cuenta lo que mandan y reciben los celus con la app (sincronizar, avisos, conectados). El total oficial del plan, con las visitas a la página, lo ves en Hostinger → Sitios web → kinesa.online.</p></section>
<section><h2><span class="kb"><?= $IC('resumen') ?></span> Tráfico por día</h2>
<?php if (!$sem): ?><div class="mut">Todavía no hay datos: se empiezan a contar desde esta versión.</div><?php else: ?>
<div class="trd"><?php foreach (array_reverse($sem) as $x): $b = (int)$x['bin'] + (int)$x['bout']; ?>
 <div class="trc"><div class="trb"><i style="height:<?= max(3, round(100 * $b / $mxB)) ?>%"></i></div><b><?= $fmt($b) ?></b><span><?= $h(substr($x['dia'], 8, 2) . '/' . substr($x['dia'], 5, 2)) ?></span><small><?= number_format((int)$x['req'], 0, ',', '.') ?> ped.</small></div>
<?php endforeach; ?></div>
<p class="mut" style="margin-top:8px">Promedio por pedido: <?= $semR ? $fmt($semB / $semR) : '—' ?> · aparatos con la app abierta ahora o hace poco: <?= $ndev ?>.</p><?php endif; ?></section>
<section><h2><span class="kb"><?= $IC('servidor') ?></span> Base de datos</h2>
<table><tr><th>Tabla</th><th>Para qué es</th><th>Filas</th><th>Tamaño</th></tr>
<?php $para = ['n7k_sync' => 'pacientes del día de cada grupo', 'n7k_online2' => 'aparatos conectados', 'n7k_avisos' => 'avisos al celu', 'nk_usuarios' => 'cuentas', 'nk_tokens' => 'sesiones abiertas', 'nk_clinicas' => 'clínicas y sus espacios', 'nk_lugares' => 'equipos de cada espacio', 'n7k_grupos' => 'grupos / turnos', 'n7_clave' => 'ajustes internos', 'nk_ipgeo' => 'ubicación de las IP', 'nk_trafico' => 'tráfico por día'];
 foreach ($tb as $x): ?><tr><td class="mono"><?= $h($x['n']) ?></td><td class="mut"><?= $h($para[$x['n']] ?? '') ?></td><td><?= number_format((int)$x['r'], 0, ',', '.') ?></td><td><?= $fmt((int)$x['b']) ?></td></tr><?php endforeach; ?></table>
<?php if ($sy): ?><p class="mut" style="margin:10px 0 4px">Datos de cada grupo (pacientes del día, se limpian solos):</p>
<table><?php foreach ($sy as $x): ?><tr><td><?= $h($x['nombre'] ?: 'grupo sin nombre') ?></td><td><?= $fmt((int)$x['b']) ?></td></tr><?php endforeach; ?></table><?php endif; ?></section>
<section><h2><span class="kb"><?= $IC('config') ?></span> Servidor web</h2>
<table>
<tr><td>PHP</td><td><?= $h(PHP_VERSION) ?></td></tr>
<tr><td>Memoria de esta página</td><td><?= $fmt(memory_get_peak_usage(true)) ?><?= ini_get('memory_limit') === '-1' ? ' (sin límite)' : ' de ' . $h((string)ini_get('memory_limit')) . ' permitidos' ?></td></tr>
<?php if (is_array($ld)): ?><tr><td>Carga del servidor (1 · 5 · 15 min)</td><td><?= $h(implode(' · ', array_map(fn($v) => number_format($v, 2, ',', '.'), $ld))) ?></td></tr><?php endif; ?>
<tr><td>Base de datos</td><td><?= $h((string)(n7db()->getAttribute(PDO::ATTR_SERVER_VERSION) ?? '')) ?></td></tr>
</table></section>
</div>
<?php endif; ?>
</main>
<div id="qrO" onclick="this.style.display='none'"><div><div id="qrC"></div><p class="mut" id="qrT" style="margin-top:8px;word-break:break-all"></p><p style="margin-top:8px;font-weight:700">Escaneá con la cámara del celu · tocá para cerrar</p></div></div>
<script src="qr.js"></script>
<script>
const off=<?= $t ?>-Date.now();const now=()=>Date.now()+off;
function tab(){const id=(location.hash||'#consultorio').slice(1);document.querySelectorAll('.tab').forEach(t=>t.classList.toggle('on',t.id===id));document.querySelectorAll('.tabs a').forEach(a=>a.classList.toggle('on',a.getAttribute('href')==='#'+id))}
addEventListener('hashchange',tab);tab();
function tic(){document.querySelectorAll('.ses').forEach(e=>{const s=Math.max(0,Math.floor((now()-(+e.dataset.t))/1000)),h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=s%60;e.textContent=(h?h+':'+String(m).padStart(2,'0'):m)+':'+String(x).padStart(2,'0')});document.querySelectorAll('.cd').forEach(e=>{const r=+e.dataset.fin-now(),tot=+e.dataset.tot,fr=Math.max(0,Math.min(1,r/tot));const b=e.querySelector('b');
 if(r<=0){const o=Math.floor(-r/1000);b.textContent='¡TIEMPO! +'+Math.floor(o/60)+':'+String(o%60).padStart(2,'0');e.style.background='#fff1ec';e.style.color='#c2604c'}else{const s=Math.ceil(r/1000);b.textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0');e.style.background='hsl('+Math.round(120*fr)+',60%,92%)';e.style.color='hsl('+Math.round(120*fr)+',70%,25%)'}})}
setInterval(tic,1000);tic();
document.addEventListener('click',e=>{const c=e.target.closest('[data-copy]');if(c){navigator.clipboard.writeText(c.dataset.copy).then(()=>{const sp=c.querySelector('span')||c;sp.textContent='¡Copiado!';setTimeout(()=>sp.textContent='Copiar link',1500)});}
 const q=e.target.closest('[data-qr]');if(q){const o=document.getElementById('qrO'),b=document.getElementById('qrC');b.innerHTML='';document.getElementById('qrT').textContent=q.dataset.qr;o.style.display='flex';
  if(window.qrcode){const qr=qrcode(0,'M');qr.addData(q.dataset.qr);qr.make();b.innerHTML=qr.createSvgTag({cellSize:6,margin:2})}else b.textContent='No se pudo cargar el QR'}});
let vivoBusy=0;async function vivo(){if(document.hidden||vivoBusy||document.getElementById('qrO').style.display==='flex')return;vivoBusy=1;try{const r=await fetch('/admin',{cache:'no-store',credentials:'same-origin'});if(!r.ok)throw 0;const d=new DOMParser().parseFromString(await r.text(),'text/html');
 if(!d.querySelector('.tabs')){location.reload();return}
 document.querySelectorAll('.tab').forEach(t=>{const n=d.getElementById(t.id);if(!n)return;if(t.contains(document.activeElement)&&/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName))return;if(t.querySelector('form[data-sucio]'))return;
  const abiertos=[...t.querySelectorAll('details')].map(x=>x.open);if(t.dataset.crudo!==n.innerHTML){t.dataset.crudo=n.innerHTML;t.innerHTML=n.innerHTML;etiquetar(t);t.querySelectorAll('details').forEach((x,i)=>{if(abiertos[i])x.open=true})}});
 const v=document.getElementById('vivo');if(v)v.textContent='en vivo · '+new Date().toLocaleTimeString('es-AR',{hour:'2-digit',minute:'2-digit',second:'2-digit'});tic()}catch(e){const v=document.getElementById('vivo');if(v)v.textContent='sin conexión, reintentando…'}vivoBusy=0}
// formularios a medio editar: no los pisa la actualización en vivo
document.addEventListener('input',e=>{const f=e.target.form;if(f)f.dataset.sucio=1});document.addEventListener('change',e=>{const f=e.target.form;if(f)f.dataset.sucio=1});
// mover áreas ▲▼
document.addEventListener('click',e=>{const b=e.target.closest('.mv');if(!b)return;const tr=b.closest('tr'),tb=tr.parentNode;const filas=[...tb.querySelectorAll('tr')].filter(x=>!x.querySelector('th'));const i=filas.indexOf(tr),j=i+(+b.dataset.d);if(j<0||j>=filas.length)return;
 if(+b.dataset.d<0)tb.insertBefore(tr,filas[j]);else tb.insertBefore(tr,filas[j].nextSibling);tr.classList.remove('movida');void tr.offsetWidth;tr.classList.add('movida');const f=tr.closest('form');if(f){f.dataset.sucio=1;const g=f.querySelector('.prim');if(g)g.textContent='Guardar espacios (cambiaste el orden)'}});

// ---- tablas → tarjetas en el celu: cada celda lleva el nombre de su columna
function etiquetar(raiz){(raiz||document).querySelectorAll('table').forEach(tb=>{const hr=[...tb.rows].find(r=>r.querySelector('th'));if(!hr){tb.classList.add('rt');return}
 tb.classList.add('rt');hr.classList.add('rh');const ls=[...hr.cells].map(c=>c.textContent.trim());
 [...tb.rows].forEach(r=>{if(r===hr)return;let i=0;[...r.cells].forEach(c=>{if(ls[i]&&!c.hasAttribute('colspan'))c.dataset.l=ls[i];else if(!ls[i])c.classList.add('full');i+=c.colSpan||1})})})}
etiquetar();
// QR del link nuevo, ya dibujado (sin tocar nada)
document.querySelectorAll('[data-qrin]').forEach(b=>{if(!window.qrcode){b.textContent='No se pudo cargar el QR';return}const qr=qrcode(0,'M');qr.addData(b.dataset.qrin);qr.make();b.innerHTML=qr.createSvgTag({cellSize:6,margin:2})});
// ---- alto del encabezado para que las solapas queden pegadas debajo
function altoHeader(){const h=document.querySelector('header');if(h)document.documentElement.style.setProperty('--hh',h.offsetHeight+'px')}
addEventListener('resize',altoHeader);altoHeader();
// ---- app instalable (separada de la app de los kines)
if('serviceWorker'in navigator)navigator.serviceWorker.register('/sw-admin.js',{scope:'/admin'}).catch(()=>{});
let instalarEv=null;addEventListener('beforeinstallprompt',e=>{e.preventDefault();instalarEv=e;const b=document.getElementById('instalar');if(b){b.hidden=false;altoHeader()}});
document.getElementById('instalar')?.addEventListener('click',async()=>{if(!instalarEv)return;instalarEv.prompt();try{await instalarEv.userChoice}catch(e){}instalarEv=null;document.getElementById('instalar').hidden=true;altoHeader()});
addEventListener('appinstalled',()=>{const b=document.getElementById('instalar');if(b)b.hidden=true;altoHeader()});
// la solapa elegida: al cambiar, arriba de todo
addEventListener('hashchange',()=>scrollTo({top:0}));
try{history.scrollRestoration='manual'}catch(e){}addEventListener('load',()=>setTimeout(()=>{const q=document.querySelector('[data-qrin]');if(q)q.scrollIntoView({block:'center'});else scrollTo(0,0)},0));
setInterval(vivo,2000);document.addEventListener('visibilitychange',()=>{if(!document.hidden)vivo()});
</script>
</body></html>
