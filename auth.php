<?php
// Kinesa · cuentas de la app (kines y admins)
//   POST auth.php?a=login   {usuario, clave}  → {token, yo}
//   POST auth.php?a=activar {inv, clave}      → {token, yo}   (link de invitación o de nueva contraseña)
//   POST auth.php?a=yo                        → {yo}          (con el encabezado X-Kinesa-Token)
//   POST auth.php?a=salir                     → cierra esta sesión
declare(strict_types=1);
require __DIR__ . '/lib.php';
if ($_SERVER['REQUEST_METHOD'] !== 'POST') n7json(405, ['error' => 'Método inválido.']);
$a = (string)($_GET['a'] ?? '');
$b = json_decode((string)file_get_contents('php://input'), true) ?: [];
if ($a === 'login') {
    [$fk, $fallos] = nkFallos('login');
    if (count($fallos) >= 10) n7json(429, ['error' => 'Demasiados intentos. Esperá 15 minutos.']);
    $u = n7q('SELECT * FROM nk_usuarios WHERE usuario = ?', [nkUsuarioSlug((string)($b['usuario'] ?? ''))])->fetch() ?: null;
    if (!$u || !$u['pass_hash'] || !password_verify((string)($b['clave'] ?? ''), $u['pass_hash'])) { $fallos[] = time(); @file_put_contents($fk, json_encode($fallos)); usleep(600000); n7json(401, ['error' => 'Usuario o contraseña incorrectos.']); }
    if (!$u['activo']) n7json(403, ['error' => 'Tu cuenta está desactivada. Hablá con el admin de tu clínica.']);
    n7json(200, ['token' => nkTokenNuevo((int)$u['id']), 'yo' => nkYoPublico($u)]);
}
if ($a === 'activar') {
    $inv = preg_replace('/[^a-f0-9]/', '', (string)($b['inv'] ?? '')); $c = (string)($b['clave'] ?? '');
    $u = strlen($inv) === 32 ? (n7q('SELECT * FROM nk_usuarios WHERE inv_hash = ?', [hash('sha256', $inv)])->fetch() ?: null) : null;
    if (!$u || (int)$u['inv_exp'] < nkAhora()) n7json(400, ['error' => 'Este link ya se usó o venció. Pedile uno nuevo al admin.']);
    if (!$u['activo']) n7json(403, ['error' => 'Tu cuenta está desactivada.']);
    if (mb_strlen($c) < 6) n7json(400, ['error' => 'La contraseña tiene que tener al menos 6 caracteres.']);
    n7q('UPDATE nk_usuarios SET pass_hash = ?, inv_hash = NULL, inv_exp = NULL WHERE id = ?', [password_hash($c, PASSWORD_DEFAULT), $u['id']]);
    n7q('DELETE FROM nk_tokens WHERE usuario_id = ?', [$u['id']]);   // contraseña nueva: se cierran las sesiones viejas
    n7json(200, ['token' => nkTokenNuevo((int)$u['id']), 'yo' => nkYoPublico($u)]);
}
if ($a === 'invitacion') {   // para mostrar «Hola JOACO» antes de crear la contraseña
    $inv = preg_replace('/[^a-f0-9]/', '', (string)($b['inv'] ?? ''));
    $u = strlen($inv) === 32 ? (n7q('SELECT u.nombre, u.usuario, u.inv_exp, c.nombre AS clinica FROM nk_usuarios u LEFT JOIN nk_clinicas c ON c.id = u.clinica_id WHERE u.inv_hash = ?', [hash('sha256', $inv)])->fetch() ?: null) : null;
    if (!$u || (int)$u['inv_exp'] < nkAhora()) n7json(400, ['error' => 'Este link ya se usó o venció. Pedile uno nuevo al admin.']);
    n7json(200, ['nombre' => $u['nombre'], 'usuario' => $u['usuario'], 'clinica' => $u['clinica']]);
}
if ($a === 'yo') { $u = nkYo(); n7json(200, ['yo' => nkYoPublico($u)]); }
if ($a === 'salir') { $tok = (string)($_SERVER['HTTP_X_KINESA_TOKEN'] ?? ''); if (strlen($tok) === 64) n7q('DELETE FROM nk_tokens WHERE hash = ?', [hash('sha256', $tok)]); n7json(200, ['ok' => true]); }
n7json(404, ['error' => 'No existe.']);
