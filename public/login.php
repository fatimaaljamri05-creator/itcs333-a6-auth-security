<?php
declare(strict_types=1);
// ITCS333 A6 starter — login page. See README rubric.
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $token = isset($_POST['csrf_token']) && is_string($_POST['csrf_token'])
        ? $_POST['csrf_token']
        : null;

    if (!csrf_validate($token)) {
        http_response_code(403);
        $error = 'Invalid or missing CSRF token. Please refresh and try again.';
    } else {
        $username = trim((string) ($_POST['username'] ?? ''));
        $password = (string) ($_POST['password'] ?? '');

        // Replace find_user_by_username() if ../src/users.php uses a different lookup helper/array
        $user = function_exists('find_user_by_username')
            ? find_user_by_username($username)
            : null;

        $hash = is_array($user)
            ? (string) ($user['password_hash'] ?? $user['password'] ?? '')
            : '';

        if ($username === '' || $password === '' || $hash === '' || !password_verify($password, $hash)) {
            $error = 'Invalid username or password.';
        } else {
            session_regenerate_id(true);
            $_SESSION['user_id'] = $user['id'] ?? $username;
            $_SESSION['user'] = [
                'id' => $user['id'] ?? $username,
                'username' => (string) ($user['username'] ?? $username),
            ];

            header('Location: dashboard.php', true, 303);
            exit;
        }
    }
}

$csrfToken = htmlspecialchars(csrf_token(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Login</title></head>
<body>
  <h1>Login</h1>
  <?php if ($error !== null): ?>
    <p role="alert"><?= htmlspecialchars($error, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="login.php">
    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Login</button>
  </form>
</body></html>