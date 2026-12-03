<?php
declare(strict_types=1);
// ITCS333 A6 starter — registration page. See README rubric.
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

        if ($username === '' || strlen($username) < 3 || strlen($username) > 50) {
            $error = 'Username must be between 3 and 50 characters.';
        } elseif (!preg_match('/^[A-Za-z0-9_.-]+$/', $username)) {
            $error = 'Username may only contain letters, numbers, underscores, dots, and hyphens.';
        } elseif (strlen($password) < 8) {
            $error = 'Password must be at least 8 characters long.';
        } else {
            $hash = password_hash($password, PASSWORD_DEFAULT);

            // Replace create_user() / find_user_by_username() if ../src/users.php uses different helpers
            $existing = function_exists('find_user_by_username')
                ? find_user_by_username($username)
                : null;

            if ($existing !== null) {
                $error = 'That username is already taken.';
            } elseif (function_exists('create_user')) {
                $created = create_user($username, $hash);
                if ($created === false) {
                    $error = 'Unable to create account. Please try again.';
                } else {
                    header('Location: login.php', true, 303);
                    exit;
                }
            } else {
                $error = 'User creation helper is not configured in users.php.';
            }
        }
    }
}

$csrfToken = htmlspecialchars(csrf_token(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$prefillUsername = htmlspecialchars((string) ($_POST['username'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== null): ?>
    <p role="alert"><?= htmlspecialchars($error, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></p>
  <?php endif; ?>
  <form method="post" action="register.php">
    <input type="hidden" name="csrf_token" value="<?= $csrfToken ?>">
    <label>Username <input name="username" value="<?= $prefillUsername ?>" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
  <p><a href="login.php">Already have an account? Login</a></p>
</body></html>