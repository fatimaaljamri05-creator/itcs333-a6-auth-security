<?php
declare(strict_types=1);
// ITCS333 A6 starter — protected dashboard. See README rubric.
session_start();

$user = $_SESSION['user'] ?? null;

if (!is_array($user) && !is_string($user)) {
    header('Location: login.php', true, 302);
    exit;
}

$displayName = is_array($user)
    ? (string) ($user['username'] ?? $user['name'] ?? $user['email'] ?? 'User')
    : $user;

$safeName = htmlspecialchars($displayName, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Dashboard</title></head>
<body>
  <h1>Dashboard</h1>
  <p>Welcome, <?= $safeName ?>.</p>
  <p><a href="logout.php">Logout</a></p>
</body></html>