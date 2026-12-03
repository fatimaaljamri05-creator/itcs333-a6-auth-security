<?php
declare(strict_types=1);

/**
 * ITCS333 A6 starter — implement CSRF token helpers.
 * A token is stored in the session and required on state-changing POSTs.
 */

const CSRF_SESSION_KEY = '_csrf_token';

function csrf_token(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }

    if (
        !isset($_SESSION[CSRF_SESSION_KEY]) ||
        !is_string($_SESSION[CSRF_SESSION_KEY]) ||
        $_SESSION[CSRF_SESSION_KEY] === ''
    ) {
        $_SESSION[CSRF_SESSION_KEY] = bin2hex(random_bytes(32));
    }

    return $_SESSION[CSRF_SESSION_KEY];
}

function csrf_validate(?string $token): bool
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        session_start();
    }

    if (
        $token === null ||
        $token === '' ||
        !isset($_SESSION[CSRF_SESSION_KEY]) ||
        !is_string($_SESSION[CSRF_SESSION_KEY]) ||
        $_SESSION[CSRF_SESSION_KEY] === ''
    ) {
        return false;
    }

    return hash_equals($_SESSION[CSRF_SESSION_KEY], $token);
}