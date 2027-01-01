<?php

declare(strict_types=1);

namespace Wkvs\Essentials;

class User
{
    private static function handleError(
        int $httpCode,
        string $message,
        bool $throwException,
        bool $json = false
    ): void {
        if ($throwException) {
            throw new WkvsException($httpCode, $message);
        }

        http_response_code($httpCode);
        if (!headers_sent()) {
            header($json ? 'Content-Type: application/json; charset=utf-8' : 'Content-Type: text/plain; charset=utf-8');
        }

        if ($json) {
            echo json_encode(['success' => false, 'message' => $message], JSON_UNESCAPED_UNICODE);
        } else {
            echo $message;
        }
        exit;
    }

    public static function shouldUseSecureCookie(?bool $allowInsecureLanHttp = null): bool
    {
        if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
            return true;
        }

        if ((int) ($_SERVER['SERVER_PORT'] ?? 0) === 443) {
            return true;
        }

        $forwardedProto = $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '';
        if (is_string($forwardedProto) && $forwardedProto !== '') {
            $firstProto = strtolower(trim(explode(',', $forwardedProto, 2)[0]));
            if ($firstProto === 'https') {
                return true;
            }
        }

        if ($allowInsecureLanHttp === null) {
            $rawFlag = $_ENV['ALLOW_INSECURE_LAN_HTTP']
                ?? $_SERVER['ALLOW_INSECURE_LAN_HTTP']
                ?? getenv('ALLOW_INSECURE_LAN_HTTP')
                ?? false;

            if (is_bool($rawFlag)) {
                $allowInsecureLanHttp = $rawFlag;
            } elseif (is_string($rawFlag) || is_int($rawFlag)) {
                $allowInsecureLanHttp = in_array(
                    strtolower(trim((string) $rawFlag)),
                    ['1', 'true', 'yes', 'on'],
                    true
                );
            } else {
                $allowInsecureLanHttp = false;
            }
        }

        if (!$allowInsecureLanHttp) {
            return true;
        }

        $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '';
        if (!is_string($remoteAddr) || !self::isLocalIp($remoteAddr)) {
            return true;
        }

        $rawHost = $_SERVER['HTTP_HOST'] ?? '';
        if (!is_string($rawHost) || trim($rawHost) === '') {
            return true;
        }

        $parsedHost = parse_url('http://' . trim($rawHost), PHP_URL_HOST);
        if (!is_string($parsedHost) || $parsedHost === '') {
            return true;
        }

        $host = strtolower(rtrim(trim($parsedHost, '[]'), '.'));
        if ($host === '' || !self::isLocalHost($host)) {
            return true;
        }

        return false;
    }

    private static function isLocalIp(string $ip): bool
    {
        $bin = @inet_pton($ip);
        if ($bin === false) {
            return false;
        }

        // Unwrap IPv4-mapped IPv6 addresses (::ffff:0:0/96)
        if (strlen($bin) === 16) {
            if (substr($bin, 0, 10) === str_repeat("\x00", 10) && substr($bin, 10, 2) === "\xff\xff") {
                $bin = substr($bin, 12, 4);
            } else {
                // ::1 (loopback)
                if ($bin === str_repeat("\x00", 15) . "\x01") {
                    return true;
                }
                // fc00::/7 (Unique Local Address)
                if ((ord($bin[0]) & 0xfe) === 0xfc) {
                    return true;
                }
                // fe80::/10 (Link-Local)
                if (ord($bin[0]) === 0xfe && (ord($bin[1]) & 0xc0) === 0x80) {
                    return true;
                }

                return false;
            }
        }

        if (strlen($bin) !== 4) {
            return false;
        }

        $b0 = ord($bin[0]);
        $b1 = ord($bin[1]);

        // 127.0.0.0/8 (loopback)
        if ($b0 === 127) {
            return true;
        }
        // 10.0.0.0/8 (RFC 1918)
        if ($b0 === 10) {
            return true;
        }
        // 172.16.0.0/12 (RFC 1918)
        if ($b0 === 172 && $b1 >= 16 && $b1 <= 31) {
            return true;
        }
        // 192.168.0.0/16 (RFC 1918)
        if ($b0 === 192 && $b1 === 168) {
            return true;
        }
        // 169.254.0.0/16 (link-local)
        if ($b0 === 169 && $b1 === 254) {
            return true;
        }

        return false;
    }

    private static function isLocalHost(string $host): bool
    {
        if (
            $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.lan')
            || str_ends_with($host, '.internal')
        ) {
            return true;
        }

        if (self::isLocalIp($host)) {
            return true;
        }

        // Single-label hostname (no dots or colons)
        if (!str_contains($host, '.') && !str_contains($host, ':')) {
            return preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $host) === 1;
        }

        return false;
    }

    public static function deleteSession(): void
    {
        if (session_status() === PHP_SESSION_NONE) {
            return;
        }

        $_SESSION = [];

        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', [
                'expires'  => time() - 42000,
                'path'     => $params['path'] ?? '/',
                'domain'   => $params['domain'] ?? '',
                'secure'   => (bool) ($params['secure'] ?? self::shouldUseSecureCookie()),
                'httponly' => (bool) ($params['httponly'] ?? true),
                'samesite' => $params['samesite'] ?? 'Lax',
            ]);
        }

        session_destroy();
    }

    public static function iniWkvsSession(
        bool $set_csrf = false,
        string $session_name_addition = '',
        bool $regenerate = false,
        bool $set_public_csrf = false
    ): void {
        if (session_status() === PHP_SESSION_NONE) {
            session_name('wkvs_cookie' . ($session_name_addition !== '' ? '_' . $session_name_addition : ''));

            session_set_cookie_params([
                'lifetime' => 0,
                'path'     => '/',
                'domain'   => '',
                'secure'   => self::shouldUseSecureCookie(),
                'httponly' => true,
                'samesite' => 'Lax',
            ]);

            session_start();
        }

        if ($regenerate) {
            session_regenerate_id(true);
        }

        if ($set_csrf && (empty($_SESSION['csrf_token']) || !is_string($_SESSION['csrf_token']))) {
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        }

        if ($set_public_csrf && (empty($_SESSION['public_csrf_token']) || !is_string($_SESSION['public_csrf_token']))) {
            $_SESSION['public_csrf_token'] = bin2hex(random_bytes(32));
        }
    }

    public static function rotateCsrfToken(): string
    {
        if (session_status() === PHP_SESSION_NONE) {
            self::iniWkvsSession();
        }

        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        return $_SESSION['csrf_token'];
    }

    public static function getPublicCsrfToken(): string
    {
        if (session_status() === PHP_SESSION_NONE) {
            self::iniWkvsSession(false, '', false, true);
        }

        if (empty($_SESSION['public_csrf_token']) || !is_string($_SESSION['public_csrf_token'])) {
            $_SESSION['public_csrf_token'] = bin2hex(random_bytes(32));
        }

        return $_SESSION['public_csrf_token'];
    }

    public static function verifyCsrf(bool $throwException = true, bool $json = false): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            self::handleError(405, 'Access Denied: Invalid Request Type.', $throwException, $json);
        }

        $sessionToken = $_SESSION['csrf_token'] ?? null;
        $requestToken = $_POST['csrf_token'] ?? null;

        if (
            !is_string($sessionToken) || $sessionToken === '' ||
            !is_string($requestToken) || $requestToken === '' ||
            !hash_equals($sessionToken, $requestToken)
        ) {
            self::handleError(403, 'Access Denied: Invalid CSRF Token.', $throwException, $json);
        }
    }

    public static function verifyDeleteCsrf(array $_DELETE, bool $throwException = true, bool $json = false): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'DELETE') {
            self::handleError(405, 'Access Denied: Invalid Request Type.', $throwException, $json);
        }

        $sessionToken = $_SESSION['csrf_token'] ?? null;
        $requestToken = $_DELETE['csrf_token'] ?? null;

        if (
            !is_string($sessionToken) || $sessionToken === '' ||
            !is_string($requestToken) || $requestToken === '' ||
            !hash_equals($sessionToken, $requestToken)
        ) {
            self::handleError(403, 'Access Denied: Invalid CSRF Token.', $throwException, $json);
        }
    }

    public static function verifyPublicCsrf(
        bool $allowAuthTokenFallback = false,
        bool $throwException = true,
        bool $json = false
    ): void {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            self::handleError(405, 'Access Denied: Invalid Request Type.', $throwException, $json);
        }

        $publicSessionToken = $_SESSION['public_csrf_token'] ?? null;
        $publicRequestToken = $_POST['public_csrf_token'] ?? null;

        if (
            is_string($publicSessionToken) && $publicSessionToken !== '' &&
            is_string($publicRequestToken) && $publicRequestToken !== '' &&
            hash_equals($publicSessionToken, $publicRequestToken)
        ) {
            return;
        }

        if ($allowAuthTokenFallback) {
            $authSessionToken = $_SESSION['csrf_token'] ?? null;
            $authRequestToken = $_POST['csrf_token'] ?? null;

            if (
                is_string($authSessionToken) && $authSessionToken !== '' &&
                is_string($authRequestToken) && $authRequestToken !== '' &&
                hash_equals($authSessionToken, $authRequestToken)
            ) {
                return;
            }
        }

        self::handleError(403, 'Access Denied: Invalid CSRF Token.', $throwException, $json);
    }

    public static function checkUserPermission(
        string $type,
        bool $return = false,
        bool $throwException = true,
        bool $json = false
    ): bool {
        $allowedUserTypes = ['trainer', 'kampfrichter', 'wk_leitung', 'access'];

        if (!in_array($type, $allowedUserTypes, true)) {
            self::handleError(500, 'Invalid User Type Configuration', $throwException, $json);
        }

        $accessKey = "access_granted_{$type}";
        $idKey = "user_id_{$type}";

        $hasAccess = ($_SESSION[$accessKey] ?? false) === true;
        $hasValidId = isset($_SESSION[$idKey]) && (int) $_SESSION[$idKey] > 0;

        $is_ok = $hasAccess && $hasValidId;

        if (!$return && !$is_ok) {
            self::handleError(403, 'Access Denied', $throwException, $json);
        }

        return $is_ok;
    }

    public static function checkMultipleAllowedPermissions(
        array $types,
        bool $throwException = true,
        bool $json = false
    ): void {
        $authorized = false;

        foreach ($types as $type) {
            if (self::checkUserPermission($type, true, $throwException, $json)) {
                $authorized = true;
                break;
            }
        }

        if (!$authorized) {
            self::handleError(403, 'Access Denied.', $throwException, $json);
        }
    }
}
