<?php


class WkvsException extends Exception
{
    private int $http_response_code;

    public function __construct(int $http_response_code, string $message = '', int $code = 0, ?Throwable $previous = null)
    {
        parent::__construct($message, $code, $previous);
        $this->http_response_code = $http_response_code;
    }

    public function getHttpCode(): int
    {
        return $this->http_response_code;
    }
}

function deleteSession() {
    $_SESSION = array();

    if (ini_get("session.use_cookies")) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000,
            $params["path"], $params["domain"],
            $params["secure"], $params["httponly"]
        );
    }

    session_destroy();
}

function ini_wkvs_session(bool $set_csrf = false, string $session_name_addition = '', bool $regenerate = false) {

    if (session_status() === PHP_SESSION_NONE) {
        session_name('wkvs_cookie' . ((!empty($session_name_addition)) ? '_' . $session_name_addition : ''));

        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'domain' => '',
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);


        session_start();
    }

    if ($regenerate) {
        session_regenerate_id(true);
    }
    if ($set_csrf && !isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(64));
    }
}

function verify_csrf() {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $token = $_POST['csrf_token'] ?? '';
        if (!hash_equals($_SESSION['csrf_token'], $token)) {
            throw new WkvsException(403, "Access Denied: Invalid CSRF Token.");
        }
    } else {
        throw new WkvsException(405, "Access Denied: Invalid Request Type.");
    }
}

function verify_delete_csrf($_DELETE) {
    if ($_SERVER['REQUEST_METHOD'] === 'DELETE') {
        $token = $_DELETE['csrf_token'] ?? '';
        if (!hash_equals($_SESSION['csrf_token'], $token)) {
            throw new WkvsException(403, "Access Denied: Invalid CSRF Token.");
        }
    } else {
        throw new WkvsException(405, "Access Denied: Invalid Request Type.");
    }
}

function check_user_permission(string $type, bool $return = false): bool
{
    $allowedUserTypes = ['trainer', 'kampfrichter', 'wk_leitung', 'access'];

    if (!in_array($type, $allowedUserTypes, true)) {
        throw new WkvsException(500, "Invalid User Type Configuration");
    }

    $accessKey = "access_granted_{$type}";
    $idKey = "user_id_{$type}";

    $hasAccess = ($_SESSION[$accessKey] ?? false) === true;
    $hasValidId = isset($_SESSION[$idKey]) && (int) $_SESSION[$idKey] > 0;

    $is_ok = $hasAccess && $hasValidId;

    if ($return) {
        return $is_ok;
    } elseif (!$is_ok) {
        throw new WkvsException(403, "Access Denied");
    }
}


function check_multiple_allowed_permissions(array $types) {
    $authorized = false;

    foreach ($types as $type) {
        if (check_user_permission($type)) {
            $authorized = true;
            break;
        }
    }

    if (!$authorized) {
        throw new WkvsException(403, "Access Denied.");
    }
}
