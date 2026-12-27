<?php

namespace Wkvs\Essentials;

use Exception;
use Throwable;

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

class DatabaseException extends Exception
{
}
