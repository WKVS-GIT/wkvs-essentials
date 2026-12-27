<?php

declare(strict_types=1);

namespace Wkvs\Essentials;

use Redis;
use Throwable;

class WkvsRedis extends Redis
{
    public function connectWithEnv(): void
    {
        Tools::loadEnvFile('.env.redis');

        $host = (string) ($_ENV['REDIS_HOST'] ?? '');
        $port = (int) ($_ENV['REDIS_PORT'] ?? 0);
        $password = (string) ($_ENV['REDIS_PASSWORD'] ?? '');

        if ($host === '' || $port <= 0) {
            error_log('Redis configuration is missing host or port.');
            throw new WkvsException(500, 'Verbindung zu Redis fehlgeschlagen');
        }

        try {
            if (!$this->connect($host, $port)) {
                throw new WkvsException(500, 'Verbindung zu Redis fehlgeschlagen');
            }

            if ($password !== '' && !$this->auth($password)) {
                throw new WkvsException(500, 'Authentifizierung von Redis fehlgeschlagen');
            }
        } catch (WkvsException $e) {
            throw $e;
        } catch (Throwable $e) {
            error_log('Redis connection error: ' . $e->getMessage());
            throw new WkvsException(500, 'Verbindung zu Redis fehlgeschlagen');
        }
    }
}
