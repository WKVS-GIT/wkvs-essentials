<?php

declare(strict_types=1);

namespace Wkvs\Essentials;

use Dotenv\Dotenv;
use Throwable;
use JsonException;

class Tools
{
    public static function loadEnvFile(string $filename): void
    {
        $configDir = realpath($_SERVER['DOCUMENT_ROOT'] . '/../config');
        if ($configDir === false) {
            error_log('Configuration directory does not exist.');
            throw new WkvsException(500, 'Environment file not found');
        }

        $safeName = basename($filename);
        if ($safeName !== $filename || $safeName === '' || $safeName === '.' || $safeName === '..') {
            error_log('Invalid environment filename provided: ' . $filename);
            throw new WkvsException(500, 'Environment file not found');
        }

        $envFile = realpath($configDir . DIRECTORY_SEPARATOR . $safeName);
        if ($envFile === false || !is_file($envFile)) {
            throw new WkvsException(500, 'Environment file not found');
        }

        $prefix = rtrim($configDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        if (!str_starts_with($envFile, $prefix)) {
            error_log('Blocked path traversal attempt for env file: ' . $filename);
            throw new WkvsException(500, 'Environment file not found');
        }

        try {
            $dotenv = Dotenv::createImmutable($configDir, $safeName);
            $dotenv->load();
        } catch (Throwable $e) {
            error_log('Failed to load environment file "' . $safeName . '": ' . $e->getMessage());
            throw new WkvsException(500, 'Could not load Environment file.');
        }
    }

    /**
    * @return array<string, mixed>
    * @throws WkvsException
    */
    public static function parseDeleteBody(): array
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'DELETE') {
            throw new WkvsException(405, 'Method not allowed');
        }

        $rawInput = file_get_contents('php://input');
        if ($rawInput === false || $rawInput === '') {
            return [];
        }

        $contentType = $_SERVER['CONTENT_TYPE'] ?? '';
        if (stripos($contentType, 'application/json') !== false) {
            try {
                $decoded = json_decode($rawInput, true, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                throw new WkvsException(400, 'Invalid JSON payload');
            }

            return is_array($decoded) ? $decoded : [];
        }

        $parsed = [];
        parse_str($rawInput, $parsed);

        return $parsed;
    }
}
