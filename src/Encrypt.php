<?php

declare(strict_types=1);

namespace Wkvs\Essentials;

use Random\RandomException;
use SodiumException;

class Encrypt
{
    private const DEFAULT_KEY_FILE = '.env.pw-encryption-key';

    private static ?string $loaded_key_file = null;

    private static function fetchKey(string $key_file = self::DEFAULT_KEY_FILE): string
    {
        if (self::$loaded_key_file !== $key_file || !isset($_ENV['PW_ENCRYPTION_KEY'])) {
            Tools::loadEnvFile($key_file);
            self::$loaded_key_file = $key_file;
        }

        $key_b64 = $_ENV['PW_ENCRYPTION_KEY'] ?? null;
        if (!is_string($key_b64) || trim($key_b64) === '') {
            error_log('Encryption key not found in environment.');
            throw new WkvsException(500, 'Fehler beim Laden des Schlüssels');
        }

        try {
            $key = sodium_base642bin(trim($key_b64), SODIUM_BASE64_VARIANT_ORIGINAL);
        } catch (SodiumException $e) {
            error_log('Encryption key is not valid Base64: ' . $e->getMessage());
            throw new WkvsException(500, 'Fehler beim Laden des Schlüssels');
        }

        if (strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            sodium_memzero($key);
            error_log('Invalid secretbox key length.');
            throw new WkvsException(500, 'Fehler beim Laden des Schlüssels');
        }

        return $key;
    }

    public static function encrypt(
        #[\SensitiveParameter] string $cleartext_input,
        bool $decode_input_from_base64 = false,
        string $key_file = self::DEFAULT_KEY_FILE
    ): string {
        $key = null;
        $cleartext = null;

        try {
            $cleartext = $decode_input_from_base64
                ? sodium_base642bin($cleartext_input, SODIUM_BASE64_VARIANT_ORIGINAL)
                : $cleartext_input;

            $key = self::fetchKey($key_file);
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $cipher = sodium_crypto_secretbox($cleartext, $nonce, $key);

            return sodium_bin2base64($nonce . $cipher, SODIUM_BASE64_VARIANT_ORIGINAL);
        } catch (WkvsException $e) {
            throw $e;
        } catch (SodiumException|RandomException $e) {
            error_log('Encryption failed: ' . $e->getMessage());
            throw new WkvsException(500, 'Fehler beim Verschlüsseln');
        } finally {
            if (is_string($key)) {
                sodium_memzero($key);
            }
            if ($decode_input_from_base64 && is_string($cleartext)) {
                sodium_memzero($cleartext);
            }
        }
    }

    public static function decrypt(
        #[\SensitiveParameter] string $ciphertext_base64,
        bool $encode_output_as_base64 = false,
        string $key_file = self::DEFAULT_KEY_FILE
    ): string {
        $key = null;
        $cleartext = null;

        try {
            $ciphertext = sodium_base642bin($ciphertext_base64, SODIUM_BASE64_VARIANT_ORIGINAL);

            $min_length = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES;
            if (strlen($ciphertext) < $min_length) {
                error_log('Ciphertext is shorter than minimum required length.');
                throw new WkvsException(500, 'Fehler beim Entschlüsseln');
            }

            $key = self::fetchKey($key_file);
            $nonce = substr($ciphertext, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $cipher = substr($ciphertext, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

            $cleartext = sodium_crypto_secretbox_open($cipher, $nonce, $key);
            if ($cleartext === false) {
                error_log('Decryption failed: ciphertext is invalid or tampered.');
                throw new WkvsException(500, 'Fehler beim Entschlüsseln');
            }

            return $encode_output_as_base64
                ? sodium_bin2base64($cleartext, SODIUM_BASE64_VARIANT_ORIGINAL)
                : $cleartext;
        } catch (WkvsException $e) {
            throw $e;
        } catch (SodiumException $e) {
            error_log('Decryption failed: ' . $e->getMessage());
            throw new WkvsException(500, 'Fehler beim Entschlüsseln');
        } finally {
            if (is_string($key)) {
                sodium_memzero($key);
            }
            if ($encode_output_as_base64 && is_string($cleartext)) {
                sodium_memzero($cleartext);
            }
        }
    }
}
