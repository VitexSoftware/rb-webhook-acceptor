<?php

declare(strict_types=1);

/**
 * This file is part of the MultiFlexi package
 *
 * https://github.com/VitexSoftware/rb-webhook-acceptor
 *
 * (c) Vítězslav Dvořák <http://vitexsoftware.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace VitexSoftware\Raiffeisenbank\Acceptor;

/**
 * Symmetric encryption of client certificates and their passwords at rest.
 *
 * The key is RB_ACCEPTOR_KEY: 32 random bytes, base64 encoded (postinst generates it).
 */
final class Crypto
{
    private string $key;

    public function __construct(string $base64Key)
    {
        $key = base64_decode($base64Key, true);

        if ($key === false || \strlen($key) !== \SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new \InvalidArgumentException('RB_ACCEPTOR_KEY must be 32 bytes encoded in base64 (openssl rand -base64 32)');
        }

        $this->key = $key;
    }

    public static function fromConfig(): self
    {
        return new self((string) \Ease\Shared::cfg('RB_ACCEPTOR_KEY', ''));
    }

    public static function generateKey(): string
    {
        return base64_encode(random_bytes(\SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
    }

    public function encrypt(string $plain): string
    {
        $nonce = random_bytes(\SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return base64_encode($nonce.sodium_crypto_secretbox($plain, $nonce, $this->key));
    }

    public function decrypt(string $encoded): string
    {
        $raw = base64_decode($encoded, true);

        if ($raw === false || \strlen($raw) <= \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw new \RuntimeException('Encrypted value is corrupted');
        }

        $plain = sodium_crypto_secretbox_open(
            substr($raw, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($raw, 0, \SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            $this->key,
        );

        if ($plain === false) {
            throw new \RuntimeException('Cannot decrypt value: wrong RB_ACCEPTOR_KEY?');
        }

        return $plain;
    }
}
