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
 * Client certificate (PKCS#12) issued in RB Internet Banking.
 *
 * Gives the public part the developer portal asks for (Webhook → Certificates:
 * serial number, subject, .pem upload) without ever exposing the private key.
 */
final class Certificate
{
    public readonly string $publicPem;
    public readonly string $serialHex;
    public readonly string $serialDec;
    public readonly string $subject;
    public readonly ?\DateTimeImmutable $notAfter;
    public readonly string $fingerprint;

    public function __construct(
        public readonly string $p12,
        public readonly string $password,
    ) {
        $parts = [];

        if (!openssl_pkcs12_read($p12, $parts, $password)) {
            throw new \InvalidArgumentException('Cannot read the PKCS#12 certificate: wrong file or password');
        }

        $info = openssl_x509_parse($parts['cert']);

        if ($info === false) {
            throw new \InvalidArgumentException('The PKCS#12 file holds no readable X.509 certificate');
        }

        openssl_x509_export($parts['cert'], $pem);
        $this->publicPem = $pem;
        $this->serialHex = strtoupper((string) ($info['serialNumberHex'] ?? ''));
        $this->serialDec = (string) ($info['serialNumber'] ?? '');
        $this->subject = self::subjectString($info['subject'] ?? []);
        $this->notAfter = isset($info['validTo_time_t']) ? (new \DateTimeImmutable())->setTimestamp((int) $info['validTo_time_t']) : null;
        $this->fingerprint = (string) openssl_x509_fingerprint($parts['cert'], 'sha1');
    }

    public static function fromFile(string $path, string $password): self
    {
        $content = @file_get_contents($path);

        if ($content === false) {
            throw new \InvalidArgumentException('Cannot read certificate file '.$path);
        }

        return new self($content, $password);
    }

    /**
     * Write the PKCS#12 to a private temporary file for the duration of $callback.
     *
     * Guzzle (and so the RB ApiClient) only accepts a certificate path; the file is
     * created with mode 0600 and removed afterwards, also when $callback throws.
     *
     * @template T
     *
     * @param callable(string): T $callback receives the temporary file path
     *
     * @return T
     */
    public function withTemporaryFile(callable $callback): mixed
    {
        $path = tempnam(sys_get_temp_dir(), 'rbcert');

        if ($path === false) {
            throw new \RuntimeException('Cannot create a temporary certificate file');
        }

        try {
            chmod($path, 0o600);
            file_put_contents($path, $this->p12);

            return $callback($path);
        } finally {
            @unlink($path);
        }
    }

    /**
     * @param array<string, array<string>|string> $subject
     */
    private static function subjectString(array $subject): string
    {
        $parts = [];

        foreach ($subject as $key => $value) {
            foreach ((array) $value as $item) {
                $parts[] = $key.'='.$item;
            }
        }

        return implode(', ', $parts);
    }
}
