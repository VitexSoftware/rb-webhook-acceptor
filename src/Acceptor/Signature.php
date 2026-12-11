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
 * HMAC verification of Webhook 2.0 calls (X-Signature header).
 *
 * The bank signs a canonical form of the JSON body: keys sorted recursively, no
 * whitespace, UTF-8 without escaping slashes. The reference implementation in the
 * technical documentation is Python's json.dumps(payload, separators=(",", ":"),
 * sort_keys=True, ensure_ascii=False), so the PHP encoder must be configured to match
 * it (unescaped unicode/slashes, "1.0" kept as a float).
 */
final class Signature
{
    /**
     * Accepted distance between X-Signature-Timestamp and our clock.
     */
    public const MAX_AGE_SECONDS = 300;

    /**
     * Supported signature prefixes and the hex length of their digest.
     */
    public const ALGORITHMS = ['sha256' => 64, 'sha512' => 128];

    /**
     * Canonical JSON string of a request body, as signed by the bank.
     *
     * @throws \JsonException when the body is not valid JSON
     */
    public static function canonicalize(string $json): string
    {
        $decoded = \json_decode($json, false, 512, \JSON_THROW_ON_ERROR);

        return \json_encode(
            self::sortKeys($decoded),
            \JSON_UNESCAPED_UNICODE | \JSON_UNESCAPED_SLASHES | \JSON_PRESERVE_ZERO_FRACTION | \JSON_THROW_ON_ERROR,
        );
    }

    /**
     * Verify the signature against every secret; returns the matching secret or null.
     *
     * All secrets are always tried, so the response time does not reveal which one matched.
     *
     * @param list<string> $secrets
     */
    public static function verify(string $payload, string $signature, array $secrets): ?string
    {
        if (!\preg_match('/^(sha256|sha512)=([0-9a-fA-F]+)$/', \trim($signature), $matches)) {
            return null;
        }

        $algorithm = $matches[1];
        $provided = \strtolower($matches[2]);

        if (\strlen($provided) !== self::ALGORITHMS[$algorithm] || !\ctype_xdigit($provided)) {
            return null;
        }

        $matched = null;

        foreach ($secrets as $secret) {
            $secret = (string) $secret;

            if ($secret === '') {
                continue;
            }

            if (\hash_equals(\hash_hmac($algorithm, $payload, $secret), $provided) && $matched === null) {
                $matched = $secret;
            }
        }

        return $matched;
    }

    /**
     * Is the X-Signature-Timestamp header (Unix epoch milliseconds) close enough to now?
     */
    public static function fresh(?string $timestamp, ?int $nowMilliseconds = null): bool
    {
        if ($timestamp === null || !\preg_match('/^[0-9]{13}$/', $timestamp)) {
            return false;
        }

        $nowMilliseconds ??= (int) \floor(\microtime(true) * 1000);

        return \abs($nowMilliseconds - (int) $timestamp) <= self::MAX_AGE_SECONDS * 1000;
    }

    private static function sortKeys(mixed $value): mixed
    {
        if ($value instanceof \stdClass) {
            $properties = \get_object_vars($value);
            \ksort($properties, \SORT_STRING);
            $sorted = new \stdClass();

            foreach ($properties as $key => $property) {
                $sorted->{$key} = self::sortKeys($property);
            }

            return $sorted;
        }

        if (\is_array($value)) {
            return \array_map(self::sortKeys(...), $value);
        }

        return $value;
    }
}
