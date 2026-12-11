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
 * Developer-portal apps, their client certificates and the bank accounts reachable through them.
 */
final class Registry
{
    public function __construct(
        private readonly \PDO $pdo,
        private readonly ?Crypto $crypto = null,
    ) {
    }

    public static function hashToken(string $token): string
    {
        return hash('sha256', $token);
    }

    /**
     * Register a portal app and return its new Security token (shown once, only the hash is stored).
     */
    public function addApp(string $name, string $clientId): string
    {
        $token = self::newToken();
        $this->pdo->prepare('INSERT INTO rb_app (name, xibmclientid, token_hash, enabled) VALUES (?, ?, ?, ?)')
            ->execute([$name, $clientId, self::hashToken($token), 1]);

        return $token;
    }

    public function rotateToken(string $name): string
    {
        $app = $this->requireApp($name);
        $token = self::newToken();
        $this->pdo->prepare('UPDATE rb_app SET token_hash = ? WHERE id = ?')->execute([self::hashToken($token), $app['id']]);

        return $token;
    }

    public function removeApp(string $name): void
    {
        $this->pdo->prepare('DELETE FROM rb_app WHERE id = ?')->execute([$this->requireApp($name)['id']]);
    }

    public function setAppEnabled(string $name, bool $enabled): void
    {
        $this->pdo->prepare('UPDATE rb_app SET enabled = ? WHERE id = ?')->execute([$enabled ? 1 : 0, $this->requireApp($name)['id']]);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function apps(): array
    {
        return $this->pdo->query('SELECT id, name, xibmclientid, enabled, created FROM rb_app ORDER BY name')->fetchAll();
    }

    /**
     * @return array<string, mixed>
     */
    public function requireApp(string $name): array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM rb_app WHERE name = ?');
        $stmt->execute([$name]);
        $app = $stmt->fetch();

        if ($app === false) {
            throw new \InvalidArgumentException('Unknown app: '.$name);
        }

        return $app;
    }

    /**
     * The enabled app whose Security token matches the Authorization header, or null.
     *
     * Every enabled app is compared in constant time, so the response time does not
     * reveal whether or how a token matched.
     *
     * @return null|array<string, mixed>
     */
    public function appByToken(string $authorization): ?array
    {
        $authorization = trim($authorization);

        if (str_starts_with(strtolower($authorization), strtolower('Bearer '))) {
            $authorization = trim(substr($authorization, 7));
        }

        if ($authorization === '') {
            return null;
        }

        $hash = self::hashToken($authorization);
        $found = null;

        foreach ($this->pdo->query('SELECT * FROM rb_app WHERE enabled = 1') as $app) {
            if (hash_equals((string) $app['token_hash'], $hash) && $found === null) {
                $found = $app;
            }
        }

        return $found;
    }

    /**
     * Store a client certificate (encrypted) for an app.
     *
     * @return array<string, mixed> the certificate row
     */
    public function addCertificate(string $appName, Certificate $certificate): array
    {
        $app = $this->requireApp($appName);
        $crypto = $this->requireCrypto();
        $this->pdo->prepare('INSERT INTO rb_certificate (app_id, fingerprint, serial_hex, serial_dec, subject, not_after, p12, pass) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([
                $app['id'],
                $certificate->fingerprint,
                $certificate->serialHex,
                $certificate->serialDec,
                mb_substr($certificate->subject, 0, 255),
                $certificate->notAfter ? Database::now($certificate->notAfter) : null,
                $crypto->encrypt($certificate->p12),
                $crypto->encrypt($certificate->password),
            ]);

        return $this->certificateById((int) $this->pdo->lastInsertId());
    }

    public function removeCertificate(int $id): void
    {
        $this->pdo->prepare('DELETE FROM rb_certificate WHERE id = ?')->execute([$id]);
    }

    /**
     * @return list<array<string, mixed>> certificates without the secret columns
     */
    public function certificates(?string $appName = null): array
    {
        $sql = 'SELECT c.id, a.name AS app, c.fingerprint, c.serial_hex, c.serial_dec, c.subject, c.not_after, c.last_error, c.last_error_at FROM rb_certificate c JOIN rb_app a ON a.id = c.app_id';
        $params = [];

        if ($appName !== null) {
            $sql .= ' WHERE a.name = ?';
            $params[] = $appName;
        }

        $stmt = $this->pdo->prepare($sql.' ORDER BY c.id');
        $stmt->execute($params);

        return $stmt->fetchAll();
    }

    /**
     * @return array<string, mixed>
     */
    public function certificateById(int $id): array
    {
        $stmt = $this->pdo->prepare('SELECT c.*, a.xibmclientid FROM rb_certificate c JOIN rb_app a ON a.id = c.app_id WHERE c.id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        if ($row === false) {
            throw new \InvalidArgumentException('Unknown certificate #'.$id);
        }

        return $row;
    }

    /**
     * Decrypted certificate of a stored row.
     *
     * @param array<string, mixed> $row
     */
    public function openCertificate(array $row): Certificate
    {
        $crypto = $this->requireCrypto();

        return new Certificate($crypto->decrypt((string) $row['p12']), $crypto->decrypt((string) $row['pass']));
    }

    public function recordCertificateError(int $certificateId, ?string $error): void
    {
        $this->pdo->prepare('UPDATE rb_certificate SET last_error = ?, last_error_at = ? WHERE id = ?')
            ->execute([$error, $error === null ? null : Database::now(), $certificateId]);
    }

    /**
     * Store a Webhook 2.0 HMAC secret (encrypted: verification needs the plaintext).
     *
     * @return array<string, mixed> secret metadata without the secret itself
     */
    public function addWebhookSecret(string $consumerId, string $appName, string $secret, ?string $expiresAt = null): array
    {
        $consumerId = trim($consumerId);
        $secret = trim($secret);

        if ($consumerId === '' || $secret === '') {
            throw new \InvalidArgumentException('consumer id and secret must not be empty');
        }

        $app = $this->requireApp($appName);
        $this->pdo->prepare('INSERT INTO rb_webhook_secret (consumer_id, app_id, secret, expires_at) VALUES (?, ?, ?, ?)')
            ->execute([$consumerId, $app['id'], $this->requireCrypto()->encrypt($secret), $expiresAt]);

        return $this->webhookSecretById((int) $this->pdo->lastInsertId());
    }

    public function removeWebhookSecret(int $id): void
    {
        $this->pdo->prepare('DELETE FROM rb_webhook_secret WHERE id = ?')->execute([$id]);
    }

    /**
     * @return array<string, mixed> secret metadata without the secret itself
     */
    public function webhookSecretById(int $id): array
    {
        $stmt = $this->pdo->prepare('SELECT s.id, s.consumer_id, a.name AS app, s.expires_at, s.created FROM rb_webhook_secret s JOIN rb_app a ON a.id = s.app_id WHERE s.id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        if ($row === false) {
            throw new \InvalidArgumentException('Unknown webhook secret #'.$id);
        }

        return $row;
    }

    /**
     * @return list<array<string, mixed>> secrets without their values
     */
    public function webhookSecrets(?string $consumerId = null): array
    {
        $sql = 'SELECT s.id, s.consumer_id, a.name AS app, s.expires_at, s.created FROM rb_webhook_secret s JOIN rb_app a ON a.id = s.app_id';
        $params = [];

        if ($consumerId !== null) {
            $sql .= ' WHERE s.consumer_id = ?';
            $params[] = $consumerId;
        }

        $stmt = $this->pdo->prepare($sql.' ORDER BY s.id');
        $stmt->execute($params);

        return $stmt->fetchAll();
    }

    /**
     * Non-expired secrets of a consumer, decrypted for HMAC verification.
     *
     * @return list<array<string, mixed>>
     */
    public function webhookSecretsForConsumer(string $consumerId): array
    {
        $stmt = $this->pdo->prepare('SELECT s.id, s.app_id, s.secret, s.expires_at FROM rb_webhook_secret s WHERE s.consumer_id = ? AND (s.expires_at IS NULL OR s.expires_at > ?) ORDER BY s.id');
        $stmt->execute([$consumerId, Database::now()]);
        $crypto = $this->requireCrypto();
        $rows = [];

        foreach ($stmt->fetchAll() as $row) {
            $row['secret'] = $crypto->decrypt((string) $row['secret']);
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * Make sure the account exists and belongs to the certificate; returns its id.
     */
    public function upsertAccount(int $certificateId, string $accountNumber, string $currency): int
    {
        $currency = strtoupper($currency);
        $account = $this->account($accountNumber, $currency);

        if ($account !== null) {
            if ((int) $account['certificate_id'] !== $certificateId) {
                $this->pdo->prepare('UPDATE rb_account SET certificate_id = ? WHERE id = ?')->execute([$certificateId, $account['id']]);
            }

            return (int) $account['id'];
        }

        $this->pdo->prepare('INSERT INTO rb_account (certificate_id, account_number, currency, changesapi_id) VALUES (?, ?, ?, ?)')
            ->execute([$certificateId, $accountNumber, $currency, $this->changesApiId(self::serverUrl($accountNumber, $currency))]);

        return (int) $this->pdo->lastInsertId();
    }

    /**
     * @return null|array<string, mixed>
     */
    public function account(string $accountNumber, string $currency, ?int $appId = null): ?array
    {
        if ($appId === null) {
            $stmt = $this->pdo->prepare('SELECT * FROM rb_account WHERE account_number = ? AND currency = ?');
            $stmt->execute([$accountNumber, strtoupper($currency)]);
        } else {
            // only an account read through one of this app's certificates
            $stmt = $this->pdo->prepare('SELECT a.* FROM rb_account a JOIN rb_certificate c ON c.id = a.certificate_id WHERE a.account_number = ? AND a.currency = ? AND c.app_id = ?');
            $stmt->execute([$accountNumber, strtoupper($currency), $appId]);
        }

        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    /**
     * Account from a Webhook 2.0 bbanAccount (prefix and number are sent separately).
     *
     * The stored number may be the plain account number or a prefixed form (the
     * Premium API returns the prefix as a separate field), so every usual spelling
     * is tried before matching a stored prefixed number by its suffix.
     *
     * @return null|array<string, mixed>
     */
    public function accountByBban(?string $prefix, string $accountNumber, string $currency, ?int $appId = null): ?array
    {
        $currency = strtoupper($currency);
        $candidates = [$accountNumber];

        if ($prefix !== null && $prefix !== '') {
            $candidates[] = $prefix.'-'.$accountNumber;
            $candidates[] = $prefix.$accountNumber;

            if (ltrim($prefix, '0') !== '' && ltrim($prefix, '0') !== $prefix) {
                $candidates[] = ltrim($prefix, '0').'-'.$accountNumber;
            }
        }

        $sql = 'SELECT a.* FROM rb_account a JOIN rb_certificate c ON c.id = a.certificate_id WHERE a.currency = ? AND a.account_number IN ('.implode(', ', array_fill(0, \count($candidates), '?')).')';
        $params = array_merge([$currency], $candidates);

        if ($appId !== null) {
            $sql .= ' AND c.app_id = ?';
            $params[] = $appId;
        }

        $stmt = $this->pdo->prepare($sql.' ORDER BY a.id');
        $stmt->execute($params);
        $row = $stmt->fetch();

        if ($row !== false) {
            return $row;
        }

        if ($prefix !== null && $prefix !== '') {
            return null;
        }

        // stored as <prefix>-<number> although the webhook sent only the number
        $sql = 'SELECT a.* FROM rb_account a JOIN rb_certificate c ON c.id = a.certificate_id WHERE a.currency = ? AND a.account_number LIKE ?';
        $params = [$currency, '%-'.$accountNumber];

        if ($appId !== null) {
            $sql .= ' AND c.app_id = ?';
            $params[] = $appId;
        }

        $stmt = $this->pdo->prepare($sql.' ORDER BY a.id');
        $stmt->execute($params);
        $row = $stmt->fetch();

        return $row === false ? null : $row;
    }

    /**
     * @return array<string, mixed>
     */
    public function accountById(int $id): array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM rb_account WHERE id = ?');
        $stmt->execute([$id]);
        $row = $stmt->fetch();

        if ($row === false) {
            throw new \InvalidArgumentException('Unknown account #'.$id);
        }

        return $row;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function accounts(): array
    {
        return $this->pdo->query('SELECT r.id, r.account_number, r.currency, r.last_fetched_at, a.name AS app, c.id AS certificate_id, s.serverurl FROM rb_account r JOIN rb_certificate c ON c.id = r.certificate_id JOIN rb_app a ON a.id = c.app_id JOIN changesapi s ON s.id = r.changesapi_id ORDER BY r.account_number, r.currency')->fetchAll();
    }

    /**
     * Server URL used as changesapi.serverurl and as event_source.server_url in MultiFlexi.
     */
    public static function serverUrl(string $accountNumber, string $currency): string
    {
        return 'rb://'.$accountNumber.'/'.strtoupper($currency);
    }

    private function changesApiId(string $serverUrl): int
    {
        $stmt = $this->pdo->prepare('SELECT id FROM changesapi WHERE serverurl = ?');
        $stmt->execute([$serverUrl]);
        $id = $stmt->fetchColumn();

        if ($id !== false) {
            return (int) $id;
        }

        $this->pdo->prepare('INSERT INTO changesapi (serverurl) VALUES (?)')->execute([$serverUrl]);

        return (int) $this->pdo->lastInsertId();
    }

    private function requireCrypto(): Crypto
    {
        if ($this->crypto === null) {
            throw new \LogicException('RB_ACCEPTOR_KEY is needed to store or read certificates');
        }

        return $this->crypto;
    }

    private static function newToken(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }
}
