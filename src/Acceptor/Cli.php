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
 * Command line administration: apps, certificates, accounts and manual fetch.
 */
final class Cli
{
    /**
     * @var resource
     */
    private $out;

    /**
     * @param null|resource                 $out
     * @param null|callable(string): string $askSecret reads a secret without echo (prompt => value)
     */
    public function __construct(
        private readonly \PDO $pdo,
        private readonly Registry $registry,
        private readonly TransactionSource $source,
        $out = null,
        private $askSecret = null,
    ) {
        $this->out = $out ?? \STDOUT;
        $this->askSecret ??= static function (string $prompt): string {
            $fromEnv = getenv('RB_CERT_PASS');

            if (\is_string($fromEnv) && $fromEnv !== '') {
                return $fromEnv;
            }

            fwrite(\STDERR, $prompt);
            shell_exec('stty -echo 2>/dev/null');
            $value = rtrim((string) fgets(\STDIN), "\r\n");
            shell_exec('stty echo 2>/dev/null');
            fwrite(\STDERR, \PHP_EOL);

            return $value;
        };
    }

    /**
     * @param list<string> $argv arguments without the program name
     */
    public function run(array $argv): int
    {
        $command = $argv[0] ?? 'help';
        $args = \array_slice($argv, 1);

        try {
            return match ($command) {
                'app:add' => $this->appAdd($args),
                'app:list' => $this->table($this->registry->apps()),
                'app:rotate-token' => $this->appRotateToken($args),
                'app:enable' => $this->appEnable($args, true),
                'app:disable' => $this->appEnable($args, false),
                'app:remove' => $this->appRemove($args),
                'cert:add' => $this->certAdd($args),
                'cert:list' => $this->certList($args),
                'cert:pem' => $this->certPem($args),
                'cert:remove' => $this->certRemove($args),
                'account:sync' => $this->accountSync($args),
                'account:list' => $this->table($this->registry->accounts()),
                'secret:add' => $this->secretAdd($args),
                'secret:list' => $this->secretList($args),
                'secret:remove' => $this->secretRemove($args),
                'notification:list' => $this->notificationList(),
                'fetch' => $this->fetch(),
                default => $this->help(),
            };
        } catch (\InvalidArgumentException|\LogicException $exception) {
            fwrite(\STDERR, 'Error: '.$exception->getMessage().\PHP_EOL);

            return 2;
        }
    }

    private function help(): int
    {
        $this->say(<<<'HELP'
            Usage: rb-webhook-acceptor <command> [arguments]

              app:add <name> <X-IBM-Client-Id>   register a developer-portal app, print its Security token
              app:list                           list apps
              app:rotate-token <name>            new Security token (enter it in the portal at once)
              app:enable|app:disable <name>      accept / refuse webhooks signed with the app's token
              app:remove <name>                  remove the app with its certificates and accounts
              cert:add <app> <file.p12> [pem]    store a client certificate (password from RB_CERT_PASS
                                                 or prompt); print serial number and subject for the portal,
                                                 write the public certificate to [pem] (default <file>.pem)
              cert:list [app]                    list certificates (expiry, last error)
              cert:pem <id>                      print the public certificate again
              cert:remove <id>                   remove a certificate and its accounts
              account:sync [app]                 discover accounts reachable through the certificates
              account:list                       list accounts and their MultiFlexi server_url
              secret:add <consumerId> <app> [secret] [expires-at]
                                                 store a Webhook 2.0 HMAC secret (prompted when omitted);
                                                 the bank shows it only once when the consumer is created
              secret:list [consumerId]           list stored secrets and their expiry
              secret:remove <id>                 remove a stored secret
              notification:list                  last 50 webhook calls
              fetch                              process pending notifications now
            HELP);

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function appAdd(array $args): int
    {
        [$name, $clientId] = self::need($args, 2, 'app:add <name> <X-IBM-Client-Id>');
        $token = $this->registry->addApp($name, $clientId);
        $this->say('App "'.$name.'" registered.');
        $this->say('Security token (enter it in the developer portal, Webhook → Security token; it is not shown again):');
        $this->say($token);

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function appRotateToken(array $args): int
    {
        [$name] = self::need($args, 1, 'app:rotate-token <name>');
        $this->say('New Security token for "'.$name.'" (the old one stops working now):');
        $this->say($this->registry->rotateToken($name));

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function appEnable(array $args, bool $enabled): int
    {
        [$name] = self::need($args, 1, ($enabled ? 'app:enable' : 'app:disable').' <name>');
        $this->registry->setAppEnabled($name, $enabled);
        $this->say('App "'.$name.'" '.($enabled ? 'enabled' : 'disabled').'.');

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function appRemove(array $args): int
    {
        [$name] = self::need($args, 1, 'app:remove <name>');
        $this->registry->removeApp($name);
        $this->say('App "'.$name.'" removed.');

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function certAdd(array $args): int
    {
        [$app, $file] = self::need($args, 2, 'cert:add <app> <file.p12> [pem]');
        $certificate = Certificate::fromFile($file, ($this->askSecret)('Password of '.basename($file).': '));
        $row = $this->registry->addCertificate($app, $certificate);
        $pemFile = $args[2] ?? preg_replace('/\.p12$/i', '', $file).'.pem';
        file_put_contents($pemFile, $certificate->publicPem);

        $this->say('Certificate #'.$row['id'].' stored for app "'.$app.'".');
        $this->say('Enter in the developer portal (Webhook → Certificates):');
        $this->say('  Certificate Serial Number: '.$certificate->serialHex.'  (decimal '.$certificate->serialDec.')');
        $this->say('  Certificate Subject/Note:  '.$certificate->subject);
        $this->say('  UPLOAD CERTIFICATE (.PEM): '.$pemFile.'  (public part only)');

        if ($certificate->notAfter !== null) {
            $this->say('  Valid until:               '.$certificate->notAfter->format('Y-m-d'));
        }

        $this->say('Then run: rb-webhook-acceptor account:sync '.$app);

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function certList(array $args): int
    {
        $rows = $this->registry->certificates($args[0] ?? null);
        $soon = new \DateTimeImmutable('+30 days');

        foreach ($rows as &$row) {
            $row['warning'] = '';

            if ($row['not_after'] !== null && new \DateTimeImmutable((string) $row['not_after']) < $soon) {
                $row['warning'] = 'expires soon';
            }

            if ($row['last_error'] !== null) {
                $row['warning'] = trim($row['warning'].' '.(str_contains((string) $row['last_error'], 'Certificate is blocked') ? 'BLOCKED - unblock it in Internet Banking' : 'last fetch failed'));
            }

            unset($row['last_error']);
        }

        return $this->table($rows);
    }

    /**
     * @param list<string> $args
     */
    private function certPem(array $args): int
    {
        [$id] = self::need($args, 1, 'cert:pem <id>');
        fwrite($this->out, $this->registry->openCertificate($this->registry->certificateById((int) $id))->publicPem);

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function certRemove(array $args): int
    {
        [$id] = self::need($args, 1, 'cert:remove <id>');
        $this->registry->removeCertificate((int) $id);
        $this->say('Certificate #'.$id.' removed.');

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function accountSync(array $args): int
    {
        $result = 0;

        foreach ($this->registry->certificates($args[0] ?? null) as $row) {
            $certificateRow = $this->registry->certificateById((int) $row['id']);

            try {
                $accounts = $this->source->accounts($this->registry->openCertificate($certificateRow), (string) $certificateRow['xibmclientid']);
            } catch (\Throwable $exception) {
                $this->registry->recordCertificateError((int) $row['id'], $exception->getMessage());
                fwrite(\STDERR, 'Certificate #'.$row['id'].': '.$exception->getMessage().\PHP_EOL);
                $result = 1;

                continue;
            }

            foreach ($accounts as $account) {
                $accountId = $this->registry->upsertAccount((int) $row['id'], $account['accountNumber'], $account['currency']);
                $resolved = $this->pdo->prepare("UPDATE rb_notification SET account_id = ?, state = 'pending' WHERE state = 'unknown_account' AND account_number = ? AND currency = ? AND app_id = ?");
                $resolved->execute([$accountId, $account['accountNumber'], $account['currency'], (int) $certificateRow['app_id']]);
                $this->say(sprintf('%s %s  →  %s%s', $account['accountNumber'], $account['currency'], Registry::serverUrl($account['accountNumber'], $account['currency']), $resolved->rowCount() ? '  ('.$resolved->rowCount().' waiting notifications resolved)' : ''));
            }
        }

        return $result;
    }

    /**
     * @param list<string> $args
     */
    private function secretAdd(array $args): int
    {
        [$consumerId, $app] = self::need($args, 2, 'secret:add <consumerId> <app> [secret] [expires-at]');
        $secret = $args[2] ?? '';

        if ($secret === '') {
            $fromEnv = getenv('RB_WEBHOOK_SECRET');
            $secret = \is_string($fromEnv) && $fromEnv !== '' ? $fromEnv : ($this->askSecret)('Webhook 2.0 secret: ');
        }

        $expiresAt = $args[3] ?? null;

        if ($expiresAt !== null) {
            try {
                $expiresAt = (new \DateTimeImmutable($expiresAt))->format('Y-m-d H:i:s');
            } catch (\Exception) {
                throw new \InvalidArgumentException('Invalid expiry date: '.$args[3]);
            }
        }

        $row = $this->registry->addWebhookSecret($consumerId, $app, $secret, $expiresAt);
        $this->say('Webhook secret #'.$row['id'].' stored for consumer '.$consumerId.($expiresAt === null ? '.' : ', valid until '.$expiresAt.'.'));

        return 0;
    }

    /**
     * @param list<string> $args
     */
    private function secretList(array $args): int
    {
        $rows = $this->registry->webhookSecrets($args[0] ?? null);
        $now = new \DateTimeImmutable();
        $soon = $now->modify('+14 days');

        foreach ($rows as &$row) {
            $row['warning'] = '';
            unset($row['created']);

            if ($row['expires_at'] === null) {
                continue;
            }

            $expires = new \DateTimeImmutable((string) $row['expires_at']);

            if ($expires < $now) {
                $row['warning'] = 'EXPIRED';
            } elseif ($expires < $soon) {
                $row['warning'] = 'expires soon - create a new secret in the portal';
            }
        }

        return $this->table($rows);
    }

    /**
     * @param list<string> $args
     */
    private function secretRemove(array $args): int
    {
        [$id] = self::need($args, 1, 'secret:remove <id>');
        $this->registry->removeWebhookSecret((int) $id);
        $this->say('Webhook secret #'.$id.' removed.');

        return 0;
    }

    private function notificationList(): int
    {
        return $this->table($this->pdo->query('SELECT n.id, a.name AS app, n.account_number, n.currency, n.source, n.movement_id, n.received_at, n.state, n.attempts, n.last_error FROM rb_notification n JOIN rb_app a ON a.id = n.app_id ORDER BY n.id DESC LIMIT 50')->fetchAll());
    }

    private function fetch(): int
    {
        $created = (new Fetcher($this->pdo, $this->registry, $this->source))->processPending(App::lockFile());
        $this->say($created.' new transactions stored.');

        return 0;
    }

    /**
     * @param list<array<string, mixed>> $rows
     */
    private function table(array $rows): int
    {
        if ($rows === []) {
            $this->say('(none)');

            return 0;
        }

        $columns = array_keys($rows[0]);
        $widths = [];

        foreach ($columns as $column) {
            $widths[$column] = max(\strlen((string) $column), ...array_map(static fn (array $row): int => mb_strlen((string) $row[$column]), $rows));
        }

        $line = static fn (array $cells): string => implode('  ', array_map(static fn (string $column): string => str_pad((string) $cells[$column], $widths[$column] + \strlen((string) $cells[$column]) - mb_strlen((string) $cells[$column])), $columns));
        $this->say(rtrim($line(array_combine($columns, $columns))));

        foreach ($rows as $row) {
            $this->say(rtrim($line($row)));
        }

        return 0;
    }

    /**
     * @param list<string> $args
     *
     * @return list<string>
     */
    private static function need(array $args, int $count, string $usage): array
    {
        if (\count($args) < $count) {
            throw new \InvalidArgumentException('usage: rb-webhook-acceptor '.$usage);
        }

        return $args;
    }

    private function say(string $line): void
    {
        fwrite($this->out, $line.\PHP_EOL);
    }
}
