<?php

declare(strict_types=1);

namespace App\Auth;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use PDO;
use RuntimeException;

final class TokenService
{
    private const ACCESS_TTL_SECONDS = 900;
    private const REFRESH_TTL_SECONDS = 604800;

    public function __construct(
        private readonly PDO $pdo,
        private readonly string $jwtSecret,
        private readonly string $issuer = 'api.example.com'
    ) {}

    public function issueTokenPair(int $userId, string $role): array
    {
        $now = time();
        $accessExp = $now + self::ACCESS_TTL_SECONDS;

        $payload = [
            'iss' => $this->issuer,
            'sub' => $userId,
            'role' => $role,
            'iat' => $now,
            'exp' => $accessExp,
        ];

        $accessToken = JWT::encode($payload, $this->jwtSecret, 'HS256');
        $refreshToken = bin2hex(random_bytes(32));
        $refreshHash = hash('sha256', $refreshToken);
        $refreshExpiresAt = date('Y-m-d H:i:s', $now + self::REFRESH_TTL_SECONDS);

        $stmt = $this->pdo->prepare(
            'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (:user_id, :token_hash, :expires_at)'
        );
        $stmt->execute([
            'user_id' => $userId,
            'token_hash' => $refreshHash,
            'expires_at' => $refreshExpiresAt,
        ]);

        return [
            'access_token' => $accessToken,
            'refresh_token' => $refreshToken,
            'token_type' => 'Bearer',
            'expires_in' => self::ACCESS_TTL_SECONDS,
        ];
    }

    public function verifyAccessToken(string $jwt): object
    {
        return JWT::decode($jwt, new Key($this->jwtSecret, 'HS256'));
    }

    public function refreshTokens(string $plainRefreshToken): array
    {
        $tokenHash = hash('sha256', $plainRefreshToken);

        $this->pdo->beginTransaction();

        try {
            $stmt = $this->pdo->prepare(
                'SELECT id, user_id, expires_at, revoked_at FROM refresh_tokens WHERE token_hash = :token_hash FOR UPDATE'
            );
            $stmt->execute(['token_hash' => $tokenHash]);
            $record = $stmt->fetch(PDO::FETCH_ASSOC);

            if (!$record || $record['revoked_at'] !== null || strtotime($record['expires_at']) <= time()) {
                $this->pdo->rollBack();
                throw new RuntimeException('Invalid or expired refresh token', 401);
            }

            $revokeStmt = $this->pdo->prepare(
                'UPDATE refresh_tokens SET revoked_at = NOW() WHERE id = :id'
            );
            $revokeStmt->execute(['id' => $record['id']]);

            $userStmt = $this->pdo->prepare('SELECT id, role FROM users WHERE id = :id');
            $userStmt->execute(['id' => $record['user_id']]);
            $user = $userStmt->fetch(PDO::FETCH_ASSOC);

            if (!$user) {
                $this->pdo->rollBack();
                throw new RuntimeException('User not found', 401);
            }

            $tokens = $this->issueTokenPair((int) $user['id'], (string) $user['role']);
            $this->pdo->commit();

            return $tokens;
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    public function revokeRefreshToken(string $plainRefreshToken): void
    {
        $tokenHash = hash('sha256', $plainRefreshToken);
        $stmt = $this->pdo->prepare(
            'UPDATE refresh_tokens SET revoked_at = NOW() WHERE token_hash = :token_hash AND revoked_at IS NULL'
        );
        $stmt->execute(['token_hash' => $tokenHash]);
    }
}