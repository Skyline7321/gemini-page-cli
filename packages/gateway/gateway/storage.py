"""SQLite persistence layer for OAuth 2.1 clients, pairing codes, auth codes, and tokens.

Security invariants:
- Never stores plaintext secrets (client_secret, pairing_code, auth_code, access_token,
  refresh_token). Only SHA-256 hashes are persisted.
- Single-use artifacts (pairing codes, auth requests, auth codes) are consumed atomically.
- Refresh tokens do NOT rotate on refresh; their expiry is extended in place.
- Revoking a refresh token revokes all access tokens linked to it.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Callable, Optional


@dataclass(frozen=True)
class OAuthClientRecord:
    client_id: str
    client_secret_hash: Optional[str]
    client_name: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    response_types: tuple[str, ...]
    token_endpoint_auth_method: str
    scope: str
    created_at: float
    created_ip: str


@dataclass(frozen=True)
class AuthRequestRecord:
    req_id: str
    client_id: str
    redirect_uri: str
    scope: str
    state: Optional[str]
    code_challenge: str
    code_challenge_method: str
    resource: str
    created_at: float
    expires_at: float
    consumed_at: Optional[float]


@dataclass(frozen=True)
class AuthCodeRecord:
    code_hash: str
    client_id: str
    redirect_uri: str
    scope: str
    code_challenge: str
    code_challenge_method: str
    resource: str
    created_at: float
    expires_at: float
    used_at: Optional[float]


@dataclass(frozen=True)
class AccessTokenRecord:
    token_hash: str
    token_id: str
    client_id: str
    scope: str
    resource: str
    refresh_token_hash: Optional[str]
    created_at: float
    expires_at: float
    revoked_at: Optional[float]


@dataclass(frozen=True)
class RefreshTokenRecord:
    token_hash: str
    token_id: str
    client_id: str
    scope: str
    resource: str
    created_at: float
    last_used_at: Optional[float]
    expires_at: float
    revoked_at: Optional[float]
    absolute_expires_at: float = 0.0


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash TEXT,
    client_name TEXT NOT NULL,
    redirect_uris_json TEXT NOT NULL,
    grant_types_json TEXT NOT NULL,
    response_types_json TEXT NOT NULL,
    token_endpoint_auth_method TEXT NOT NULL,
    scope TEXT NOT NULL,
    created_at REAL NOT NULL,
    created_ip TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pairing_codes (
    code_hash TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at REAL,
    created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_requests (
    req_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    resource TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    consumed_at REAL,
    FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id)
);

CREATE TABLE IF NOT EXISTS auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL,
    resource TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at REAL,
    FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id)
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    created_at REAL NOT NULL,
    last_used_at REAL,
    expires_at REAL NOT NULL,
    absolute_expires_at REAL NOT NULL DEFAULT 0,
    revoked_at REAL,
    FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id)
);

CREATE TABLE IF NOT EXISTS access_tokens (
    token_hash TEXT PRIMARY KEY,
    token_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scope TEXT NOT NULL,
    resource TEXT NOT NULL,
    refresh_token_hash TEXT,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked_at REAL,
    FOREIGN KEY(client_id) REFERENCES oauth_clients(client_id)
);

CREATE INDEX IF NOT EXISTS idx_access_tokens_refresh ON access_tokens(refresh_token_hash);
CREATE INDEX IF NOT EXISTS idx_access_tokens_client ON access_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_access_tokens_expires ON access_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_client ON refresh_tokens(client_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_requests_client ON auth_requests(client_id);
CREATE INDEX IF NOT EXISTS idx_auth_requests_expires ON auth_requests(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON auth_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires ON pairing_codes(expires_at);
"""


class GatewayStorage:
    """Thread-safe SQLite store for OAuth 2.1 state with TTL cleanup and bounded tables."""

    def __init__(
        self,
        db_path: Path,
        *,
        clock: Callable[[], float] = time.time,
        expired_token_retention_s: float = 86400.0,
        purge_interval_s: float = 60.0,
        max_pending_auth_requests: int = 64,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._clock = clock
        self._expired_token_retention_s = max(0.0, float(expired_token_retention_s))
        self._purge_interval_s = max(1.0, float(purge_interval_s))
        self._max_pending_auth_requests = max(1, int(max_pending_auth_requests))
        self._last_purge_at: float = 0.0
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,  # explicit transactions
            timeout=10.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._ensure_migrations_locked()
        self.purge_expired()

    def _ensure_migrations_locked(self) -> None:
        cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(refresh_tokens)").fetchall()
        }
        if "absolute_expires_at" not in cols:
            self._conn.execute(
                "ALTER TABLE refresh_tokens ADD COLUMN absolute_expires_at REAL NOT NULL DEFAULT 0"
            )
            self._conn.execute(
                "UPDATE refresh_tokens SET absolute_expires_at = expires_at WHERE absolute_expires_at <= 0"
            )

    def now(self) -> float:
        return float(self._clock())

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def purge_expired(
        self,
        now: Optional[float] = None,
        *,
        token_retention_s: Optional[float] = None,
    ) -> dict[str, int]:
        """Delete expired ephemeral records and stale expired/revoked tokens."""
        ts = self.now() if now is None else float(now)
        retention = (
            self._expired_token_retention_s
            if token_retention_s is None
            else max(0.0, float(token_retention_s))
        )
        token_cutoff = ts - retention
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                d_req = self._conn.execute(
                    "DELETE FROM auth_requests WHERE expires_at <= ? OR consumed_at IS NOT NULL",
                    (ts,),
                ).rowcount
                d_code = self._conn.execute(
                    "DELETE FROM auth_codes WHERE expires_at <= ?",
                    (ts,),
                ).rowcount
                d_pair = self._conn.execute(
                    "DELETE FROM pairing_codes WHERE expires_at <= ? OR used_at IS NOT NULL",
                    (ts,),
                ).rowcount
                d_at = self._conn.execute(
                    """
                    DELETE FROM access_tokens
                    WHERE expires_at <= ? OR (revoked_at IS NOT NULL AND revoked_at <= ?)
                    """,
                    (token_cutoff, token_cutoff),
                ).rowcount
                d_rt = self._conn.execute(
                    """
                    DELETE FROM refresh_tokens
                    WHERE expires_at <= ?
                       OR (absolute_expires_at > 0 AND absolute_expires_at <= ?)
                       OR (revoked_at IS NOT NULL AND revoked_at <= ?)
                    """,
                    (token_cutoff, token_cutoff, token_cutoff),
                ).rowcount
                self._conn.execute("COMMIT")
                self._last_purge_at = ts
                return {
                    "auth_requests": int(d_req),
                    "auth_codes": int(d_code),
                    "pairing_codes": int(d_pair),
                    "access_tokens": int(d_at),
                    "refresh_tokens": int(d_rt),
                }
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def maybe_purge(self) -> Optional[dict[str, int]]:
        ts = self.now()
        if ts - self._last_purge_at >= self._purge_interval_s:
            return self.purge_expired(ts)
        return None

    # -- OAuth Clients --

    def create_client(self, record: OAuthClientRecord) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO oauth_clients (
                        client_id, client_secret_hash, client_name,
                        redirect_uris_json, grant_types_json, response_types_json,
                        token_endpoint_auth_method, scope, created_at, created_ip
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.client_id,
                        record.client_secret_hash,
                        record.client_name,
                        json.dumps(list(record.redirect_uris)),
                        json.dumps(list(record.grant_types)),
                        json.dumps(list(record.response_types)),
                        record.token_endpoint_auth_method,
                        record.scope,
                        record.created_at,
                        record.created_ip,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_client(self, client_id: str) -> Optional[OAuthClientRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if row is None:
            return None
        return OAuthClientRecord(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            client_name=row["client_name"],
            redirect_uris=tuple(json.loads(row["redirect_uris_json"])),
            grant_types=tuple(json.loads(row["grant_types_json"])),
            response_types=tuple(json.loads(row["response_types_json"])),
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            scope=row["scope"],
            created_at=float(row["created_at"]),
            created_ip=row["created_ip"],
        )

    # -- Pairing Codes --

    def create_pairing_code(
        self,
        *,
        code_hash: str,
        ttl_s: float,
        created_by: str = "cli",
    ) -> float:
        """Create a single in-flight pairing code, invalidating any prior unused or expired codes."""
        self.maybe_purge()
        now = self.now()
        expires_at = now + ttl_s
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # H-14: enforce single in-flight pairing code by removing prior unused/expired codes
                self._conn.execute(
                    "DELETE FROM pairing_codes WHERE used_at IS NULL OR expires_at <= ?",
                    (now,),
                )
                self._conn.execute(
                    """
                    INSERT INTO pairing_codes (code_hash, created_at, expires_at, used_at, created_by)
                    VALUES (?, ?, ?, NULL, ?)
                    """,
                    (code_hash, now, expires_at, created_by),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return expires_at

    def consume_pairing_code(self, code_hash: str) -> bool:
        """Atomically consume a valid, unexpired, unused pairing code."""
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE pairing_codes
                    SET used_at = ?
                    WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?
                    """,
                    (now, code_hash, now),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount == 1
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # -- Pending Authorization Requests --

    def create_auth_request(self, record: AuthRequestRecord) -> None:
        """Insert a pending auth_request with per-client dedup and global cap (H-2)."""
        self.maybe_purge()
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # Purge expired/consumed and deduplicate any prior unconsumed request for this client
                self._conn.execute(
                    "DELETE FROM auth_requests WHERE expires_at <= ? OR consumed_at IS NOT NULL",
                    (now,),
                )
                self._conn.execute(
                    "DELETE FROM auth_requests WHERE client_id = ? AND consumed_at IS NULL",
                    (record.client_id,),
                )
                self._conn.execute(
                    """
                    INSERT INTO auth_requests (
                        req_id, client_id, redirect_uri, scope, state,
                        code_challenge, code_challenge_method, resource,
                        created_at, expires_at, consumed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        record.req_id,
                        record.client_id,
                        record.redirect_uri,
                        record.scope,
                        record.state,
                        record.code_challenge,
                        record.code_challenge_method,
                        record.resource,
                        record.created_at,
                        record.expires_at,
                    ),
                )
                total = int(self._conn.execute("SELECT COUNT(*) FROM auth_requests").fetchone()[0])
                overflow = total - self._max_pending_auth_requests
                if overflow > 0:
                    self._conn.execute(
                        """
                        DELETE FROM auth_requests
                        WHERE req_id IN (
                            SELECT req_id FROM auth_requests
                            ORDER BY created_at ASC
                            LIMIT ?
                        )
                        """,
                        (overflow,),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_auth_request(self, req_id: str) -> Optional[AuthRequestRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM auth_requests WHERE req_id = ?",
                (req_id,),
            ).fetchone()
        if row is None:
            return None
        return AuthRequestRecord(
            req_id=row["req_id"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            scope=row["scope"],
            state=row["state"],
            code_challenge=row["code_challenge"],
            code_challenge_method=row["code_challenge_method"],
            resource=row["resource"],
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
            consumed_at=float(row["consumed_at"]) if row["consumed_at"] is not None else None,
        )

    def consume_auth_request(self, req_id: str) -> Optional[AuthRequestRecord]:
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE auth_requests
                    SET consumed_at = ?
                    WHERE req_id = ? AND consumed_at IS NULL AND expires_at > ?
                    """,
                    (now, req_id, now),
                )
                if cur.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return None
                row = self._conn.execute(
                    "SELECT * FROM auth_requests WHERE req_id = ?",
                    (req_id,),
                ).fetchone()
                self._conn.execute("COMMIT")
                if row is None:
                    return None
                return AuthRequestRecord(
                    req_id=row["req_id"],
                    client_id=row["client_id"],
                    redirect_uri=row["redirect_uri"],
                    scope=row["scope"],
                    state=row["state"],
                    code_challenge=row["code_challenge"],
                    code_challenge_method=row["code_challenge_method"],
                    resource=row["resource"],
                    created_at=float(row["created_at"]),
                    expires_at=float(row["expires_at"]),
                    consumed_at=now,
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # -- Authorization Codes --

    def create_auth_code(self, record: AuthCodeRecord) -> None:
        self.maybe_purge()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO auth_codes (
                        code_hash, client_id, redirect_uri, scope,
                        code_challenge, code_challenge_method, resource,
                        created_at, expires_at, used_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        record.code_hash,
                        record.client_id,
                        record.redirect_uri,
                        record.scope,
                        record.code_challenge,
                        record.code_challenge_method,
                        record.resource,
                        record.created_at,
                        record.expires_at,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_auth_code(self, code_hash: str) -> Optional[AuthCodeRecord]:
        """Read-only lookup of an authorization code so callers validate before consuming."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM auth_codes WHERE code_hash = ?",
                (code_hash,),
            ).fetchone()
        if row is None:
            return None
        return AuthCodeRecord(
            code_hash=row["code_hash"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            scope=row["scope"],
            code_challenge=row["code_challenge"],
            code_challenge_method=row["code_challenge_method"],
            resource=row["resource"],
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
            used_at=float(row["used_at"]) if row["used_at"] is not None else None,
        )

    def consume_auth_code(self, code_hash: str) -> Optional[AuthCodeRecord]:
        """Atomically consume a single-use authorization code."""
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    UPDATE auth_codes
                    SET used_at = ?
                    WHERE code_hash = ? AND used_at IS NULL AND expires_at > ?
                    """,
                    (now, code_hash, now),
                )
                if cur.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    return None
                row = self._conn.execute(
                    "SELECT * FROM auth_codes WHERE code_hash = ?",
                    (code_hash,),
                ).fetchone()
                self._conn.execute("COMMIT")
                if row is None:
                    return None
                return AuthCodeRecord(
                    code_hash=row["code_hash"],
                    client_id=row["client_id"],
                    redirect_uri=row["redirect_uri"],
                    scope=row["scope"],
                    code_challenge=row["code_challenge"],
                    code_challenge_method=row["code_challenge_method"],
                    resource=row["resource"],
                    created_at=float(row["created_at"]),
                    expires_at=float(row["expires_at"]),
                    used_at=now,
                )
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # -- Access & Refresh Tokens --

    def create_refresh_token(
        self,
        record: RefreshTokenRecord,
        *,
        max_active_per_client: Optional[int] = None,
    ) -> int:
        """Create a refresh token and optionally enforce a per-client active cap.

        Returns the number of oldest excess refresh tokens revoked for this client.
        """
        self.maybe_purge()
        now = self.now()
        abs_exp = record.absolute_expires_at if record.absolute_expires_at > 0 else record.expires_at
        revoked_excess = 0
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO refresh_tokens (
                        token_hash, token_id, client_id, scope, resource,
                        created_at, last_used_at, expires_at, absolute_expires_at, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        record.token_hash,
                        record.token_id,
                        record.client_id,
                        record.scope,
                        record.resource,
                        record.created_at,
                        record.last_used_at,
                        record.expires_at,
                        abs_exp,
                    ),
                )
                if max_active_per_client is not None and max_active_per_client >= 1:
                    active_rows = self._conn.execute(
                        """
                        SELECT token_hash FROM refresh_tokens
                        WHERE client_id = ?
                          AND revoked_at IS NULL
                          AND expires_at > ?
                          AND (absolute_expires_at <= 0 OR absolute_expires_at > ?)
                        ORDER BY created_at DESC, rowid DESC
                        """,
                        (record.client_id, now, now),
                    ).fetchall()
                    for excess_row in active_rows[max_active_per_client:]:
                        ehash = excess_row["token_hash"]
                        self._conn.execute(
                            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE token_hash = ?",
                            (now, ehash),
                        )
                        self._conn.execute(
                            "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE refresh_token_hash = ? AND revoked_at IS NULL",
                            (now, ehash),
                        )
                        revoked_excess += 1
                self._conn.execute("COMMIT")
                return revoked_excess
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def create_access_token(self, record: AccessTokenRecord) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO access_tokens (
                        token_hash, token_id, client_id, scope, resource,
                        refresh_token_hash, created_at, expires_at, revoked_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        record.token_hash,
                        record.token_id,
                        record.client_id,
                        record.scope,
                        record.resource,
                        record.refresh_token_hash,
                        record.created_at,
                        record.expires_at,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_access_token(self, token_hash: str) -> Optional[AccessTokenRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM access_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        return AccessTokenRecord(
            token_hash=row["token_hash"],
            token_id=row["token_id"],
            client_id=row["client_id"],
            scope=row["scope"],
            resource=row["resource"],
            refresh_token_hash=row["refresh_token_hash"],
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
            revoked_at=float(row["revoked_at"]) if row["revoked_at"] is not None else None,
        )

    def get_refresh_token(self, token_hash: str) -> Optional[RefreshTokenRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM refresh_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        if row is None:
            return None
        abs_exp = float(row["absolute_expires_at"]) if row["absolute_expires_at"] else float(row["expires_at"])
        return RefreshTokenRecord(
            token_hash=row["token_hash"],
            token_id=row["token_id"],
            client_id=row["client_id"],
            scope=row["scope"],
            resource=row["resource"],
            created_at=float(row["created_at"]),
            last_used_at=float(row["last_used_at"]) if row["last_used_at"] is not None else None,
            expires_at=float(row["expires_at"]),
            revoked_at=float(row["revoked_at"]) if row["revoked_at"] is not None else None,
            absolute_expires_at=abs_exp,
        )

    def extend_refresh_token(self, token_hash: str, *, new_expires_at: float) -> Optional[float]:
        """Non-rotating refresh: extend TTL in place, clamped to absolute_expires_at.

        Returns effective new expires_at if active and extended, or None if inactive/expired.
        """
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT expires_at, absolute_expires_at, revoked_at
                    FROM refresh_tokens
                    WHERE token_hash = ?
                    """,
                    (token_hash,),
                ).fetchone()
                if row is None or row["revoked_at"] is not None:
                    self._conn.execute("ROLLBACK")
                    return None
                cur_exp = float(row["expires_at"])
                abs_exp = float(row["absolute_expires_at"]) if row["absolute_expires_at"] else 0.0
                if cur_exp <= now or (abs_exp > 0 and abs_exp <= now):
                    self._conn.execute("ROLLBACK")
                    return None
                effective_exp = min(new_expires_at, abs_exp) if abs_exp > 0 else new_expires_at
                cur = self._conn.execute(
                    """
                    UPDATE refresh_tokens
                    SET last_used_at = ?, expires_at = ?
                    WHERE token_hash = ?
                      AND revoked_at IS NULL
                      AND expires_at > ?
                      AND (absolute_expires_at <= 0 OR absolute_expires_at > ?)
                    """,
                    (now, effective_exp, token_hash, now, now),
                )
                self._conn.execute("COMMIT")
                return effective_exp if cur.rowcount == 1 else None
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def revoke_token(
        self,
        token_hash: str,
        *,
        client_id: Optional[str] = None,
    ) -> tuple[Optional[str], Optional[str], int]:
        """Revoke an access or refresh token (and linked access tokens for a refresh token).

        Returns (revoked_kind, token_id, revoked_access_count).
        """
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                # Check refresh tokens first
                rt = self._conn.execute(
                    "SELECT token_id, client_id, revoked_at FROM refresh_tokens WHERE token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if rt is not None:
                    if client_id is not None and rt["client_id"] != client_id:
                        self._conn.execute("ROLLBACK")
                        return None, None, 0
                    self._conn.execute(
                        "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE token_hash = ?",
                        (now, token_hash),
                    )
                    cur_at = self._conn.execute(
                        """
                        UPDATE access_tokens
                        SET revoked_at = COALESCE(revoked_at, ?)
                        WHERE refresh_token_hash = ? AND revoked_at IS NULL
                        """,
                        (now, token_hash),
                    )
                    self._conn.execute("COMMIT")
                    return "refresh_token", str(rt["token_id"]), int(cur_at.rowcount)

                # Check access tokens
                at = self._conn.execute(
                    "SELECT token_id, client_id, revoked_at FROM access_tokens WHERE token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if at is not None:
                    if client_id is not None and at["client_id"] != client_id:
                        self._conn.execute("ROLLBACK")
                        return None, None, 0
                    self._conn.execute(
                        "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, ?) WHERE token_hash = ?",
                        (now, token_hash),
                    )
                    self._conn.execute("COMMIT")
                    return "access_token", str(at["token_id"]), 1

                self._conn.execute("ROLLBACK")
                return None, None, 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def revoke_all_tokens(self) -> tuple[int, int]:
        """Revoke all active access and refresh tokens. Returns (access_count, refresh_count)."""
        now = self.now()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                c_at = self._conn.execute(
                    "UPDATE access_tokens SET revoked_at = ? WHERE revoked_at IS NULL",
                    (now,),
                ).rowcount
                c_rt = self._conn.execute(
                    "UPDATE refresh_tokens SET revoked_at = ? WHERE revoked_at IS NULL",
                    (now,),
                ).rowcount
                self._conn.execute("COMMIT")
                return int(c_at), int(c_rt)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def count_pending_auth_requests(self) -> int:
        """Return count of unconsumed, unexpired OAuth authorization requests."""
        now = self.now()
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM auth_requests WHERE consumed_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()
        return int(row[0]) if row else 0

    def latest_pairing_code_created_at(self) -> Optional[float]:
        """Return most recent pairing_codes.created_at timestamp (if any row remains)."""
        with self._lock:
            row = self._conn.execute("SELECT MAX(created_at) FROM pairing_codes").fetchone()
        return float(row[0]) if row and row[0] is not None else None

    def latest_active_token_created_at(self, *, since_ts: float = 0.0) -> Optional[float]:
        """Return most recent created_at among active access/refresh tokens at or after since_ts."""
        now = self.now()
        with self._lock:
            r_at = self._conn.execute(
                """
                SELECT MAX(created_at) FROM access_tokens
                WHERE revoked_at IS NULL AND expires_at > ? AND created_at >= ?
                """,
                (now, float(since_ts)),
            ).fetchone()
            r_rt = self._conn.execute(
                """
                SELECT MAX(created_at) FROM refresh_tokens
                WHERE revoked_at IS NULL AND expires_at > ? AND created_at >= ?
                """,
                (now, float(since_ts)),
            ).fetchone()
        vals = [
            float(r[0])
            for r in (r_at, r_rt)
            if r is not None and r[0] is not None
        ]
        return max(vals) if vals else None

    def stats(self) -> dict[str, int]:
        now = self.now()
        with self._lock:
            clients = self._conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0]
            active_access = self._conn.execute(
                "SELECT COUNT(*) FROM access_tokens WHERE revoked_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()[0]
            active_refresh = self._conn.execute(
                "SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()[0]
            active_pairing = self._conn.execute(
                "SELECT COUNT(*) FROM pairing_codes WHERE used_at IS NULL AND expires_at > ?",
                (now,),
            ).fetchone()[0]
        return {
            "clients": int(clients),
            "active_access_tokens": int(active_access),
            "active_refresh_tokens": int(active_refresh),
            "active_pairing_codes": int(active_pairing),
        }
