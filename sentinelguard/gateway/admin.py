"""Admin dashboard state and client-token management for the gateway."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from sentinelguard.gateway.config import GatewayConfig, normalize_policy_actions
from sentinelguard.gateway.operations import GatewayClient

ADMIN_COOKIE_NAME = "sentinelguard_admin_session"
OWNER_ROLE = "owner"
ADMIN_ROLE = "admin"
VIEWER_ROLE = "viewer"
MEMBER_ROLE = "member"
_PASSWORD_ITERATIONS = 200_000
_ADMIN_STORE_CACHE: dict[str, "GatewayAdminStore"] = {}


@dataclass(frozen=True)
class AdminIdentity:
    """Authenticated dashboard user identity."""

    username: str
    role: str
    tenant_id: Optional[str] = None
    team_id: Optional[str] = None

    def can_access(self, tenant_id: Optional[str], team_id: Optional[str]) -> bool:
        return self.role == OWNER_ROLE or bool(
            self.tenant_id
            and self.team_id
            and (self.tenant_id, self.team_id) == (tenant_id, team_id)
        )


@dataclass(frozen=True)
class StoredGatewayToken:
    """One gateway client token record without raw token material."""

    id: str
    name: str
    enabled: bool
    token_prefix: str
    tenant_id: Optional[str] = None
    team_id: Optional[str] = None
    user_id: Optional[str] = None
    allowed_models: tuple[str, ...] = ()
    policy_actions: dict[str, str] = field(default_factory=dict)
    max_requests: Optional[int] = None
    max_tokens: Optional[int] = None
    max_budget: Optional[float] = None
    budget_reset: Optional[str] = None
    created_at: int = 0
    updated_at: int = 0
    rotated_at: Optional[int] = None
    last_used_at: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key_id": self.id,
            "name": self.name,
            "enabled": self.enabled,
            "token_prefix": self.token_prefix,
            "tenant_id": self.tenant_id,
            "team_id": self.team_id,
            "user_id": self.user_id,
            "allowed_models": list(self.allowed_models),
            "policy_actions": normalize_policy_actions(self.policy_actions),
            "max_requests": self.max_requests,
            "max_tokens": self.max_tokens,
            "max_budget": self.max_budget,
            "budget_reset": self.budget_reset,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "rotated_at": self.rotated_at,
            "last_used_at": self.last_used_at,
            "source": "dashboard",
            "managed": True,
        }


@dataclass(frozen=True)
class StoredProviderSecret:
    """One encrypted upstream provider API key record."""

    provider_name: str
    secret_hint: str
    created_at: int = 0
    updated_at: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_name": self.provider_name,
            "configured": True,
            "secret_hint": self.secret_hint,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "source": "dashboard",
        }


class GatewayAdminStore:
    """SQLite-backed dashboard users, sessions, and managed gateway tokens."""

    def __init__(self, config: GatewayConfig) -> None:
        self.config = config
        self.path = _admin_state_path(config)
        self._lock = threading.RLock()
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()
        self._seed_default_users()

    def verify_user(self, username: str, password: str) -> Optional[AdminIdentity]:
        username = username.strip()
        if not username or not password:
            return None
        with self._lock:
            row = self._conn().execute(
                "SELECT * FROM gateway_admin_users WHERE username = ?",
                (username,),
            ).fetchone()
        if row is None or not _verify_password(password, str(row["password_hash"])):
            return None
        return _identity_from_row(row)

    def create_session(self, identity: AdminIdentity) -> str:
        token = secrets.token_urlsafe(32)
        ttl = max(300, int(getattr(self.config, "admin_session_ttl_seconds", 28800) or 28800))
        expires_at = int(time.time()) + ttl
        with self._lock:
            with self._conn() as conn:
                conn.execute("DELETE FROM gateway_admin_sessions WHERE expires_at <= ?", (int(time.time()),))
                conn.execute(
                    "INSERT INTO gateway_admin_sessions VALUES (?, ?, ?)",
                    (_hash_token(token), identity.username, expires_at),
                )
        return token

    def get_session(self, token: Optional[str]) -> Optional[AdminIdentity]:
        if not token:
            return None
        now = int(time.time())
        with self._lock:
            row = self._conn().execute(
                """
                SELECT users.* FROM gateway_admin_sessions AS sessions
                JOIN gateway_admin_users AS users ON sessions.username = users.username
                WHERE sessions.token_hash = ? AND sessions.expires_at > ?
                """,
                (_hash_token(token), now),
            ).fetchone()
        return _identity_from_row(row) if row else None

    def delete_session(self, token: Optional[str]) -> None:
        if not token:
            return
        with self._lock:
            with self._conn() as conn:
                conn.execute("DELETE FROM gateway_admin_sessions WHERE token_hash = ?", (_hash_token(token),))

    def list_users(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn().execute(
                "SELECT username, role, tenant_id, team_id, created_at FROM gateway_admin_users ORDER BY username"
            ).fetchall()
        return [dict(row) for row in rows]

    def create_user(
        self, username: str, password: str, role: str, tenant_id: str, team_id: str
    ) -> AdminIdentity:
        username, tenant_id, team_id = username.strip(), tenant_id.strip(), team_id.strip()
        if not username or not tenant_id or not team_id or len(password) < 12:
            raise ValueError("Provide a username, tenant, team, and password of at least 12 characters")
        if role not in {ADMIN_ROLE, MEMBER_ROLE, VIEWER_ROLE}:
            raise ValueError("Role must be admin, member, or viewer")
        try:
            with self._lock, self._conn() as conn:
                conn.execute(
                    """
                    INSERT INTO gateway_admin_users
                    (username, password_hash, role, created_at, tenant_id, team_id)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (username, _hash_password(password), role, int(time.time()), tenant_id, team_id),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("Dashboard username already exists") from exc
        return AdminIdentity(username, role, tenant_id, team_id)

    def has_clients(self) -> bool:
        with self._lock:
            count = self._conn().execute(
                "SELECT COUNT(*) FROM gateway_clients"
            ).fetchone()[0]
        return int(count) > 0

    def list_clients(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn().execute(
                "SELECT * FROM gateway_clients ORDER BY name"
            ).fetchall()
        return [_stored_token_from_row(row).to_dict() for row in rows]

    def provider_secret_storage_status(self) -> dict[str, Any]:
        return _provider_secret_storage_status(self.config)

    def list_provider_secrets(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn().execute(
                "SELECT * FROM gateway_provider_secrets ORDER BY provider_name"
            ).fetchall()
        return {
            str(row["provider_name"]): _stored_provider_secret_from_row(row).to_dict()
            for row in rows
        }

    def provider_secret(self, provider_name: str) -> Optional[str]:
        fernet = _provider_secret_fernet(self.config)
        if fernet is None:
            return None
        with self._lock:
            row = self._conn().execute(
                "SELECT encrypted_api_key FROM gateway_provider_secrets WHERE provider_name = ?",
                (provider_name,),
            ).fetchone()
        if row is None:
            return None
        try:
            return fernet.decrypt(str(row["encrypted_api_key"]).encode("ascii")).decode("utf-8")
        except Exception:
            return None

    def set_provider_secret(self, provider_name: str, api_key: str) -> dict[str, Any]:
        provider_name = str(provider_name or "").strip()
        api_key = str(api_key or "").strip()
        if not provider_name:
            raise ValueError("Provider name is required")
        if not api_key:
            raise ValueError("Provider API key is required")
        fernet = _require_provider_secret_fernet(self.config)
        encrypted = fernet.encrypt(api_key.encode("utf-8")).decode("ascii")
        now = int(time.time())
        with self._lock:
            self._conn().execute(
                """
                INSERT INTO gateway_provider_secrets (
                    provider_name, encrypted_api_key, secret_hint, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(provider_name) DO UPDATE SET
                    encrypted_api_key = excluded.encrypted_api_key,
                    secret_hint = excluded.secret_hint,
                    updated_at = excluded.updated_at
                """,
                (provider_name, encrypted, _secret_hint(api_key), now, now),
            )
            self._conn().commit()
        return self.list_provider_secrets()[provider_name]

    def delete_provider_secret(self, provider_name: str) -> None:
        with self._lock:
            self._conn().execute(
                "DELETE FROM gateway_provider_secrets WHERE provider_name = ?",
                (provider_name,),
            )
            self._conn().commit()

    def get_client(self, client_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn().execute(
                "SELECT * FROM gateway_clients WHERE id = ?",
                (client_id,),
            ).fetchone()
        return _stored_token_from_row(row).to_dict() if row is not None else None

    def client_from_token(self, token: str) -> Optional[GatewayClient]:
        token_hash = _hash_token(token)
        now = int(time.time())
        with self._lock:
            row = self._conn().execute(
                "SELECT * FROM gateway_clients WHERE token_hash = ? AND enabled = 1",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            self._conn().execute(
                "UPDATE gateway_clients SET last_used_at = ? WHERE id = ?",
                (now, row["id"]),
            )
            self._conn().commit()
        stored = _stored_token_from_row(row)
        return GatewayClient(
            key_id=stored.id,
            name=stored.name,
            tenant_id=stored.tenant_id,
            team_id=stored.team_id,
            user_id=stored.user_id,
            allowed_models=stored.allowed_models,
            policy_actions=normalize_policy_actions(stored.policy_actions),
            max_requests=stored.max_requests,
            max_tokens=stored.max_tokens,
            max_budget=stored.max_budget,
            budget_reset=stored.budget_reset,
        )

    def create_client(
        self,
        *,
        name: str,
        tenant_id: Optional[str] = None,
        team_id: Optional[str] = None,
        user_id: Optional[str] = None,
        allowed_models: Optional[list[str]] = None,
        policy_actions: Optional[dict[str, str]] = None,
        max_requests: Optional[int] = None,
        max_tokens: Optional[int] = None,
        max_budget: Optional[float] = None,
        budget_reset: Optional[str] = None,
    ) -> tuple[dict[str, Any], str]:
        name = name.strip()
        if not name:
            raise ValueError("Client name is required")
        raw_token = generate_gateway_token()
        client_id = _client_id()
        now = int(time.time())
        allowed = _normalize_allowed_models(allowed_models)
        policy = normalize_policy_actions(policy_actions)
        with self._lock:
            try:
                self._conn().execute(
                    """
                    INSERT INTO gateway_clients (
                        id, name, token_hash, token_prefix, enabled,
                        tenant_id, team_id, user_id, allowed_models_json, policy_actions_json,
                        max_requests, max_tokens, max_budget, budget_reset,
                        created_at, updated_at, rotated_at, last_used_at
                    )
                    VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        client_id,
                        name,
                        _hash_token(raw_token),
                        _token_prefix(raw_token),
                        _blank_to_none(tenant_id),
                        _blank_to_none(team_id),
                        _blank_to_none(user_id),
                        json.dumps(allowed, sort_keys=True),
                        json.dumps(policy, sort_keys=True),
                        max_requests,
                        max_tokens,
                        max_budget,
                        _blank_to_none(budget_reset),
                        now,
                        now,
                        now,
                    ),
                )
                self._conn().commit()
            except sqlite3.IntegrityError as exc:
                raise ValueError("A client with that name already exists") from exc
        client = self.get_client(client_id)
        if client is None:
            raise RuntimeError("Failed to create gateway client")
        return client, raw_token

    def rotate_client(
        self, client_id: str, *, identity: Optional[AdminIdentity] = None
    ) -> tuple[dict[str, Any], str]:
        raw_token = generate_gateway_token()
        now = int(time.time())
        clause, values = _client_scope(identity)
        with self._lock, self._conn() as conn:
            cursor = conn.execute(
                """
                UPDATE gateway_clients
                SET token_hash = ?, token_prefix = ?, rotated_at = ?, updated_at = ?
                WHERE id = ?
                """ + clause,
                (_hash_token(raw_token), _token_prefix(raw_token), now, now, client_id, *values),
            )
            if cursor.rowcount != 1:
                raise KeyError("Gateway client not found")
            client = _stored_token_from_row(
                conn.execute("SELECT * FROM gateway_clients WHERE id = ?", (client_id,)).fetchone()
            ).to_dict()
        return client, raw_token

    def update_client(
        self,
        client_id: str,
        *,
        enabled: Optional[bool] = None,
        tenant_id: Optional[str] = None,
        team_id: Optional[str] = None,
        user_id: Optional[str] = None,
        allowed_models: Optional[list[str]] = None,
        policy_actions: Optional[dict[str, str]] = None,
        max_requests: Optional[int] = None,
        max_tokens: Optional[int] = None,
        max_budget: Optional[float] = None,
        budget_reset: Optional[str] = None,
        identity: Optional[AdminIdentity] = None,
    ) -> dict[str, Any]:
        existing = self.get_client(client_id)
        if existing is None:
            raise KeyError("Gateway client not found")
        if identity is not None and not identity.can_access(existing["tenant_id"], existing["team_id"]):
            raise KeyError("Gateway client not found")
        if (
            tenant_id is not None and _blank_to_none(tenant_id) != existing["tenant_id"]
            or team_id is not None and _blank_to_none(team_id) != existing["team_id"]
        ):
            raise ValueError("Create a new client key to change its tenant or team")

        updates: dict[str, Any] = {"updated_at": int(time.time())}
        if enabled is not None:
            updates["enabled"] = 1 if enabled else 0
        if user_id is not None:
            updates["user_id"] = _blank_to_none(user_id)
        if allowed_models is not None:
            updates["allowed_models_json"] = json.dumps(
                _normalize_allowed_models(allowed_models),
                sort_keys=True,
            )
        if policy_actions is not None:
            updates["policy_actions_json"] = json.dumps(
                normalize_policy_actions(policy_actions),
                sort_keys=True,
            )
        if max_requests is not None:
            updates["max_requests"] = max_requests
        if max_tokens is not None:
            updates["max_tokens"] = max_tokens
        if max_budget is not None:
            updates["max_budget"] = max_budget
        if budget_reset is not None:
            updates["budget_reset"] = _blank_to_none(budget_reset)

        assignments = ", ".join(f"{column} = ?" for column in updates)
        clause, scope_values = _client_scope(identity)
        with self._lock, self._conn() as conn:
            cursor = conn.execute(
                f"UPDATE gateway_clients SET {assignments} WHERE id = ?" + clause,
                (*updates.values(), client_id, *scope_values),
            )
            if cursor.rowcount != 1:
                raise KeyError("Gateway client not found")
            return _stored_token_from_row(
                conn.execute("SELECT * FROM gateway_clients WHERE id = ?", (client_id,)).fetchone()
            ).to_dict()

    def security_warnings(self) -> list[str]:
        warnings = []
        admin_password_env = getattr(
            self.config,
            "admin_password_env",
            "SENTINELGUARD_ADMIN_PASSWORD",
        )
        viewer_password_env = getattr(
            self.config,
            "admin_viewer_password_env",
            "SENTINELGUARD_VIEWER_PASSWORD",
        )
        if not os.getenv(admin_password_env):
            warnings.append(
                f"Set {admin_password_env} to provision a dashboard owner on a new deployment."
            )
        if not os.getenv(viewer_password_env):
            warnings.append(
                "Provision team-scoped accounts from the dashboard owner account."
            )
        return warnings

    def _seed_default_users(self) -> None:
        admin_username_env = getattr(
            self.config,
            "admin_username_env",
            "SENTINELGUARD_ADMIN_USERNAME",
        )
        admin_password_env = getattr(
            self.config,
            "admin_password_env",
            "SENTINELGUARD_ADMIN_PASSWORD",
        )
        viewer_username_env = getattr(
            self.config,
            "admin_viewer_username_env",
            "SENTINELGUARD_VIEWER_USERNAME",
        )
        viewer_password_env = getattr(
            self.config,
            "admin_viewer_password_env",
            "SENTINELGUARD_VIEWER_PASSWORD",
        )
        admin_username = os.getenv(admin_username_env, "admin")
        admin_password = os.getenv(admin_password_env)
        if admin_password == "sentinelguard":
            admin_password = None
        viewer_username = os.getenv(viewer_username_env, "viewer")
        viewer_password = os.getenv(viewer_password_env)
        now = int(time.time())
        with self._lock, self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            owner = conn.execute(
                "SELECT 1 FROM gateway_admin_users WHERE role = ?", (OWNER_ROLE,)
            ).fetchone()
            existing = conn.execute(
                "SELECT * FROM gateway_admin_users WHERE username = ?", (admin_username,)
            ).fetchone()
            if (
                owner is None
                and existing
                and existing["role"] == ADMIN_ROLE
                and existing["tenant_id"] is None
                and existing["team_id"] is None
            ):
                legacy_password = existing["password_hash"]
                if _verify_password("sentinelguard", legacy_password):
                    legacy_password = _hash_password(admin_password) if admin_password else None
                if legacy_password:
                    conn.execute(
                        "UPDATE gateway_admin_users SET role = ?, password_hash = ? WHERE username = ?",
                        (OWNER_ROLE, legacy_password, admin_username),
                    )
            elif owner is None and existing is None and admin_password:
                conn.execute(
                    "INSERT INTO gateway_admin_users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (admin_username, _hash_password(admin_password), OWNER_ROLE, now),
                )
        if viewer_password and viewer_username != admin_username:
            self._insert_user_if_missing(viewer_username, viewer_password, VIEWER_ROLE, now)

    def _insert_user_if_missing(
        self,
        username: str,
        password: str,
        role: str,
        created_at: int,
    ) -> None:
        with self._lock:
            existing = self._conn().execute(
                "SELECT username FROM gateway_admin_users WHERE username = ?",
                (username,),
            ).fetchone()
            if existing is not None:
                return
            self._conn().execute(
                """
                INSERT INTO gateway_admin_users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (username, _hash_password(password), role, created_at),
            )
            self._conn().commit()

    def _init_db(self) -> None:
        with self._lock:
            self._conn().execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_admin_users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )
                """
            )
            self._conn().execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_clients (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    token_hash TEXT NOT NULL UNIQUE,
                    token_prefix TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    tenant_id TEXT,
                    team_id TEXT,
                    user_id TEXT,
                    allowed_models_json TEXT NOT NULL,
                    policy_actions_json TEXT NOT NULL DEFAULT '{}',
                    max_requests INTEGER,
                    max_tokens INTEGER,
                    max_budget REAL,
                    budget_reset TEXT,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    rotated_at INTEGER,
                    last_used_at INTEGER
                )
                """
            )
            self._conn().execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_provider_secrets (
                    provider_name TEXT PRIMARY KEY,
                    encrypted_api_key TEXT NOT NULL,
                    secret_hint TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            self._ensure_column(
                "gateway_clients",
                "policy_actions_json",
                "TEXT NOT NULL DEFAULT '{}'",
            )
            self._ensure_column("gateway_admin_users", "tenant_id", "TEXT")
            self._ensure_column("gateway_admin_users", "team_id", "TEXT")
            self._conn().execute(
                """
                CREATE TABLE IF NOT EXISTS gateway_admin_sessions (
                    token_hash TEXT PRIMARY KEY,
                    username TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                )
                """
            )
            self._conn().commit()

    def _ensure_column(self, table_name: str, column_name: str, definition: str) -> None:
        columns = {
            str(row["name"])
            for row in self._conn().execute(f"PRAGMA table_info({table_name})")
        }
        if column_name not in columns:
            self._conn().execute(
                f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}"
            )

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self, "_connection", None)
        if conn is None:
            conn = sqlite3.connect(self.path, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            self._connection = conn
        return conn


def _identity_from_row(row: sqlite3.Row) -> AdminIdentity:
    return AdminIdentity(row["username"], row["role"], row["tenant_id"], row["team_id"])


def _client_scope(identity: Optional[AdminIdentity]) -> tuple[str, tuple]:
    if identity is None or identity.role == OWNER_ROLE:
        return "", ()
    return " AND tenant_id = ? AND team_id = ?", (identity.tenant_id, identity.team_id)


def gateway_admin_store(config: GatewayConfig) -> GatewayAdminStore:
    """Return a cached dashboard/admin state store for the configured gateway."""
    path = _admin_state_path(config)
    if path not in _ADMIN_STORE_CACHE:
        _ADMIN_STORE_CACHE[path] = GatewayAdminStore(config)
    return _ADMIN_STORE_CACHE[path]


def generate_gateway_token(prefix: str = "sgw", nbytes: int = 32) -> str:
    """Generate a local client-facing gateway token."""
    safe_prefix = (prefix or "sgw").strip().replace("-", "_") or "sgw"
    return f"{safe_prefix}_{secrets.token_urlsafe(nbytes)}"


def _admin_state_path(config: GatewayConfig) -> str:
    configured = getattr(config, "admin_state_path", None) or config.state_path
    return str(configured or "/tmp/sentinelguard_gateway_state.sqlite3")


def _stored_token_from_row(row: sqlite3.Row) -> StoredGatewayToken:
    allowed_models = tuple(json.loads(row["allowed_models_json"] or "[]"))
    policy_actions = normalize_policy_actions(json.loads(row["policy_actions_json"] or "{}"))
    return StoredGatewayToken(
        id=str(row["id"]),
        name=str(row["name"]),
        enabled=bool(row["enabled"]),
        token_prefix=str(row["token_prefix"]),
        tenant_id=row["tenant_id"],
        team_id=row["team_id"],
        user_id=row["user_id"],
        allowed_models=allowed_models,
        policy_actions=policy_actions,
        max_requests=row["max_requests"],
        max_tokens=row["max_tokens"],
        max_budget=row["max_budget"],
        budget_reset=row["budget_reset"],
        created_at=int(row["created_at"]),
        updated_at=int(row["updated_at"]),
        rotated_at=row["rotated_at"],
        last_used_at=row["last_used_at"],
    )


def _stored_provider_secret_from_row(row: sqlite3.Row) -> StoredProviderSecret:
    return StoredProviderSecret(
        provider_name=str(row["provider_name"]),
        secret_hint=str(row["secret_hint"]),
        created_at=int(row["created_at"]),
        updated_at=int(row["updated_at"]),
    )


def _normalize_allowed_models(values: Optional[list[str]]) -> list[str]:
    normalized = []
    for value in values or ["*"]:
        text = str(value).strip()
        if text and text not in normalized:
            normalized.append(text)
    return normalized or ["*"]


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        _PASSWORD_ITERATIONS,
    )
    return "pbkdf2_sha256${}${}${}".format(
        _PASSWORD_ITERATIONS,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            int(iterations),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _provider_secret_storage_status(config: GatewayConfig) -> dict[str, Any]:
    key_env = _provider_secret_key_env(config)
    if not getattr(config, "provider_secret_storage_enabled", True):
        return {
            "enabled": False,
            "key_env": key_env,
            "reason": "dashboard provider secret storage is disabled",
        }
    try:
        import cryptography.fernet  # noqa: F401
    except ImportError:
        return {
            "enabled": False,
            "key_env": key_env,
            "reason": "install cryptography to store encrypted provider secrets",
        }
    if not os.getenv(key_env):
        return {
            "enabled": False,
            "key_env": key_env,
            "reason": f"set {key_env} to enable encrypted dashboard provider secrets",
        }
    return {"enabled": True, "key_env": key_env, "reason": "encrypted provider secret storage enabled"}


def _provider_secret_fernet(config: GatewayConfig) -> Any:
    if not _provider_secret_storage_status(config)["enabled"]:
        return None
    from cryptography.fernet import Fernet

    raw_key = os.getenv(_provider_secret_key_env(config), "").strip().encode("utf-8")
    try:
        return Fernet(raw_key)
    except Exception:
        derived = base64.urlsafe_b64encode(hashlib.sha256(raw_key).digest())
        return Fernet(derived)


def _require_provider_secret_fernet(config: GatewayConfig) -> Any:
    fernet = _provider_secret_fernet(config)
    if fernet is None:
        status = _provider_secret_storage_status(config)
        raise ValueError(str(status["reason"]))
    return fernet


def _provider_secret_key_env(config: GatewayConfig) -> str:
    return getattr(config, "provider_secret_key_env", "SENTINELGUARD_ENCRYPTION_KEY")


def _secret_hint(secret: str) -> str:
    text = str(secret or "").strip()
    if len(text) < 4:
        return "configured"
    return f"configured ...{text[-4:]}"


def _token_prefix(token: str) -> str:
    return f"{token[:12]}...{token[-4:]}"


def _client_id() -> str:
    return f"sgc_{secrets.token_urlsafe(12).replace('-', '_')}"


def _blank_to_none(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
