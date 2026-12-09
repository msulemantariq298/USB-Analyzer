"""SQLite persistence for USB device whitelist, policy mode, and session overrides."""

from __future__ import annotations

import builtins
import json
import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from usb_analyzer.core.migrations import migrate_database, sqlite_connection
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry


def _row_to_entry(row: sqlite3.Row) -> WhitelistEntry:
    return WhitelistEntry(
        id=UUID(str(row["id"])),
        name=str(row["name"]),
        serial_number=str(row["serial_number"]) if row["serial_number"] is not None else None,
        vendor_id=str(row["vendor_id"]) if row["vendor_id"] is not None else None,
        product_id=str(row["product_id"]) if row["product_id"] is not None else None,
        device_id=str(row["device_id"]) if row["device_id"] is not None else None,
        created_at=datetime.fromisoformat(str(row["created_at"])),
        notes=str(row["notes"] or ""),
    )


def _clean_opt(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _parse_iso_utc(raw_time: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(raw_time)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


class WhitelistStore:
    """SQLite storage for authorized USB devices, policy mode, and session overrides."""

    def __init__(self, database_path: Path | str, *, session_ttl_hours: float = 24.0) -> None:
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._session_ttl_hours = session_ttl_hours
        self._initialize()
        self.clear_expired_sessions(max_age_hours=session_ttl_hours)

    def _initialize(self) -> None:
        with sqlite_connection(self.database_path) as connection:
            migrate_database(connection)

    def record_audit_action(
        self,
        actor: str,
        action: str,
        target_type: str,
        target_id: str | None = None,
        status: str = "ok",
        details: dict[str, Any] | None = None,
    ) -> str:
        """Persist an auditable policy/operator action into ``audit_log``."""
        record_id = str(uuid4())
        now_iso = datetime.now(UTC).isoformat()
        details_json = json.dumps(details or {}, sort_keys=True)
        with sqlite_connection(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO audit_log (id, time, actor, action, target_type, target_id, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (record_id, now_iso, actor, action, target_type, target_id, status, details_json),
            )
        return record_id

    def clear_expired_sessions(self, max_age_hours: float = 24.0) -> int:
        """Purge expired temporary 'Let It Run' session overrides and return deleted count."""
        if max_age_hours < 0:
            raise ValueError("max_age_hours must be non-negative")

        with sqlite_connection(self.database_path) as connection:
            if max_age_hours == 0:
                cursor = connection.execute("DELETE FROM session_allows")
                return cursor.rowcount

            cutoff = datetime.now(UTC) - timedelta(hours=max_age_hours)
            rows = connection.execute("SELECT device_id, granted_at FROM session_allows").fetchall()
            expired_ids: list[str] = []
            for row in rows:
                granted = _parse_iso_utc(str(row["granted_at"]))
                if granted is None or granted < cutoff:
                    expired_ids.append(str(row["device_id"]))

            if not expired_ids:
                return 0
            cursor = connection.executemany(
                "DELETE FROM session_allows WHERE device_id = ?",
                [(dev_id,) for dev_id in expired_ids],
            )
            return cursor.rowcount

    def add(self, entry: WhitelistEntry) -> WhitelistEntry:
        with sqlite_connection(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO whitelist
                    (id, name, serial_number, vendor_id, product_id, device_id, created_at, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    serial_number = excluded.serial_number,
                    vendor_id = excluded.vendor_id,
                    product_id = excluded.product_id,
                    device_id = excluded.device_id,
                    notes = excluded.notes
                """,
                (
                    str(entry.id),
                    entry.name,
                    entry.serial_number,
                    entry.vendor_id,
                    entry.product_id,
                    entry.device_id,
                    entry.created_at.isoformat(),
                    entry.notes,
                ),
            )
        self.record_audit_action(
            actor="policy-store",
            action="whitelist.upsert",
            target_type="whitelist",
            target_id=str(entry.id),
            details={"name": entry.name},
        )
        return entry

    def list(self) -> list[WhitelistEntry]:
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                "SELECT * FROM whitelist ORDER BY created_at DESC, rowid DESC"
            ).fetchall()
        return [_row_to_entry(row) for row in rows]

    def get(self, entry_id: str | UUID) -> WhitelistEntry | None:
        with sqlite_connection(self.database_path) as connection:
            row = connection.execute(
                "SELECT * FROM whitelist WHERE id = ?",
                (str(entry_id),),
            ).fetchone()
        if row is None:
            return None
        return _row_to_entry(row)

    def remove(self, entry_id: str | UUID) -> bool:
        with sqlite_connection(self.database_path) as connection:
            cursor = connection.execute(
                "DELETE FROM whitelist WHERE id = ?",
                (str(entry_id),),
            )
            removed = cursor.rowcount > 0
        if removed:
            self.record_audit_action(
                actor="policy-store",
                action="whitelist.remove",
                target_type="whitelist",
                target_id=str(entry_id),
            )
        return removed

    def find_match(
        self,
        *,
        serial_number: str | None = None,
        vendor_id: str | None = None,
        product_id: str | None = None,
        device_id: str | None = None,
    ) -> WhitelistEntry | None:
        """Find the first strictly matching whitelist entry using indexed SQL pre-filtering."""
        norm_serial = _clean_opt(serial_number)
        norm_vid = _clean_opt(vendor_id)
        norm_pid = _clean_opt(product_id)
        norm_dev = _clean_opt(device_id)

        if norm_serial is None and norm_vid is None and norm_pid is None and norm_dev is None:
            return None

        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT * FROM whitelist
                WHERE COALESCE(
                    NULLIF(TRIM(serial_number), ''),
                    NULLIF(TRIM(vendor_id), ''),
                    NULLIF(TRIM(product_id), ''),
                    NULLIF(TRIM(device_id), '')
                ) IS NOT NULL
                  AND (serial_number IS NULL OR TRIM(serial_number) = '' OR (? IS NOT NULL AND LOWER(TRIM(serial_number)) = LOWER(?)))
                  AND (vendor_id IS NULL OR TRIM(vendor_id) = '' OR (? IS NOT NULL AND LOWER(TRIM(vendor_id)) = LOWER(?)))
                  AND (product_id IS NULL OR TRIM(product_id) = '' OR (? IS NOT NULL AND LOWER(TRIM(product_id)) = LOWER(?)))
                  AND (device_id IS NULL OR TRIM(device_id) = '' OR (? IS NOT NULL AND LOWER(TRIM(device_id)) = LOWER(?)))
                ORDER BY created_at DESC, rowid DESC
                """,
                (
                    norm_serial,
                    norm_serial,
                    norm_vid,
                    norm_vid,
                    norm_pid,
                    norm_pid,
                    norm_dev,
                    norm_dev,
                ),
            ).fetchall()

        for row in rows:
            entry = _row_to_entry(row)
            if not _strict_entry_matches(
                entry,
                serial_number=norm_serial,
                vendor_id=norm_vid,
                product_id=norm_pid,
                device_id=norm_dev,
            ):
                continue
            if entry.matches(
                serial_number=norm_serial,
                vendor_id=norm_vid,
                product_id=norm_pid,
                device_id=norm_dev,
            ):
                return entry
        return None

    def get_setting(self, key: str) -> str | None:
        """Read an arbitrary string setting from SQLite ``policy_settings``."""
        with sqlite_connection(self.database_path) as connection:
            row = connection.execute(
                "SELECT value FROM policy_settings WHERE key = ?",
                (key,),
            ).fetchone()
        return str(row["value"]) if row is not None else None

    def set_setting(self, key: str, value: str) -> None:
        """Upsert a string setting in SQLite ``policy_settings``."""
        with sqlite_connection(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO policy_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

    def get_policy_mode(self) -> PolicyMode | None:
        """Return persisted policy mode if configured and supported, otherwise ``None``."""
        raw = self.get_setting("policy_mode")
        if raw is None:
            return None
        try:
            return PolicyMode(raw.strip().lower())
        except ValueError:
            return None

    def set_policy_mode(self, mode: PolicyMode | str) -> PolicyMode:
        """Persist policy mode in SQLite so API and monitor stay synchronized."""
        raw = mode.value if isinstance(mode, PolicyMode) else str(mode).strip().lower()
        resolved = PolicyMode(raw)
        self.set_setting("policy_mode", resolved.value)
        self.record_audit_action(
            actor="policy-store",
            action="policy.mode_update",
            target_type="policy",
            target_id="policy_mode",
            details={"mode": resolved.value},
        )
        return resolved

    def allow_device_session(self, device_id: str) -> None:
        """Record an operator 'Let It Run' override for an active device.

        Device instance ids are compared case-insensitively (Windows PnP ids are
        case-insensitive and different APIs report different casing), so any
        case-variant row for the same device is replaced.
        """
        cleaned = device_id.strip()
        with sqlite_connection(self.database_path) as connection:
            connection.execute(
                "DELETE FROM session_allows WHERE LOWER(device_id) = LOWER(?)",
                (cleaned,),
            )
            connection.execute(
                "INSERT INTO session_allows (device_id, granted_at) VALUES (?, ?)",
                (cleaned, datetime.now(UTC).isoformat()),
            )
        self.record_audit_action(
            actor="policy-store",
            action="session.allow",
            target_type="device",
            target_id=cleaned,
        )

    def is_device_allowed_session(self, device_id: str) -> bool:
        """Return True if operator granted a non-expired 'Let It Run' for this device (case-insensitive)."""
        with sqlite_connection(self.database_path) as connection:
            row = connection.execute(
                """
                SELECT granted_at FROM session_allows
                WHERE LOWER(device_id) = LOWER(?)
                ORDER BY granted_at DESC
                LIMIT 1
                """,
                (device_id.strip(),),
            ).fetchone()
        if row is None:
            return False
        if self._session_ttl_hours > 0:
            granted = _parse_iso_utc(str(row["granted_at"]))
            if granted is None or (datetime.now(UTC) - granted) > timedelta(
                hours=self._session_ttl_hours
            ):
                self.clear_device_session(device_id)
                return False
        return True

    def clear_device_session(self, device_id: str) -> None:
        """Clear a temporary 'Let It Run' override (e.g. on disconnect), case-insensitively."""
        with sqlite_connection(self.database_path) as connection:
            cursor = connection.execute(
                "DELETE FROM session_allows WHERE LOWER(device_id) = LOWER(?)",
                (device_id.strip(),),
            )
            deleted = cursor.rowcount > 0
        if deleted:
            self.record_audit_action(
                actor="policy-store",
                action="session.clear",
                target_type="device",
                target_id=device_id,
            )

    # ------------------------------------------------------------------
    # Shared policy state (Monitor process <-> API process)
    #
    # The monitor and the API are separate processes sharing this SQLite file, so
    # containment state must live here, not in per-process Python sets. Records are
    # stored as one ``policy_settings`` row per device/identity (no schema change):
    #
    #   blocked_device:<casefolded device id>      -> JSON block record
    #   console_hid_identity:<identity key>        -> JSON console enrollment
    #   console_hid_device:<casefolded device id>  -> identity key
    #   policy_state_rev                           -> integer bumped on every change
    #
    # One row per item keeps concurrent writers from clobbering each other (no
    # read-modify-write of a shared JSON blob). Readers poll ``policy_state_rev`` to
    # refresh cheaply.
    # ------------------------------------------------------------------

    def _bump_state_revision(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            INSERT INTO policy_settings (key, value) VALUES (?, '1')
            ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)
            """,
            (POLICY_STATE_REVISION_KEY,),
        )

    def get_state_revision(self) -> int:
        """Return the shared policy-state revision counter (0 if never written)."""
        raw = self.get_setting(POLICY_STATE_REVISION_KEY)
        try:
            return int(raw) if raw is not None else 0
        except ValueError:
            return 0

    def list_settings_with_prefix(self, prefix: str) -> dict[str, str]:
        """Return ``{key_suffix: value}`` for every ``policy_settings`` key starting with ``prefix``."""
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                "SELECT key, value FROM policy_settings WHERE substr(key, 1, ?) = ?",
                (len(prefix), prefix),
            ).fetchall()
        return {str(row["key"])[len(prefix):]: str(row["value"]) for row in rows}

    def _put_state(self, key: str, value: str) -> None:
        with sqlite_connection(self.database_path) as connection:
            connection.execute(
                """
                INSERT INTO policy_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self._bump_state_revision(connection)

    def _delete_state(self, keys: builtins.list[str]) -> int:
        if not keys:
            return 0
        with sqlite_connection(self.database_path) as connection:
            cursor = connection.executemany(
                "DELETE FROM policy_settings WHERE key = ?",
                [(key,) for key in keys],
            )
            removed = cursor.rowcount if cursor.rowcount is not None else 0
            if removed:
                self._bump_state_revision(connection)
        return max(0, removed)

    def record_blocked_device(self, device_id: str, record: dict[str, Any]) -> None:
        """Persist that ``device_id`` is contained at the OS port (shared across processes)."""
        payload = {**record, "device_id": device_id.strip()}
        raw_alts = payload.get("alternate_device_ids")
        if raw_alts is not None:
            payload["alternate_device_ids"] = sorted(
                {str(a).strip() for a in raw_alts if isinstance(a, str) and a.strip()},
                key=str.casefold,
            )
        self._put_state(BLOCKED_DEVICE_PREFIX + device_id.strip().casefold(), json.dumps(payload, sort_keys=True))

    def clear_blocked_device(self, device_id: str) -> bool:
        """Remove ``device_id`` from the persisted blocked set. Returns True if it was present."""
        return self._delete_state([BLOCKED_DEVICE_PREFIX + device_id.strip().casefold()]) > 0

    def clear_blocked_devices(self, device_ids: Iterable[str]) -> int:
        """Remove multiple device IDs from the persisted blocked set in one transaction."""
        keys = sorted(
            {
                BLOCKED_DEVICE_PREFIX + dev.strip().casefold()
                for dev in device_ids
                if isinstance(dev, str) and dev.strip()
            }
        )
        return self._delete_state(keys)

    def list_blocked_devices(self) -> dict[str, dict[str, Any]]:
        """Return ``{casefolded device id: block record}`` for every persisted blocked device."""
        result: dict[str, dict[str, Any]] = {}
        for suffix, raw in self.list_settings_with_prefix(BLOCKED_DEVICE_PREFIX).items():
            result[suffix] = _load_json_object(raw, fallback_device_id=suffix)
        return result

    def upsert_console_enrollment(self, identity_key: str, record: dict[str, Any]) -> None:
        """Persist a console HID enrollment keyed by its stable identity key."""
        payload = {**record, "identity_key": identity_key}
        self._put_state(CONSOLE_IDENTITY_PREFIX + identity_key, json.dumps(payload, sort_keys=True))

    def save_console_enrollment(self, identity_key: str, record: dict[str, Any], device_ids: builtins.list[str]) -> None:
        """Persist an enrollment and its device-id mappings in ONE transaction."""
        payload = json.dumps({**record, "identity_key": identity_key}, sort_keys=True)
        rows = [(CONSOLE_IDENTITY_PREFIX + identity_key, payload)]
        rows.extend((CONSOLE_DEVICE_PREFIX + dev.strip().casefold(), identity_key) for dev in device_ids if dev)
        with sqlite_connection(self.database_path) as connection:
            connection.executemany(
                """
                INSERT INTO policy_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                rows,
            )
            self._bump_state_revision(connection)

    def load_shared_state(self) -> tuple[int, dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, str]]:
        """Read revision, blocked devices, console identities and device map in one connection."""
        with sqlite_connection(self.database_path) as connection:
            rows = connection.execute(
                """
                SELECT key, value FROM policy_settings
                WHERE key = ? OR substr(key, 1, ?) = ? OR substr(key, 1, ?) = ? OR substr(key, 1, ?) = ?
                """,
                (
                    POLICY_STATE_REVISION_KEY,
                    len(BLOCKED_DEVICE_PREFIX), BLOCKED_DEVICE_PREFIX,
                    len(CONSOLE_IDENTITY_PREFIX), CONSOLE_IDENTITY_PREFIX,
                    len(CONSOLE_DEVICE_PREFIX), CONSOLE_DEVICE_PREFIX,
                ),
            ).fetchall()
        rev = 0
        blocked: dict[str, dict[str, Any]] = {}
        identities: dict[str, dict[str, Any]] = {}
        device_map: dict[str, str] = {}
        for row in rows:
            key, value = str(row["key"]), str(row["value"])
            if key == POLICY_STATE_REVISION_KEY:
                try:
                    rev = int(value)
                except ValueError:
                    rev = 0
            elif key.startswith(BLOCKED_DEVICE_PREFIX):
                suffix = key[len(BLOCKED_DEVICE_PREFIX):]
                blocked[suffix] = _load_json_object(value, fallback_device_id=suffix)
            elif key.startswith(CONSOLE_IDENTITY_PREFIX):
                identities[key[len(CONSOLE_IDENTITY_PREFIX):]] = _load_json_object(value)
            else:
                device_map[key[len(CONSOLE_DEVICE_PREFIX):]] = value
        return rev, blocked, identities, device_map

    def map_console_device(self, device_id: str, identity_key: str) -> None:
        """Associate a concrete device instance id with an enrolled console identity."""
        self._put_state(CONSOLE_DEVICE_PREFIX + device_id.strip().casefold(), identity_key)

    def list_console_enrollments(self) -> dict[str, dict[str, Any]]:
        """Return ``{identity key: enrollment record}``."""
        return {
            suffix: _load_json_object(raw)
            for suffix, raw in self.list_settings_with_prefix(CONSOLE_IDENTITY_PREFIX).items()
        }

    def list_console_device_map(self) -> dict[str, str]:
        """Return ``{casefolded device id: identity key}``."""
        return self.list_settings_with_prefix(CONSOLE_DEVICE_PREFIX)

    def remove_console_enrollment(self, identity_key: str) -> int:
        """Remove an enrollment and every device id mapped to it. Returns rows removed."""
        mapped = [
            CONSOLE_DEVICE_PREFIX + dev_cf
            for dev_cf, key in self.list_console_device_map().items()
            if key == identity_key
        ]
        return self._delete_state([CONSOLE_IDENTITY_PREFIX + identity_key, *mapped])


POLICY_STATE_REVISION_KEY = "policy_state_rev"
BLOCKED_DEVICE_PREFIX = "blocked_device:"
CONSOLE_IDENTITY_PREFIX = "console_hid_identity:"
CONSOLE_DEVICE_PREFIX = "console_hid_device:"


def _load_json_object(raw: str, *, fallback_device_id: str | None = None) -> dict[str, Any]:
    try:
        loaded = json.loads(raw)
    except (TypeError, ValueError):
        loaded = None
    if not isinstance(loaded, dict):
        loaded = {}
    if fallback_device_id and not loaded.get("device_id"):
        loaded["device_id"] = fallback_device_id
    return loaded


def _strict_entry_matches(
    entry: WhitelistEntry,
    *,
    serial_number: str | None,
    vendor_id: str | None,
    product_id: str | None,
    device_id: str | None,
) -> bool:
    """Enforce strict exact-equality matching without missing-field or substring bypasses."""
    matched_criteria = 0

    if entry.serial_number and entry.serial_number.strip():
        if serial_number is None:
            return False
        if entry.serial_number.strip().casefold() != serial_number.casefold():
            return False
        matched_criteria += 1

    if entry.vendor_id and entry.vendor_id.strip():
        if vendor_id is None:
            return False
        if entry.vendor_id.strip().upper() != vendor_id.upper():
            return False
        matched_criteria += 1

    if entry.product_id and entry.product_id.strip():
        if product_id is None:
            return False
        if entry.product_id.strip().upper() != product_id.upper():
            return False
        matched_criteria += 1

    if entry.device_id and entry.device_id.strip():
        if device_id is None:
            return False
        if entry.device_id.strip().casefold() != device_id.casefold():
            return False
        matched_criteria += 1

    return matched_criteria > 0
