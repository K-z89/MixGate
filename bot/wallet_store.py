"""Transactional SQLite wallet, receipt, referral, and order-claim store."""

import os
import re
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

_DIGIT_MAP = {}
for _i in range(10):
    _DIGIT_MAP[chr(0x06F0 + _i)] = str(_i)
    _DIGIT_MAP[chr(0x0660 + _i)] = str(_i)


def _validate_amount(value: Any, label: str = "amount") -> int:
    if isinstance(value, bool):
        raise ValueError(label + " must be an integer")
    if isinstance(value, float):
        if not value.is_integer():
            raise ValueError(label + " must be an integer")
        return int(value)
    return int(value)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_digits(value: Any) -> str:
    return "".join(_DIGIT_MAP.get(ch, ch) for ch in str(value or ""))


def normalize_tracking_code(value: Any) -> str:
    digits = re.sub(r"[^0-9]", "", normalize_digits(value))
    return digits.lstrip("0") or digits


def extract_tracking_code(caption: Any) -> str:
    text = normalize_digits(caption)
    candidates = re.findall(r"[0-9][0-9\s\-]{7,}[0-9]", text)
    best = ""
    for cand in candidates:
        code = normalize_tracking_code(cand)
        if len(code) >= 8 and len(code) > len(best):
            best = code
    return best


def receipt_keys_for_order(order: Any) -> List[str]:
    if not isinstance(order, dict):
        return []
    keys = []
    unique_id = str(order.get("receipt_file_unique_id") or "").strip()
    if unique_id:
        keys.append("file_unique:" + unique_id)
    photo_id = str(order.get("receipt_photo_id") or "").strip()
    if photo_id:
        keys.append("file:" + photo_id)
    file_hash = str(order.get("receipt_file_hash") or "").strip().lower()
    if file_hash:
        keys.append("hash:" + file_hash)
    tracking = normalize_tracking_code(order.get("receipt_tracking_code") or "")
    if tracking:
        keys.append("tracking:" + tracking)
    seen = set()
    result = []
    for key in keys:
        if key not in seen:
            seen.add(key)
            result.append(key)
    return result


def default_wallet_db_path() -> str:
    env_path = os.environ.get("MIXGATE_WALLET_DB_PATH", "").strip()
    if env_path:
        return env_path
    return os.path.join("data", "wallet.db")


class WalletStore:
    """SQLite-backed financial store; JSON collections remain a display mirror."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or default_wallet_db_path()
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_lock = threading.Lock()
        self._initialized = False
        self.ensure_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    def ensure_schema(self) -> None:
        with self._init_lock:
            if self._initialized:
                return
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS wallet_balances ("
                    "user_id INTEGER PRIMARY KEY, "
                    "balance INTEGER NOT NULL, "
                    "updated_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS wallet_ledger ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "user_id INTEGER NOT NULL, "
                    "delta INTEGER NOT NULL, "
                    "balance_after INTEGER NOT NULL, "
                    "reason TEXT NOT NULL DEFAULT '', "
                    "ref_key TEXT UNIQUE, "
                    "created_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS consumed_receipts ("
                    "receipt_key TEXT PRIMARY KEY, "
                    "user_id INTEGER, "
                    "order_id INTEGER, "
                    "amount INTEGER NOT NULL DEFAULT 0, "
                    "claim_token TEXT, "
                    "created_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS referral_payouts ("
                    "payout_key TEXT PRIMARY KEY, "
                    "referrer_id INTEGER NOT NULL, "
                    "buyer_id INTEGER NOT NULL, "
                    "order_id INTEGER, "
                    "amount INTEGER NOT NULL, "
                    "balance_after INTEGER NOT NULL, "
                    "created_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS order_id_sequence ("
                    "singleton INTEGER PRIMARY KEY CHECK (singleton = 1), "
                    "next_id INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS order_transitions ("
                    "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                    "order_id INTEGER NOT NULL, "
                    "from_status TEXT NOT NULL DEFAULT '', "
                    "to_status TEXT NOT NULL, "
                    "state TEXT NOT NULL, "
                    "processed_by TEXT NOT NULL DEFAULT '', "
                    "claim_token TEXT NOT NULL UNIQUE, "
                    "processed_at TEXT NOT NULL)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_order_transitions_order "
                    "ON order_transitions(order_id, id)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_wallet_ledger_user "
                    "ON wallet_ledger(user_id, id)"
                )
                conn.commit()
                self._initialized = True
            finally:
                conn.close()

    def _seed_balance(self, conn: sqlite3.Connection, user_id: int, seed_balance: int) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO wallet_balances(user_id, balance, updated_at) VALUES (?, ?, ?)",
            (int(user_id), max(0, int(seed_balance or 0)), _now_iso()),
        )

    def _balance_in_txn(self, conn: sqlite3.Connection, user_id: int) -> int:
        row = conn.execute(
            "SELECT balance FROM wallet_balances WHERE user_id = ?", (int(user_id),)
        ).fetchone()
        return int(row["balance"]) if row else 0

    def _apply_delta_in_txn(
        self,
        conn: sqlite3.Connection,
        user_id: int,
        delta: int,
        reason: str,
        ref_key: Optional[str],
        seed_balance: int = 0,
        require_funds: int = 0,
    ) -> Tuple[Optional[int], bool]:
        self._seed_balance(conn, user_id, seed_balance)
        if ref_key:
            existing = conn.execute(
                "SELECT balance_after FROM wallet_ledger WHERE ref_key = ?", (ref_key,)
            ).fetchone()
            if existing:
                return self._balance_in_txn(conn, user_id), False
        if delta >= 0:
            cur = conn.execute(
                "UPDATE wallet_balances SET balance = balance + ?, updated_at = ? WHERE user_id = ?",
                (int(delta), _now_iso(), int(user_id)),
            )
        else:
            cur = conn.execute(
                "UPDATE wallet_balances SET balance = balance + ?, updated_at = ? "
                "WHERE user_id = ? AND balance >= ?",
                (int(delta), _now_iso(), int(user_id), int(require_funds)),
            )
        if cur.rowcount != 1:
            return None, False
        balance_after = self._balance_in_txn(conn, user_id)
        conn.execute(
            "INSERT INTO wallet_ledger(user_id, delta, balance_after, reason, ref_key, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (int(user_id), int(delta), balance_after, str(reason or ""), ref_key, _now_iso()),
        )
        return balance_after, True

    def get_balance(self, user_id: int, seed_balance: Optional[int] = None) -> Optional[int]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT balance FROM wallet_balances WHERE user_id = ?", (int(user_id),)
            ).fetchone()
            if row is None and seed_balance is not None:
                self._seed_balance(conn, user_id, seed_balance)
                conn.commit()
                return max(0, int(seed_balance or 0))
            conn.commit()
            return int(row["balance"]) if row else None
        finally:
            conn.close()

    def credit(
        self,
        user_id: int,
        amount: int,
        reason: str = "",
        ref_key: Optional[str] = None,
        seed_balance: int = 0,
    ) -> Tuple[int, bool]:
        amount = _validate_amount(amount, "credit amount")
        if amount < 0:
            raise ValueError("credit amount must not be negative")
        if amount == 0:
            balance = self.get_balance(user_id, seed_balance=seed_balance)
            return int(balance or 0), False
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            balance, applied = self._apply_delta_in_txn(
                conn, user_id, amount, reason, ref_key, seed_balance=seed_balance
            )
            conn.commit()
            return int(balance or 0), applied
        finally:
            conn.close()

    def debit(
        self,
        user_id: int,
        amount: int,
        reason: str = "",
        ref_key: Optional[str] = None,
        seed_balance: int = 0,
        locked_balance: int = 0,
    ) -> Optional[int]:
        amount = _validate_amount(amount, "debit amount")
        if amount < 0:
            raise ValueError("debit amount must not be negative")
        if amount == 0:
            return self.get_balance(user_id, seed_balance=seed_balance)
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            balance, applied = self._apply_delta_in_txn(
                conn,
                user_id,
                -amount,
                reason,
                ref_key,
                seed_balance=seed_balance,
                require_funds=amount + max(0, int(locked_balance or 0)),
            )
            if balance is None:
                conn.rollback()
                return None
            conn.commit()
            return int(balance)
        finally:
            conn.close()

    def debit_up_to(
        self, user_id: int, amount: int, reason: str = "", seed_balance: int = 0
    ) -> int:
        amount = max(0, _validate_amount(amount, "debit amount"))
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._seed_balance(conn, user_id, seed_balance)
            current = self._balance_in_txn(conn, user_id)
            delta = -min(amount, max(0, current))
            if delta == 0:
                conn.commit()
                return int(current)
            balance, _applied = self._apply_delta_in_txn(
                conn, user_id, delta, reason, None, seed_balance=seed_balance
            )
            conn.commit()
            return int(balance or 0)
        finally:
            conn.close()

    def set_balance(
        self, user_id: int, balance: int, reason: str = "set_balance"
    ) -> int:
        target = _validate_amount(balance, "balance")
        if target < 0:
            raise ValueError("balance must not be negative")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._seed_balance(conn, user_id, 0)
            current = self._balance_in_txn(conn, user_id)
            delta = target - current
            if delta == 0:
                conn.commit()
                return current
            conn.execute(
                "UPDATE wallet_balances SET balance = ?, updated_at = ? WHERE user_id = ?",
                (target, _now_iso(), int(user_id)),
            )
            conn.execute(
                "INSERT INTO wallet_ledger(user_id, delta, balance_after, reason, ref_key, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (int(user_id), delta, target, str(reason or ""), None, _now_iso()),
            )
            conn.commit()
            return target
        finally:
            conn.close()

    def refund_debit(
        self,
        user_id: int,
        amount: int,
        debit_ref_key: str,
        reason: str = "refund",
        seed_balance: int = 0,
    ) -> Tuple[int, bool]:
        return self.credit(
            user_id,
            amount,
            reason=reason,
            ref_key="refund:" + str(debit_ref_key),
            seed_balance=seed_balance,
        )

    def credit_referral(
        self,
        referrer_id: int,
        buyer_id: int,
        amount: int,
        order_id: Optional[int] = None,
        seed_balance: int = 0,
    ) -> Tuple[Optional[int], bool]:
        amount = _validate_amount(amount, "referral amount")
        if amount <= 0:
            raise ValueError("referral amount must be positive")
        if int(referrer_id) == int(buyer_id):
            raise ValueError("referral referrer and buyer must differ")
        payout_key = "referral:{}:{}".format(int(referrer_id), int(buyer_id))
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._seed_balance(conn, referrer_id, seed_balance)
            existing = conn.execute(
                "SELECT balance_after FROM referral_payouts WHERE payout_key = ?",
                (payout_key,),
            ).fetchone()
            if existing:
                balance = self._balance_in_txn(conn, referrer_id)
                conn.commit()
                return balance, False
            balance, applied = self._apply_delta_in_txn(
                conn,
                referrer_id,
                int(amount),
                "referral_reward",
                "ledger:" + payout_key,
                seed_balance=seed_balance,
            )
            if balance is None or not applied:
                conn.rollback()
                return balance, False
            conn.execute(
                "INSERT INTO referral_payouts(payout_key, referrer_id, buyer_id, order_id, "
                "amount, balance_after, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    payout_key,
                    int(referrer_id),
                    int(buyer_id),
                    int(order_id) if order_id is not None else None,
                    int(amount),
                    int(balance),
                    _now_iso(),
                ),
            )
            conn.commit()
            return int(balance), True
        finally:
            conn.close()

    def receipt_consumed(self, receipt_keys: Iterable[str]) -> bool:
        keys = [str(k) for k in receipt_keys if str(k)]
        if not keys:
            return False
        conn = self._connect()
        try:
            placeholders = ",".join("?" for _ in keys)
            row = conn.execute(
                "SELECT receipt_key FROM consumed_receipts WHERE receipt_key IN ({}) LIMIT 1".format(
                    placeholders
                ),
                keys,
            ).fetchone()
            return row is not None
        finally:
            conn.close()

    def _insert_receipts_in_txn(
        self,
        conn: sqlite3.Connection,
        receipt_keys: Iterable[str],
        user_id: Optional[int],
        order_id: Optional[int],
        amount: int,
        claim_token: Optional[str],
    ) -> bool:
        for key in receipt_keys:
            key = str(key or "").strip()
            if not key:
                continue
            try:
                conn.execute(
                    "INSERT INTO consumed_receipts(receipt_key, user_id, order_id, amount, "
                    "claim_token, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        key,
                        int(user_id) if user_id is not None else None,
                        int(order_id) if order_id is not None else None,
                        int(amount or 0),
                        claim_token,
                        _now_iso(),
                    ),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def _latest_transition(
        self, conn: sqlite3.Connection, order_id: int
    ) -> Optional[sqlite3.Row]:
        return conn.execute(
            "SELECT * FROM order_transitions WHERE order_id = ? ORDER BY id DESC LIMIT 1",
            (int(order_id),),
        ).fetchone()

    def _transition_allowed(
        self,
        conn: sqlite3.Connection,
        order_id: int,
        current_status: str,
        allowed_from: Iterable[str],
        to_status: str,
        allow_same_status: bool = False,
    ) -> bool:
        allowed = set(str(s) for s in allowed_from)
        latest = self._latest_transition(conn, order_id)
        if latest is not None:
            if latest["state"] == "processing":
                return False
            claimed_status = str(latest["to_status"])
            if claimed_status not in allowed:
                return False
            if claimed_status == to_status and not allow_same_status:
                return False
            return True
        if str(current_status) not in allowed:
            return False
        return allow_same_status or str(current_status) != to_status

    def claim_order(
        self,
        order_id: int,
        current_status: str,
        allowed_from: Iterable[str],
        to_status: str,
        processed_by: Any = "",
        receipt_keys: Iterable[str] = (),
        user_id: Optional[int] = None,
        amount: int = 0,
        terminal: bool = False,
        allow_same_status: bool = False,
    ) -> Optional[str]:
        token = uuid.uuid4().hex
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if not self._transition_allowed(
                conn, order_id, current_status, allowed_from, to_status,
                allow_same_status=allow_same_status,
            ):
                conn.rollback()
                return None
            if not self._insert_receipts_in_txn(
                conn, receipt_keys, user_id, order_id, amount, token
            ):
                conn.rollback()
                return None
            conn.execute(
                "INSERT INTO order_transitions(order_id, from_status, to_status, state, "
                "processed_by, claim_token, processed_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    int(order_id),
                    str(current_status or ""),
                    str(to_status),
                    "terminal" if terminal else "processing",
                    str(processed_by or ""),
                    token,
                    _now_iso(),
                ),
            )
            conn.commit()
            return token
        finally:
            conn.close()

    def finalize_claim(self, claim_token: Optional[str]) -> bool:
        if not claim_token:
            return False
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.execute(
                "UPDATE order_transitions SET state = 'terminal', processed_at = ? "
                "WHERE claim_token = ? AND state = 'processing'",
                (_now_iso(), str(claim_token)),
            )
            conn.commit()
            return cur.rowcount == 1
        finally:
            conn.close()

    def release_claim(self, claim_token: Optional[str]) -> bool:
        if not claim_token:
            return False
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM consumed_receipts WHERE claim_token = ?",
                (str(claim_token),),
            )
            cur = conn.execute(
                "DELETE FROM order_transitions WHERE claim_token = ? AND state = 'processing'",
                (str(claim_token),),
            )
            conn.commit()
            return cur.rowcount == 1
        finally:
            conn.close()

    def claim_and_credit(
        self,
        order_id: int,
        current_status: str,
        allowed_from: Iterable[str],
        to_status: str,
        user_id: int,
        amount: int,
        processed_by: Any = "",
        receipt_keys: Iterable[str] = (),
        reason: str = "",
        seed_balance: int = 0,
        ref_key: Optional[str] = None,
    ) -> Tuple[Optional[int], bool]:
        amount = _validate_amount(amount, "credit amount")
        if amount < 0:
            raise ValueError("credit amount must not be negative")
        token = uuid.uuid4().hex
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if not self._transition_allowed(
                conn, order_id, current_status, allowed_from, to_status
            ):
                conn.rollback()
                return None, False
            if not self._insert_receipts_in_txn(
                conn, receipt_keys, user_id, order_id, amount, token
            ):
                conn.rollback()
                return None, False
            balance, applied = self._apply_delta_in_txn(
                conn,
                user_id,
                int(amount),
                reason or ("order_{}".format(to_status)),
                ref_key or "order-credit:{}:{}".format(int(order_id), str(to_status)),
                seed_balance=seed_balance,
            )
            if balance is None or not applied:
                conn.rollback()
                return balance, False
            conn.execute(
                "INSERT INTO order_transitions(order_id, from_status, to_status, state, "
                "processed_by, claim_token, processed_at) VALUES (?, ?, ?, 'terminal', ?, ?, ?)",
                (
                    int(order_id),
                    str(current_status or ""),
                    str(to_status),
                    str(processed_by or ""),
                    token,
                    _now_iso(),
                ),
            )
            conn.commit()
            return int(balance), True
        finally:
            conn.close()

    def seed_order_sequence(self, current_max_id: int) -> int:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            floor = int(current_max_id or 0) + 1
            conn.execute(
                "INSERT OR IGNORE INTO order_id_sequence(singleton, next_id) VALUES (1, ?)",
                (floor,),
            )
            conn.execute(
                "UPDATE order_id_sequence SET next_id = MAX(next_id, ?) WHERE singleton = 1",
                (floor,),
            )
            row = conn.execute(
                "SELECT next_id FROM order_id_sequence WHERE singleton = 1"
            ).fetchone()
            conn.commit()
            return int(row["next_id"])
        finally:
            conn.close()

    def allocate_order_id(self, current_max_id: int = 0) -> int:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            floor = int(current_max_id or 0) + 1
            conn.execute(
                "INSERT OR IGNORE INTO order_id_sequence(singleton, next_id) VALUES (1, ?)",
                (floor,),
            )
            conn.execute(
                "UPDATE order_id_sequence SET next_id = MAX(next_id, ?) WHERE singleton = 1",
                (floor,),
            )
            row = conn.execute(
                "SELECT next_id FROM order_id_sequence WHERE singleton = 1"
            ).fetchone()
            allocated = int(row["next_id"])
            cur = conn.execute(
                "UPDATE order_id_sequence SET next_id = next_id + 1 "
                "WHERE singleton = 1 AND next_id = ?",
                (allocated,),
            )
            if cur.rowcount != 1:
                conn.rollback()
                raise RuntimeError("order id allocation conflict")
            conn.commit()
            return allocated
        finally:
            conn.close()

    def sync_legacy(
        self,
        users: Optional[Dict[str, Any]] = None,
        orders: Optional[Dict[str, Any]] = None,
        referrals: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, int]:
        users = users or {}
        orders = orders or {}
        referrals = referrals or {}
        stats = {"users": 0, "receipts": 0, "claims": 0, "referrals": 0, "max_order_id": 0}
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for uid_raw, user in list(users.items()):
                if not isinstance(user, dict):
                    continue
                try:
                    uid = int(user.get("id") or uid_raw)
                except (TypeError, ValueError):
                    continue
                try:
                    balance = max(0, int(user.get("balance") or 0))
                except (TypeError, ValueError):
                    balance = 0
                cur = conn.execute(
                    "INSERT OR IGNORE INTO wallet_balances(user_id, balance, updated_at) "
                    "VALUES (?, ?, ?)",
                    (uid, balance, _now_iso()),
                )
                stats["users"] += cur.rowcount
                row = conn.execute(
                    "SELECT balance FROM wallet_balances WHERE user_id = ?", (uid,)
                ).fetchone()
                if row is not None:
                    user["balance"] = int(row["balance"])
            max_order_id = 0
            for oid_raw, order in list(orders.items()):
                if not isinstance(order, dict):
                    continue
                try:
                    oid = int(order.get("order_id") or oid_raw)
                except (TypeError, ValueError):
                    continue
                max_order_id = max(max_order_id, oid)
                status = str(order.get("status") or "")
                delivered = bool(
                    order.get("delivery_status") == "delivered"
                    or order.get("config_link")
                    or order.get("sub_link")
                    or order.get("wg_config_text")
                    or order.get("type") == "balance_charge"
                    or order.get("new_days") is not None
                )
                terminal_status = None
                if status in ("rejected", "cancelled", "deleted", "expired"):
                    terminal_status = status
                elif status == "approved" and delivered:
                    terminal_status = "approved"
                if terminal_status:
                    existing = conn.execute(
                        "SELECT id FROM order_transitions WHERE order_id = ? LIMIT 1",
                        (oid,),
                    ).fetchone()
                    if existing is None:
                        conn.execute(
                            "INSERT INTO order_transitions(order_id, from_status, to_status, "
                            "state, processed_by, claim_token, processed_at) "
                            "VALUES (?, '', ?, 'terminal', 'legacy_migration', ?, ?)",
                            (oid, terminal_status, "legacy:{}".format(oid), _now_iso()),
                        )
                        stats["claims"] += 1
                    if terminal_status == "approved":
                        for key in receipt_keys_for_order(order):
                            cur = conn.execute(
                                "INSERT OR IGNORE INTO consumed_receipts(receipt_key, user_id, "
                                "order_id, amount, claim_token, created_at) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (
                                    key,
                                    order.get("user_id"),
                                    oid,
                                    int(order.get("price") or order.get("amount") or 0),
                                    "legacy:{}".format(oid),
                                    _now_iso(),
                                ),
                            )
                            stats["receipts"] += cur.rowcount
            stats["max_order_id"] = max_order_id
            floor = max_order_id + 1
            conn.execute(
                "INSERT OR IGNORE INTO order_id_sequence(singleton, next_id) VALUES (1, ?)",
                (floor,),
            )
            conn.execute(
                "UPDATE order_id_sequence SET next_id = MAX(next_id, ?) WHERE singleton = 1",
                (floor,),
            )
            for ref in list(referrals.values()):
                if not isinstance(ref, dict) or not ref.get("reward_given"):
                    continue
                try:
                    referrer_id = int(ref.get("referrer"))
                    buyer_id = int(ref.get("referred"))
                except (TypeError, ValueError):
                    continue
                payout_key = "referral:{}:{}".format(referrer_id, buyer_id)
                self._seed_balance(conn, referrer_id, 0)
                balance = self._balance_in_txn(conn, referrer_id)
                cur = conn.execute(
                    "INSERT OR IGNORE INTO referral_payouts(payout_key, referrer_id, buyer_id, "
                    "order_id, amount, balance_after, created_at) VALUES (?, ?, ?, NULL, 0, ?, ?)",
                    (payout_key, referrer_id, buyer_id, balance, _now_iso()),
                )
                stats["referrals"] += cur.rowcount
            conn.commit()
            return stats
        finally:
            conn.close()

    def replace_balances(self, users: Dict[str, Any]) -> int:
        count = 0
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            for uid_raw, user in list((users or {}).items()):
                if not isinstance(user, dict):
                    continue
                try:
                    uid = int(user.get("id") or uid_raw)
                    balance = max(0, int(user.get("balance") or 0))
                except (TypeError, ValueError):
                    continue
                conn.execute(
                    "INSERT INTO wallet_balances(user_id, balance, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(user_id) DO UPDATE SET balance = excluded.balance, "
                    "updated_at = excluded.updated_at",
                    (uid, balance, _now_iso()),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


_store: Optional[WalletStore] = None
_store_lock = threading.Lock()


def get_wallet_store() -> WalletStore:
    global _store
    if _store is None:
        with _store_lock:
            if _store is None:
                _store = WalletStore()
    return _store
