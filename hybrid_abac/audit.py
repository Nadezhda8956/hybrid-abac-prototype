"""Журнал аудита с защитой целостности хэш-цепочкой (SHA-256).

Каждая запись канонизируется в строку вида
"query_id|user_id|resource_id|policy|decision|risk"
и связывается с предыдущей: h_i = SHA256(h_{i-1} + запись_i).
Подмена любой записи разрывает цепочку и обнаруживается функцией verify().
"""

import hashlib

GENESIS = "0" * 64
FIELDS = ("query_id", "user_id", "resource_id", "policy", "decision", "risk")


def canon(query_id, user_id, resource_id, policy, decision, risk) -> str:
    """Каноническое представление записи аудита."""
    return f"{query_id}|{user_id}|{resource_id}|{policy}|{decision}|{risk}"


class AuditLog:
    """Хэш-цепочка записей аудита."""

    def __init__(self) -> None:
        self.records = []          # список (hash, payload)
        self._prev = GENESIS

    def append(self, payload: str) -> str:
        rec_hash = hashlib.sha256((self._prev + payload).encode("utf-8")).hexdigest()
        self.records.append((rec_hash, payload))
        self._prev = rec_hash
        return rec_hash

    def append_event(self, event: dict) -> str:
        return self.append(canon(event["query_id"], event["user_id"],
                                 event["resource_id"], event["policy"],
                                 event["decision"], event["risk"]))

    def verify(self) -> bool:
        prev = GENESIS
        for rec_hash, payload in self.records:
            expected = hashlib.sha256((prev + payload).encode("utf-8")).hexdigest()
            if expected != rec_hash:
                return False
            prev = rec_hash
        return True
