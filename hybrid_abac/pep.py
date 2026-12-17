"""PEP (Policy Enforcement Point) - точка принудительного применения политики.

Принимает запрос, обращается к политике, пишет решение в журнал аудита
и измеряет задержку обработки (горячий путь оптимизирован под микросекунды).
"""

import time

from .audit import AuditLog
from .policies import POLICIES


class PEP:
    def __init__(self, policy_name: str, audit: AuditLog = None):
        self.policy_name = policy_name
        self._decide = POLICIES[policy_name]
        self.audit = audit if audit is not None else AuditLog()
        self.times_us = []   # задержки обработки запроса, мкс

    def process(self, query: dict) -> bool:
        t0 = time.perf_counter_ns()
        granted = self._decide(query)
        payload = (f"{query['query_id']}|{query['user_id']}|{query['resource_id']}|"
                   f"{self.policy_name}|{'GRANT' if granted else 'DENY'}|{query['risk']}")
        self.audit.append(payload)
        self.times_us.append((time.perf_counter_ns() - t0) / 1000.0)
        return granted

    def run(self, queries):
        return [self.process(q) for q in queries]
