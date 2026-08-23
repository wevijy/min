#!/usr/bin/env python3
"""Каждое поле `MetricsSnapshot` обязано быть названо хотя бы одним `assert`'ом.

Зачем. Счётчик проходит три стадии — объявлен, инкрементируется, попадает в
снапшот, — и все три может пройти, не будучи прочитанным ни одним тестом.
Такой счётчик неотличим от украшения: он молча отдаёт ноль, а ноль читается как
«механизма не было». Ровно это случилось с `held_inbound_restore_refused`
(заведён, проведён в снапшот, не прочитан) и было замечено только потому, что
рядом искали другой дефект.

Проверка механическая и потому дешёвая: поля структуры против упоминаний в
`assert`-строках тестов. Она НЕ утверждает, что счётчик проверен осмысленно —
только что кто-то на него смотрит. Это слабое утверждение, и оно намеренно
слабое: сильное («счётчик проверен по делу») скриптом не выражается, а слабое
ловит целый класс — украшения.

Место: `scripts/gate.sh metrics`. Не в `rust`: правится редко, а сканирование
дерева стоит секунды, которых у pre-commit нет.
"""
import re
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
NODE = TREE / "crates" / "min-node"

# Снимок непрочитанных на 2026-08-23 (31 из 50). Это ХРАПОВИК, а не
# разрешение: список вправе только СОКРАЩАТЬСЯ. Красный с первого дня гейтом не
# бывает — его отключат; но новый счётчик, добавленный без единого читателя,
# обязан краснеть сразу, пока автор ещё в файле.
# Убрал счётчик из этого списка — не возвращай его: значит кто-то завёл руку,
# и потеря этой руки должна быть видна.
BASELINE_UNREAD = {
    "announce_relay_fanout",
    "announce_relayed",
    "announce_rx",
    "delivery_redrive_ack_window",
    "delivery_redrive_backoff",
    "held_inbound_refused_depth",
    "held_inbound_refused_senders",
    "held_inbound_refused_size",
    "link_proof_timeout",
    "offline_wait_surfaced",
    "opportunistic_release_deferred",
    "path_evictions",
    "pending_secure_send_evicted",
    "pq_bundle_parts_discarded",
    "pq_bundle_parts_expected",
    "pq_bundle_pull_requested",
    "pq_bundle_pull_timeout_handshake",
    "pq_bundle_pull_timeout_transfer",
    "pq_bundle_request_rx",
    "pq_bundle_request_served",
    "ratchet_hs_exhausted",
    "resource_proof_echoes",
    "resource_proof_knocks",
    "resource_retransmits",
    "resource_rx_gave_up",
    "resource_rx_timeout_requests",
    "resource_rx_window_requests",
    "resource_tx_readvertised",
    "resource_tx_rejected",
    "responder_links_evicted",
    "transport_dropped_frames",
}

STRUCT = re.compile(r"pub struct MetricsSnapshot \{(.*?)\n\}", re.S)
FIELD = re.compile(r"^\s+pub ([a-z_0-9]+):", re.M)


def fields() -> list[str]:
    src = (NODE / "src" / "node.rs").read_text(encoding="utf-8")
    m = STRUCT.search(src)
    if not m:
        sys.exit("check-metrics-asserted: структура MetricsSnapshot не найдена — "
                 "разбор недействителен")
    found = FIELD.findall(m.group(1))
    # Пустой разбор молча читался бы как «все поля покрыты».
    if len(found) < 10:
        sys.exit(f"check-metrics-asserted: разобрано лишь {len(found)} полей — "
                 f"формат структуры уехал, проверка недействительна")
    return found


def read_by_tests() -> set[str]:
    """Имена, упомянутые где-либо в ТЕСТОВОМ коде крейтов.

    ⚠️ **Утверждение намеренно слабое, и вот почему оно не сильнее.** Первая
    редакция требовала имя на строке со словом `assert` — и объявила
    неназванными 43 поля из 50. Это не находка, а ложные срабатывания:
    `assert!` здесь многострочный, а значение почти всегда связывают в
    переменную строкой выше. Страж с такой долей ложных — не гейт, а шум,
    который отключат в первый же день.
    Поэтому проверяется то, что и наблюдалось в природе: счётчик, которого нет
    в тестах ВООБЩЕ. Это ловит украшения — поля, заведённые и не прочитанные
    никем, — и не ловит «прочитан, но проверен небрежно». Второе скриптом не
    выражается, и делать вид, что выражается, дороже, чем не проверять.
    """
    seen: set[str] = set()
    for path in (TREE / "crates").rglob("*.rs"):
        text = path.read_text(encoding="utf-8", errors="replace")
        # Тестовый код: файлы в tests/ целиком либо модули под cfg(test).
        if "tests" in path.parts:
            body = text
        elif "#[cfg(test)]" in text:
            body = text[text.index("#[cfg(test)]"):]
        else:
            continue
        seen.update(re.findall(r"[a-z_0-9]+", body))
    return seen


def main() -> int:
    names = fields()
    seen = read_by_tests()
    naked = {f for f in names if f not in seen}
    print(f"check-metrics-asserted: полей {len(names)}, читается тестами "
          f"{len(names) - len(naked)}")

    fresh = sorted(naked - BASELINE_UNREAD)
    healed = sorted(BASELINE_UNREAD - naked)
    if healed:
        print("check-metrics-asserted: у этих счётчиков ПОЯВИЛСЯ читатель — "
              "убери их из BASELINE_UNREAD, иначе потеря руки не покраснеет:",
              file=sys.stderr)
        for f in healed:
            print(f"    {f}", file=sys.stderr)
    if fresh:
        print("check-metrics-asserted: НОВЫЕ счётчики без единого читателя в "
              "тестах — они молча отдают ноль, а ноль читается как «механизма "
              "не было»:", file=sys.stderr)
        for f in fresh:
            print(f"    {f}", file=sys.stderr)
    if fresh or healed:
        return 1
    print(f"check-metrics-asserted: непрочитанных {len(naked)} — ровно храповик, "
          f"новых нет")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
