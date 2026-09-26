#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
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

Место: `scripts/gate.sh metrics`. Не в `rust`: правится редко. Цена этой
отдельности известна и измерена с двух сторон: прогон стоит 0,16–0,20 с (три
прогона подряд 2026-09-21 — «секунды», которыми это отделение обосновывали
изначально, замером не подтвердились), а режим, который никто не зовёт,
ломается незаметно — см. ниже.

**Файл структуры ищется, а не задан литералом.** Литерал тут уже устаревал:
скрипт родился 2026-08-23 с путём `crates/min-node/src/node.rs`, 2026-08-26
объявление уехало в `crates/min-node/src/node/metrics.rs` (`5a2fde3b`), и
26 дней режим выходил по собственной защите, ничего не проверяя
(`METRICS-GUARD-READS-THE-WRONG-FILE`). Поиск ограничен `src`-деревьями
крейтов и требует объявления с начала строки: тестовое зеркало
(`crates/min-node/tests/metrics_mirror_gate.rs`) держит ту же фразу строковым
литералом с отступом и под шаблон не попадает. Найдено не ровно одно место ⇒
выход с ошибкой: из двух объявлений выбор «первого попавшегося» — это уже
разбор не той структуры, а он неотличим от разбора правильной.
"""
import re
import sys
from pathlib import Path

TREE = Path(__file__).resolve().parent.parent
CRATES = TREE / "crates"

# Снимок непрочитанных на 2026-08-23 (31 из 50), сокращён 2026-09-21 до 22:
# у девяти счётчиков появился читатель. Это ХРАПОВИК, а не разрешение: список
# вправе только СОКРАЩАТЬСЯ. Красный с первого дня гейтом не бывает — его
# отключат; но новый счётчик, добавленный без единого читателя, обязан
# краснеть сразу, пока автор ещё в файле.
# Убрал счётчик из этого списка — не возвращай его: значит кто-то завёл руку,
# и потеря этой руки должна быть видна.
BASELINE_UNREAD = {
    "announce_relay_fanout",
    "delivery_redrive_ack_window",
    "delivery_redrive_backoff",
    "held_inbound_refused_depth",
    "held_inbound_refused_senders",
    "held_inbound_refused_size",
    "link_proof_timeout",
    "offline_wait_surfaced",
    "path_evictions",
    "pending_secure_send_evicted",
    "pq_bundle_parts_discarded",
    "pq_bundle_parts_expected",
    "pq_bundle_pull_requested",
    "pq_bundle_pull_timeout_handshake",
    "pq_bundle_pull_timeout_transfer",
    "ratchet_hs_exhausted",
    "resource_proof_echoes",
    "resource_proof_knocks",
    "resource_rx_timeout_requests",
    "resource_rx_window_requests",
    "resource_tx_readvertised",
    "responder_links_evicted",
}

DECL = re.compile(r"^pub struct MetricsSnapshot \{", re.M)
STRUCT = re.compile(r"^pub struct MetricsSnapshot \{(.*?)\n\}", re.M | re.S)
FIELD = re.compile(r"^\s+pub ([a-z_0-9]+):", re.M)


def locate_declaration() -> Path:
    """Единственный файл, ОБЪЯВЛЯЮЩИЙ `MetricsSnapshot`."""
    scanned = 0
    hits = []
    for path in sorted(CRATES.rglob("*.rs")):
        if "src" not in path.parts:
            continue
        scanned += 1
        if DECL.search(path.read_text(encoding="utf-8", errors="replace")):
            hits.append(path)
    # Ноль просмотренных файлов дал бы «объявление не найдено» по той же
    # причине, по какой его даёт переименование структуры, — а лечения у них
    # разные. Поэтому счёт просмотренного идёт в текст ошибки.
    if len(hits) != 1:
        sys.exit(
            f"check-metrics-asserted: объявлений MetricsSnapshot найдено "
            f"{len(hits)} (просмотрено src-файлов: {scanned}) — разбор "
            f"недействителен: "
            + (", ".join(str(p.relative_to(TREE)) for p in hits) or "ни одного")
        )
    print(f"check-metrics-asserted: структура в {hits[0].relative_to(TREE)} "
          f"(просмотрено src-файлов: {scanned})")
    return hits[0]


def fields() -> list[str]:
    src = locate_declaration().read_text(encoding="utf-8")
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


def read_by_tests() -> tuple[set[str], int, int]:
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

    Возвращает ещё и два счёта — справку об исполнении. Без них «читается
    тестами 120 из 120» одинаково выглядит и когда прочитано всё, и когда
    обход зацепил не те файлы.
    """
    seen: set[str] = set()
    total = tested = 0
    for path in CRATES.rglob("*.rs"):
        total += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        # Тестовый код: файлы в tests/ целиком либо модули под cfg(test).
        if "tests" in path.parts:
            body = text
        elif "#[cfg(test)]" in text:
            body = text[text.index("#[cfg(test)]"):]
        else:
            continue
        tested += 1
        seen.update(re.findall(r"[a-z_0-9]+", body))
    return seen, total, tested


def main() -> int:
    names = fields()
    seen, total, tested = read_by_tests()
    # Обход, не нашедший тестового кода, пометил бы непрочитанными ВСЕ поля:
    # это красный, а не зелёный, но красный с неверной причиной — автор пошёл
    # бы заводить 120 рук вместо того, чтобы чинить обход.
    if tested < 50:
        sys.exit(f"check-metrics-asserted: тестовых файлов найдено {tested} из "
                 f"{total} .rs — обход дерева сломан, проверка недействительна")
    naked = {f for f in names if f not in seen}
    print(f"check-metrics-asserted: полей {len(names)}, читается тестами "
          f"{len(names) - len(naked)}; просмотрено тестовых файлов {tested} "
          f"из {total} .rs")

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
