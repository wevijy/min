// SPDX-License-Identifier: Apache-2.0
//! Батч propagation-очереди.

#[cfg(test)]
use std::io::Cursor;

#[allow(unused_imports)]
use crate::*;

/// Контейнер пачки для propagation: `msgpack([timebase_f64, [lxmf_bytes,…]])`
/// (reference LXMF `LXMRouter.propagation_packet` / peering payload).
/// Используется client→node ingestion (Шаг 4.5 Phase 2/3).
pub fn encode_propagation_batch(timebase: f64, messages: &[Vec<u8>]) -> Result<Vec<u8>, LxmfError> {
    let count =
        u32::try_from(messages.len()).map_err(|_| LxmfError::BatchTooLarge(messages.len()))?;
    let mut buf = Vec::new();
    rmp::encode::write_array_len(&mut buf, 2).expect("write_array_len");
    rmp::encode::write_f64(&mut buf, timebase).expect("write_f64 timebase");
    rmp::encode::write_array_len(&mut buf, count).expect("write_array_len msgs");
    for m in messages {
        rmp::encode::write_bin(&mut buf, m).expect("write_bin lxmf");
    }
    Ok(buf)
}

/// Распарсить propagation-пачку. Возвращает `(timebase, lxmf_msgs)`.
/// Каждый элемент — сырые LXMF wire-байты (НЕ верифицируются здесь).
///
/// `PUB-SURFACE-IS-MOSTLY-INTERNAL`: `#[cfg(test)] pub(crate)`, не `pub` —
/// единственные caller'ы живут в `#[cfg(test)] mod tests;` того же крейта
/// (`command grep` по workspace, 0 внешних попаданий, 0 попаданий вне
/// `tests.rs` внутри самого крейта). `cfg(test)` здесь не новое решение о
/// судьбе мёртвого API, а честная запись уже известного факта — комментарий
/// ниже с 2026-07-30 говорил то же самое словами. Капасити-guard остаётся:
/// защита от чужого msgpack'а не зависит от видимости функции.
#[cfg(test)]
pub(crate) fn parse_propagation_batch(buf: &[u8]) -> Result<(f64, Vec<Vec<u8>>), LxmfError> {
    let mut cursor = Cursor::new(buf);
    let outer = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    if outer != 2 {
        return Err(LxmfError::BadPayloadShape);
    }
    let timebase = read_f64_flexible(&mut cursor)?;
    let n = rmp::decode::read_array_len(&mut cursor)
        .map_err(|e| LxmfError::MsgpackDecode(format!("{e:?}")))?;
    // `WITH-CAPACITY-UNTRUSTED-N`: `n` — заявленная длина массива из чужого
    // msgpack'а, до цикла ничем не подтверждённая. Каждый элемент занимает на
    // проводе минимум байт заголовка, поэтому больше `buf.len()` элементов в
    // буфере не помещается физически, и это честная верхняя оценка.
    // Без неё `n = u32::MAX` резервирует ~103 ГБ под `Vec<Vec<u8>>` и роняет
    // процесс раньше, чем `read_bin_or_str` вернёт `Err` на усечении.
    //
    // Функция `cfg(test)` (см. док выше), но guard остаётся: даже тестовому
    // вызывающему может прилететь враждебный фикстур-байт, и код здесь тот
    // же, что был бы в production-версии.
    let mut messages = Vec::with_capacity((n as usize).min(buf.len()));
    for _ in 0..n {
        messages.push(read_bin_or_str(&mut cursor, MAX_BIN_OR_STR_BYTES)?);
    }
    // PROD-WIRE-TS-GUARD: timebase — untrusted wire-f64 (propagation pickup).
    Ok((finite_or_zero(timebase), messages))
}
