// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.rosters

import uniffi.min_ffi.RosterInfo
import uniffi.min_ffi.RosterMemberInfo

/**
 * ROSTER-DESTHASH: адрес, на который уходят wire-сигналы roster'а
 * (`sendRosterRemove` / `sendRosterLeave`). Значение **приходит из Rust**
 * готовым; Kotlin его не выводит и не пересчитывает.
 *
 * Здесь стояло `pubkeyHexToDestHashHex` (`RosterHash.kt`) — зеркало
 * `PublicIdentity::hash()`, считавшее `SHA-256(pubkey)[..16]` из
 * 128-символьного hex. Оно было неверно дважды и молча:
 *  1. FFI отдаёт hybrid-identity (2016 Б = 4032 символа) — гейт «ровно 128»
 *     не выполнялся никогда, функция всегда возвращала `null`, и оба сигнала
 *     не уходили ни разу;
 *  2. даже с правильной длиной формула давала identity-hash, а адресуются
 *     пиры **LXMF delivery-dest**'ом (`path_table` ключуется им, и приёмная
 *     сторона сверяет `lxmf.source_hash` — тоже delivery-dest). Обе величины
 *     шириной `AddressWidth.BYTES`, так что подмену не ловит ни компилятор,
 *     ни глаз.
 *
 * Отсюда правило: за FFI-границей формул нет — есть поле, которое посчитал
 * Rust (`min-ffi::lxmf_dest_hash_hex`).
 */
fun memberWireTarget(member: RosterMemberInfo): String = member.memberDestHashHex

/** Адрес владельца roster'а — тот же контракт, см. [memberWireTarget]. */
fun ownerWireTarget(roster: RosterInfo): String = roster.ownerDestHashHex
