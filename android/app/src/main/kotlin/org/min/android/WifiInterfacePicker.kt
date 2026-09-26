// SPDX-License-Identifier: Apache-2.0
package org.min.android

import java.net.Inet6Address
import java.net.NetworkInterface

/**
 * ANDROID-IFACE-PICKER-DUPLICATED-IN-KOTLIN: единственное место, где
 * выбирается сетевой интерфейс для AutoInterface.
 *
 * Раньше выбор жил в двух копиях — `MinService` (reapply-путь) и
 * `NodeViewModel` (тоггл транспорта), — причём докблок второй прямо называл
 * себя копией. Копия расходится молча: правка в одной ветке оставляет вторую
 * на старом поведении, а разница видна только на устройстве с несколькими
 * интерфейсами. Устройство `device` не персистится (link-local меняется),
 * поэтому деривится на месте обеими сторонами — тем больше причин иметь одну
 * реализацию.
 *
 * Разделение на [chooseInterfaceName] и [pickWifiInterface] сделано ради
 * проверяемости: перечисление интерфейсов — системный вызов, которого в
 * plain-JVM нет, а вот **правило выбора** проверяется юнитом и раньше не
 * было покрыто ничем.
 */

/** Кандидат для выбора: имя интерфейса и признак наличия link-local IPv6. */
data class WifiCandidate(val name: String, val hasLinkLocalV6: Boolean)

/**
 * Правило выбора: первый кандидат с fe80::*, при прочих равных — `wlan*`
 * вперёд. Чистая функция, чтобы правило можно было проверить.
 *
 * Порядок стабильный: `sortedByDescending` в Kotlin — устойчивая сортировка,
 * поэтому среди одинаково приоритетных побеждает тот, кто раньше в списке,
 * а не случайный.
 */
fun chooseInterfaceName(candidates: List<WifiCandidate>): String? =
    candidates
        .filter { it.hasLinkLocalV6 }
        .sortedByDescending { it.name.startsWith("wlan") }
        .firstOrNull()
        ?.name

/**
 * Первый up/non-loopback интерфейс с fe80::* (Wi-Fi `wlan*` приоритетно).
 *
 * `null` — подходящего нет (обычно Wi-Fi выключен). Ошибки перечисления
 * гасятся в `null` намеренно: на этом пути отсутствие интерфейса и отказ
 * перечисления ведут к одному и тому же решению вызывающего — не поднимать
 * AutoInterface.
 */
fun pickWifiInterface(): String? = runCatching {
    val candidates = NetworkInterface.getNetworkInterfaces().toList()
        .filter { it.isUp && !it.isLoopback }
        .map { nif ->
            WifiCandidate(
                name = nif.name,
                hasLinkLocalV6 = nif.inetAddresses.toList()
                    .any { it is Inet6Address && it.isLinkLocalAddress },
            )
        }
    chooseInterfaceName(candidates)
}.getOrNull()
