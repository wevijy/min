// SPDX-License-Identifier: Apache-2.0
package org.min.android

import android.os.Build

/**
 * Что должно стоять на окне прямо сейчас.
 *
 * @param flagSecure `WindowManager.LayoutParams.FLAG_SECURE` — запрещает
 *   скриншот и запись экрана целиком (и заодно гасит снимок задачи).
 * @param recentsSnapshot разрешён ли системе снимок для «Недавних».
 */
data class ScreenSecurity(
    val flagSecure: Boolean,
    val recentsSnapshot: Boolean,
)

/**
 * `APPLOCK-DOES-NOT-BLANK-RECENTS-SNAPSHOT`: снимок задачи делается **до**
 * гейта, поэтому при включённом app-lock последний экран был виден в
 * «Недавних» до ввода PIN'а. В формуле `secure` замка не было вовсе, а
 * `setRecentsScreenshotEnabled` не встречался в дереве ни разу.
 *
 * Решение вынесено сюда чистой функцией: в [MainActivity] его не проверить
 * (окно, флаги, API-уровень), а разъехаться оно может тихо — ровно так и
 * разъехалось.
 *
 * Разделение по API-уровню намеренное. С 33 система умеет погасить **только**
 * снимок задачи, оставив пользователю его собственные скриншоты — это то,
 * чего он просил, включая замок. Ниже 33 такого рычага нет, и единственный
 * способ убрать содержимое из «Недавних» — `FLAG_SECURE` на всё окно; цена
 * (нельзя сделать скриншот самому) названа здесь явно, а не спрятана.
 */
object ScreenSecurityPolicy {

    /**
     * @param selfBlock тоггл «скрывать мой экран» (SCRSEC-2 B).
     * @param extraSecure причина текущего экрана (собеседник просил не скринить).
     * @param appLockEnabled задан ли PIN приложения.
     * @param sdkInt `Build.VERSION.SDK_INT` — параметром, чтобы политика
     *   проверялась на обоих ветках, а не только на той, где идёт тест.
     * @param secretShown on screen is the recovery phrase or a backup secret
     *   (TASK-194): the window is secure regardless of the toggles.
     */
    fun decide(
        selfBlock: Boolean,
        extraSecure: Boolean,
        appLockEnabled: Boolean,
        sdkInt: Int,
        secretShown: Boolean = false,
    ): ScreenSecurity {
        val canBlankRecentsAlone = sdkInt >= Build.VERSION_CODES.TIRAMISU
        val flagSecure = secretShown || selfBlock || extraSecure || (appLockEnabled && !canBlankRecentsAlone)
        return ScreenSecurity(
            flagSecure = flagSecure,
            // FLAG_SECURE и сам гасит снимок; отдельный рычаг нужен ровно для
            // случая «замок есть, а запрещать скриншоты пользователю нечем».
            recentsSnapshot = !flagSecure && !appLockEnabled,
        )
    }
}
