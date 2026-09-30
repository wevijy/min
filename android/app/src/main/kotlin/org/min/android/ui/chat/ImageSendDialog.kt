// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import android.content.Context
import android.text.format.Formatter
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import org.min.android.ImageAttachment
import org.min.android.R
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MinDialog

/**
 * MEDIA-IMAGE-RECOMPRESS: спросить, отправлять ужатое фото или оригинал.
 *
 * **Почему диалог, а не молчаливое ужатие** (решение автора 2026-08-22).
 * Молча ухудшить качество снимка — та же нечестность, что молча
 * деградировать доставку: человек видит в чате не то, что отправлял, и
 * узнать об этом ему неоткуда. Поэтому ужатие названо числами, а оригинал
 * остаётся доступен одним нажатием.
 *
 * Цена оригинала названа **в пакетах, а не в мегабайтах**: мегабайты
 * пользователю ничего не говорят о mesh-сети, а «29 000 пакетов вместо 170» —
 * говорит. Делитель — `min-packet::LINK_MDU` (414 Б), полезная нагрузка
 * одного пакета на Link-пути.
 */
@Composable
fun ImageSendDialog(
    original: ByteArray,
    encoded: ImageAttachment.Encoded,
    onSend: (type: String, bytes: ByteArray) -> Unit,
    onDismiss: () -> Unit,
) {
    val ctx = LocalContext.current
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.image_send_title)) },
        text = {
            Text(
                stringResource(
                    R.string.image_send_body,
                    humanSize(ctx, original.size.toLong()),
                    humanSize(ctx, encoded.bytes.size.toLong()),
                    packetsFor(encoded.bytes.size),
                    packetsFor(original.size),
                ),
            )
        },
        confirmButton = {
            DialogPrimaryButton(onClick = { onSend(encoded.type, encoded.bytes) }) {
                Text(stringResource(R.string.image_send_compressed))
            }
        },
        dismissButton = {
            DialogGhostButton(
                onClick = { onSend(ImageAttachment.typeOf(original), original) },
            ) {
                Text(stringResource(R.string.image_send_original))
            }
        },
    )
}

/**
 * Полезная нагрузка одного пакета по Link-пути — `min-packet::LINK_MDU`.
 *
 * Число здесь литералом сознательно и с ограничением: оно участвует только в
 * тексте для человека, а не в нарезке. Если завести его через FFI — придётся
 * тащить константу через границу ради строки в диалоге; если оно разъедется с
 * Rust, соврёт оценка, но не протокол. Порядок величины («тысячи пакетов
 * против сотни») от единиц байт не зависит.
 */
private const val LINK_MDU_BYTES = 414

internal fun packetsFor(bytes: Int): Int = (bytes + LINK_MDU_BYTES - 1) / LINK_MDU_BYTES

/** A size with units in the language of the device (TASK-190: units were fixed in code). */
internal fun humanSize(context: Context, bytes: Long): String = Formatter.formatShortFileSize(context, bytes)
