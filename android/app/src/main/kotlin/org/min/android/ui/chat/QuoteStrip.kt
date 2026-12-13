// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.media.ImageAttachment
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinShapes
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.AttachmentBlob
import uniffi.min_ffi.FileMeta

/** TASK-667: test tags of a quote's leading picture. */
object QuoteTags {
    /** The thumbnail of a picture or the frame of a video. */
    const val THUMB = "quote-thumb"

    /** The icon of a file or a voice note. */
    const val ICON = "quote-icon"
}

/** TASK-667: the small picture a quote shows, and whether it is a video's frame. */
@Immutable
class QuoteThumb(val image: ImageBitmap?, val video: Boolean)

/**
 * TASK-667: where a quote's thumbnail comes from. A picture's is decoded
 * from the bytes the chat already holds or loads for its bubble, a video's
 * from the frame its sender attached (`fileInfo`); both stay in memory,
 * nothing is written out.
 *
 * [find] looks the quoted message up in the chat as it is now; [attachment]
 * is the lazy loader its bubble uses for history rows.
 */
@Stable
class QuoteThumbs(
    private val find: (String) -> ChatMsg?,
    private val attachment: (ChatMsg) -> (suspend () -> AttachmentBlob?)?,
    private val fileInfo: suspend (String) -> FileMeta?,
) {
    /** The thumbnail of [media]; `null` when it has none. */
    suspend fun load(media: QuoteMedia): QuoteThumb? = when (media) {
        is QuoteMedia.Photo -> find(media.targetId)
            ?.let { m -> m.imageBytes ?: attachment(m)?.invoke()?.imageBytes }
            ?.let { QuoteThumb(decodeThumb(it), video = false) }
        is QuoteMedia.FileRef -> fileInfo(media.fileIdHex)
            ?.takeIf { it.mime.startsWith(VIDEO_MIME) }
            ?.let { meta -> QuoteThumb(meta.preview?.image?.let { decodeThumb(it) }, video = true) }
        QuoteMedia.Voice, is QuoteMedia.File -> null
    }
}

private suspend fun decodeThumb(bytes: ByteArray): ImageBitmap? = withContext(Dispatchers.Default) {
    // The bytes came over the network: decoded with the inbound caps, at thumbnail size.
    runCatching { ImageAttachment.decodeInbound(bytes, THUMB_DECODE_EDGE)?.asImageBitmap() }.getOrNull()
}

private const val VIDEO_MIME = "video/"

/** The long edge a thumbnail is decoded at, in px: sharp at 40 dp on a 3x screen. */
private const val THUMB_DECODE_EDGE = 128

/** The thumbnail's side in a quote. */
private val THUMB_SIZE = 36.dp

/**
 * TASK-667: the strip above the input field while a reply is composed: the
 * accent bar, the quoted message's thumbnail or icon, its text or what it
 * carries, and the cross that cancels the reply. Its own composable, out of
 * ChatScreen, for the register ceiling.
 */
@Composable
internal fun ReplyComposerStrip(quote: QuoteView.Text, thumbs: QuoteThumbs?, onCancel: () -> Unit) {
    Row(
        modifier = Modifier
            .chatTag(ChatElement.REPLY_STRIP)
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = MinSpacing.s12, end = MinSpacing.s4, top = MinSpacing.s8)
            .height(IntrinsicSize.Min),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        QuoteBar()
        QuoteBody(quote, MaterialTheme.minColors.text2, maxLines = 1, thumbs, Modifier.weight(1f))
        IconButton(onClick = onCancel) {
            Icon(
                MinIcons.X,
                contentDescription = stringResource(R.string.chat_reply_cancel),
                tint = MaterialTheme.minColors.text2,
                modifier = Modifier.size(20.dp),
            )
        }
    }
}

/** The 3 dp accent bar at the start of a quote. */
@Composable
internal fun QuoteBar(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier
            .width(3.dp)
            .fillMaxHeight()
            .background(MaterialTheme.colorScheme.primary, MinShapes.bar),
    )
}

/**
 * TASK-667: a quote after its bar: the thumbnail or icon of what the quoted
 * message carries, then its text — or, without a caption, what it is:
 * "Photo", "Video", "Voice message", the file's name. A gone target is said
 * so in italics.
 */
@Composable
internal fun QuoteBody(
    quote: QuoteView,
    color: Color,
    maxLines: Int,
    thumbs: QuoteThumbs?,
    modifier: Modifier = Modifier,
) {
    val media = (quote as? QuoteView.Text)?.media
    // The rule misreads the keyed overload (see BubbleImage, LINT-APP-GATE-8-ERRORS).
    @Suppress("ProduceStateDoesNotAssignValue")
    val thumb by produceState<QuoteThumb?>(initialValue = null, media, thumbs) {
        value = media?.let { thumbs?.load(it) }
    }
    Row(
        modifier = modifier.padding(start = MinSpacing.s8),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s8),
    ) {
        QuoteLead(media, thumb)
        Text(
            text = when (quote) {
                is QuoteView.Text -> quote.label(thumb?.video == true)
                QuoteView.Gone -> stringResource(R.string.chat_reply_target_gone)
            },
            color = color,
            style = MaterialTheme.typography.bodySmall,
            fontStyle = if (quote is QuoteView.Gone) FontStyle.Italic else null,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/** The thumbnail, or the icon of what the quote carries; nothing for text. */
@Composable
private fun QuoteLead(media: QuoteMedia?, thumb: QuoteThumb?) {
    val image = thumb?.image
    when {
        image != null -> Image(
            bitmap = image,
            contentDescription = null,
            contentScale = ContentScale.Crop,
            modifier = Modifier
                .size(THUMB_SIZE)
                .clip(MinShapes.quoteThumb)
                .testTag(QuoteTags.THUMB),
        )
        media is QuoteMedia.Photo -> QuoteIcon(MinIcons.Image)
        media is QuoteMedia.FileRef -> QuoteIcon(if (thumb?.video == true) MinIcons.Play else MinIcons.File)
        media is QuoteMedia.File -> QuoteIcon(MinIcons.File)
        media == QuoteMedia.Voice -> QuoteIcon(MinIcons.Mic)
    }
}

/** A tile of thumbnail size with the icon of what the quote carries. */
@Composable
private fun QuoteIcon(icon: ImageVector) {
    Box(
        modifier = Modifier
            .size(THUMB_SIZE)
            .clip(MinShapes.quoteThumb)
            // TASK-719 (design audit №35): not surface2, the incoming bubble's colour.
            .background(MaterialTheme.colorScheme.surface)
            .testTag(QuoteTags.ICON),
        contentAlignment = Alignment.Center,
    ) {
        Icon(icon, contentDescription = null, tint = MaterialTheme.minColors.text2, modifier = Modifier.size(18.dp))
    }
}

/** The quote's words: the caption, else what the message is. */
@Composable
private fun QuoteView.Text.label(video: Boolean): String = text.ifBlank {
    when (val m = media) {
        is QuoteMedia.Photo -> stringResource(R.string.chat_quote_photo)
        QuoteMedia.Voice -> stringResource(R.string.chat_quote_voice)
        is QuoteMedia.FileRef ->
            if (video) stringResource(R.string.chat_quote_video) else m.name ?: stringResource(R.string.chat_quote_file)
        is QuoteMedia.File -> m.name
        null -> ""
    }
}

@MinPreviews
@Composable
private fun ReplyComposerStripPreview() {
    MinPreviewSurface {
        ReplyComposerStrip(QuoteView.Text("", QuoteMedia.Photo("p")), thumbs = null, onCancel = {})
    }
}
