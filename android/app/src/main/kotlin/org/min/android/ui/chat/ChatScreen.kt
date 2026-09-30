// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.chat

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextField
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.ConnStatus
import org.min.android.ImageAttachment
import org.min.android.MainActivity
import org.min.android.MinApp
import org.min.android.R
import org.min.android.connStatusOf
import org.min.android.peerTypingVisible
import org.min.android.saveOutOfChatAllowed
import org.min.android.service.MsgSearchResult
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.Avatar
import org.min.android.ui.components.DialogGhostButton
import org.min.android.ui.components.DialogPrimaryButton
import org.min.android.ui.components.MenuCheck
import org.min.android.ui.components.MenuIcon
import org.min.android.ui.components.MinDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.theme.chatWallpaperColor
import org.min.android.ui.theme.minColors

@Composable
fun ChatScreen(
    peerHashHex: String,
    peerName: String,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    nodeVm: NodeViewModel,
) {
    val ui by nodeVm.state.collectAsState()
    val verifyRev by nodeVm.verifyRev.collectAsState()
    val verified = remember(peerHashHex, verifyRev) { nodeVm.isContactVerified(peerHashHex) }
    // MSGR-PROFILE: статус пира из announce; re-read при новом announce
    // (ui.nearby пересобирается на приёме).
    val peerStatus = remember(peerHashHex, ui.nearby) { nodeVm.peerStatus(peerHashHex) }
    val messages = ui.messages[peerHashHex].orEmpty()
    // Единица 12: «Избранное» — тот же экран, но с собственным адресом.
    // Отправки здесь нет: заметка кладётся в БД напрямую (store-direct),
    // потому что она никому не адресована и обязана сохраняться даже когда
    // транспорт выключен и узел не запущен.
    val isSaved = peerHashHex.equals(ui.savedChatHash, ignoreCase = true)
    // ONBOARD-PQ-BOUND-NOT-IN-UI: перечитываем на каждом новом announce —
    // ключ пира подтягивается именно им, и без re-read подпись «ключ ещё
    // подтягивается» висела бы после того, как он уже подтянулся.
    val pqBinding = remember(peerHashHex, ui.nearby) {
        if (isSaved) null else nodeVm.pqBinding(peerHashHex)
    }
    // UI-REDESIGN M2: подписи date-pill разделителей.
    val todayStr = stringResource(R.string.chat_date_today)
    val yesterdayStr = stringResource(R.string.chat_date_yesterday)
    // `CHAT-DRAFT-AND-SEARCH-IN-SAVED-INSTANCE-STATE`: `remember`, не
    // `rememberSaveable`. Saveable-состояние уезжает в `Bundle` активности,
    // то есть за границу процесса — в `system_server`, который держит его
    // сам, переживая и смерть процесса приложения, и экран app-lock'а: после
    // разблокировки набранный текст возвращается на место. Ни SEC-1c
    // (`SealingContactPrefs`), ни SEC-1 (`IdentityDek`) туда не достают —
    // черновик там лежит открытым. Цена — черновик теряется при повороте
    // экрана; переписка того стоит. (Переживает ли Bundle перезагрузку —
    // UNCONFIRMED: на диск гарантированно пишется только
    // `PersistableBundle`, который здесь не используется. Лечение от ответа
    // не зависит.)
    var draft by remember { mutableStateOf("") }
    // MSGR-EPHEMERAL E1b-UI: per-chat TTL «исчезающих». Сид из sealed-
    // prefs; re-seed при смене чата (ключ peerHashHex). Этот экран —
    // единственный мутатор → глобальный rev (как verifyRev) не нужен.
    var ttlMenuOpen by remember { mutableStateOf(false) }
    var ttlSel by remember(peerHashHex) {
        mutableStateOf(nodeVm.contactTtlSeconds(peerHashHex))
    }
    // MSGR-BLOCK (mute-only): локальное состояние mute, как ttlSel
    // (sealed-prefs, единственный мутатор — этот экран; reset по peerHashHex).
    var muted by remember(peerHashHex) {
        mutableStateOf(nodeVm.isContactMuted(peerHashHex))
    }
    // MSGR-REPLY R3: цитируемое сообщение (transient, per-chat —
    // как ttlSel; сброс при смене чата ключом peerHashHex).
    var pendingReply by remember(peerHashHex) { mutableStateOf<String?>(null) }
    // MSGR-EDITDEL B5: state для EditDialog (open при tap «Изменить»
    // в Bubble menu; closed после save/cancel).
    var editingMsg by remember(peerHashHex) { mutableStateOf<ChatMsg?>(null) }
    // MSGR-ATTACH R4c (P1): системный photo-picker (без runtime-
    // permission). Выбор → читаем байты + mime → отправляем как
    // FIELD_IMAGE (малое opportunistic; большое → честный FAILED,
    // Resource-over-Link = R4b-integ carry).
    val ctx = LocalContext.current
    // IFACE-BACKING: персистентные UI-настройки (обои фона + read/delivery-
    // детализация пузырей). Snapshot-state → live-перекомпозиция при смене.
    val iface = remember(ctx) { MinApp.from(ctx).interfaceStore }
    // SEC-15 TOFU: если контакт неверифицирован и юзер ещё не подтверждал
    // (needsUnverifiedConfirm), отправка откладывается — сохраняем действие
    // и показываем диалог перед 1-й отправкой. После «Отправить» ставим ack и
    // выполняем action; verified/ack делают флаг неактуальным (диалог исчезает).
    var pendingSend by remember(peerHashHex) { mutableStateOf<(() -> Unit)?>(null) }
    val guardedSend: (() -> Unit) -> Unit = { action ->
        if (nodeVm.needsUnverifiedConfirm(peerHashHex)) pendingSend = action else action()
    }
    // MEDIA-IMAGE-RECOMPRESS: снимок больше не уходит байт-в-байт таким, каким
    // его записала камера. Ужимаем до отправки (два порядка по числу пакетов),
    // но выбор оставляем человеку — решение автора 2026-08-22: молчаливое
    // ухудшение качества нечестно. Диалог показывает цену обоих вариантов.
    var pendingImage by remember { mutableStateOf<Pair<ByteArray, ImageAttachment.Encoded>?>(null) }
    // TASK-190: reading the picked file and re-encoding the image run off the
    // main thread — a camera photo is megabytes and a decode+encode pass.
    val pickScope = rememberCoroutineScope()
    val pickImage = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri != null) pickScope.launch {
            val picked = withContext(Dispatchers.IO) {
                ctx.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?.let { it to ImageAttachment.recompress(it) }
            }
            if (picked != null) {
                val (bytes, encoded) = picked
                when {
                    // Не изображение — честнее не отправить ничего, чем мусор.
                    encoded == null -> Unit
                    // Оригинал уже меньше ужатого: спрашивать не о чем.
                    !encoded.recompressed -> guardedSend {
                        nodeVm.send(
                            peerHashHex, draft.trim(), pendingReply,
                            image = encoded.type to encoded.bytes,
                        )
                        draft = ""
                        pendingReply = null
                    }
                    else -> pendingImage = bytes to encoded
                }
            }
        }
    }
    // MSGR-FILE R4d (P2): произвольный файл (LXMF FIELD_0x05).
    // GetContent("*/*") + DISPLAY_NAME для имени. Малое → opportunistic
    // (R4b); большое → честный FAILED (Resource-over-Link carry).
    val pickFile = rememberLauncherForActivityResult(
        ActivityResultContracts.GetContent(),
    ) { uri ->
        if (uri != null) pickScope.launch {
            val picked = withContext(Dispatchers.IO) {
                val cr = ctx.contentResolver
                cr.openInputStream(uri)?.use { it.readBytes() }?.let { bytes ->
                    val name = cr.query(
                        uri,
                        arrayOf(android.provider.OpenableColumns.DISPLAY_NAME),
                        null, null, null,
                    )?.use { c -> if (c.moveToFirst()) c.getString(0) else null } ?: "file"
                    name to bytes
                }
            }
            if (picked != null) {
                val (name, bytes) = picked
                guardedSend {
                    nodeVm.send(peerHashHex, draft.trim(), pendingReply, file = name to bytes)
                    draft = ""
                    pendingReply = null
                }
            }
        }
    }
    var attachMenu by remember { mutableStateOf(false) }
    var showVoiceDialog by remember { mutableStateOf(false) }
    val listState = rememberLazyListState()
    // Единица 13: поиск ВНУТРИ этого чата. Состояние per-chat (ключ
    // peerHashHex), как ttlSel — смена чата обязана его сбрасывать.
    var searchOpen by rememberSaveable(peerHashHex) { mutableStateOf(false) }
    // Поисковый запрос — такой же пользовательский текст, как черновик
    // (обычно имя или фраза из переписки); см. комментарий у `draft`.
    var searchQuery by remember(peerHashHex) { mutableStateOf("") }
    var searchHits by remember(peerHashHex) {
        mutableStateOf<List<MsgSearchResult>>(emptyList())
    }
    // TASK-190: Back closes the search before it leaves the chat.
    BackHandler(enabled = searchOpen) {
        searchOpen = false
        searchQuery = ""
    }
    // Debounce как в списке чатов: decode-on-query расшифровывает тела, дёргать
    // FFI на каждый символ дорого.
    LaunchedEffect(searchQuery, peerHashHex) {
        val q = searchQuery.trim()
        if (q.isBlank()) {
            searchHits = emptyList()
        } else {
            kotlinx.coroutines.delay(250)
            searchHits = nodeVm.searchInChat(peerHashHex, q)
        }
    }

    LaunchedEffect(peerHashHex) {
        nodeVm.markRead(peerHashHex)
        // MSGR-READ: уведомить пира что мы прочитали его сообщения.
        // FFI silent-дропает если NotRunning / no-path / пустой inbox.
        nodeVm.markChatRead(peerHashHex)
    }
    // SCRSEC-2 A: чат открыт/закрыт — VM шлёт пиру наш тоггл A (min:noss) и
    // запоминает активного пира для announce-resend (robustness).
    DisposableEffect(peerHashHex) {
        nodeVm.onChatOpened(peerHashHex)
        // SCRSEC-2 M3: слушаем скриншоты пока чат открыт (API34+; срабатывает
        // лишь если экран НЕ FLAG_SECURE) → уведомляем пира (min:ss_taken).
        (ctx as? MainActivity)?.startScreenshotDetection {
            nodeVm.sendScreenshotTaken(peerHashHex)
        }
        onDispose {
            nodeVm.onChatClosed(peerHashHex)
            (ctx as? MainActivity)?.stopScreenshotDetection()
        }
    }
    // SCRSEC-2: FLAG_SECURE на экране чата = B (self-block pref, в setScreenSecure)
    // ИЛИ собеседник попросил не скринить (его тоггл A, noScreenshotPeers). Re-key
    // на изменение членства в set'е (ScreenPolicyReceived) ⇒ live пере-вычисление.
    // onDispose возвращает окно к базе (B) при выходе из чата.
    val peerNoScreenshot = peerHashHex in ui.noScreenshotPeers
    DisposableEffect(peerNoScreenshot) {
        (ctx as? MainActivity)?.setScreenSecure(peerNoScreenshot)
        onDispose { (ctx as? MainActivity)?.setScreenSecure(false) }
    }
    // Ключ — id последнего сообщения (стабильно): новый/изменившийся last →
    // скролл вниз. `messages.size` нестабилен (новый List-instance с тем же
    // размером ре-триггерил эффект и дёргал скролл).
    LaunchedEffect(messages.lastOrNull()?.id) {
        if (messages.isNotEmpty()) listState.animateScrollToItem(messages.size - 1)
    }
    // FT-net4-6: при открытии клавиатуры окно ресайзится (adjustResize), но
    // список сам не доскролливается — свежие сообщения уезжают под composer.
    // Ловим появление IME (bottom>0) и доводим список до низа. Padding НЕ
    // трогаем (root уже инсетит safeDrawing.exclude(ime) — иначе пустая полоса).
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    LaunchedEffect(imeVisible) {
        if (imeVisible && messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.size - 1)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(chatWallpaperColor(iface.wallpaper, MaterialTheme.colorScheme.background)),
    ) {
        // header — извлечён в ChatHeader (FT-QR-STARTCHAT-CRASH: монолитный
        // ChatScreen вылезал за 256 регистров → ART VerifyError при загрузке
        // класса; разбиение на под-composable снимает register-pressure).
        val secureEstablished = ui.secureSessions.contains(peerHashHex)
        val securePending = ui.securePending.contains(peerHashHex)
        ChatHeader(
            peerName = peerName,
            // Единица 16: фото собеседника, если он его прислал.
            peerPhoto = ui.peerAvatars[peerHashHex],
            isSaved = isSaved,
            peerStatus = peerStatus,
            verified = verified,
            conn = connStatusOf(ui.peers.size, ui.nodeRunning),
            // Единица 14: тумблер «неписалка» взаимный — выключив его,
            // человек не видит и чужой индикатор. Читается на каждой
            // перекомпозиции: настройка живёт на соседнем экране, и к
            // возвращению в чат значение уже новое.
            pqBinding = pqBinding,
            isPeerTyping = peerTypingVisible(
                enabled = MinApp.from(ctx).sendTypingMarkers,
                peerIsTyping = peerHashHex in ui.typingPeers,
            ),
            ttlSel = ttlSel,
            ttlMenuOpen = ttlMenuOpen,
            onTtlMenuOpen = { ttlMenuOpen = it },
            onTtlSelect = { secs ->
                ttlSel = secs
                nodeVm.setContactTtlSeconds(peerHashHex, secs)
                ttlMenuOpen = false
            },
            muted = muted,
            onMutedToggle = {
                muted = !muted
                nodeVm.setContactMuted(peerHashHex, muted)
                ttlMenuOpen = false
            },
            secureEstablished = secureEstablished,
            securePending = securePending,
            searchOpen = searchOpen,
            onSearchToggle = {
                searchOpen = !searchOpen
                if (!searchOpen) searchQuery = ""
            },
            onBack = onBack,
            onVerify = onVerify,
            onEstablishSecure = {
                if (!secureEstablished && !securePending) {
                    nodeVm.establishSecure(peerHashHex)
                }
            },
        )

        if (searchOpen) {
            ChatSearchBar(
                query = searchQuery,
                onQueryChange = { searchQuery = it },
                onClear = { searchQuery = "" },
            )
        }

        // SEC-15 TOFU: баннер доверия для неверифицированного контакта. При
        // коллизии имени (другой контакт носит то же имя) эскалируем в
        // предупреждение о подмене. Тап по баннеру ведёт на QR-сверку.
        if (!verified && !isSaved) {
            val collision = remember(peerHashHex, verifyRev, ui.nearby, ui.chats) {
                nodeVm.nameCollision(peerHashHex)
            }
            ChatTrustBanner(collision = collision, onVerify = onVerify)
        }

        if (searchOpen && searchQuery.isNotBlank()) {
            // Режим результатов: лента чата заменяется совпадениями. Ни
            // подсветки, ни перехода к сообщению в ленте в v1 нет — совпадение
            // читается прямо в строке результата (честный остаток назван в
            // отчёте единицы 13).
            ChatSearchResults(
                hits = searchHits,
                todayStr = todayStr,
                yesterdayStr = yesterdayStr,
                modifier = Modifier.weight(1f).fillMaxWidth(),
            )
        } else if (messages.isEmpty()) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                Text(
                    stringResource(R.string.chat_empty),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        } else {
            LazyColumn(
                state = listState,
                modifier = Modifier.weight(1f).fillMaxWidth(),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(vertical = 12.dp),
            ) {
                itemsIndexed(messages, key = { _, m -> m.id }) { index, msg ->
                    if (msg.system) {
                        SystemLine(msg.text)
                        return@itemsIndexed
                    }
                    val prev = messages.getOrNull(index - 1)
                    if (prev == null || !sameDay(prev.timeMs, msg.timeMs)) {
                        DatePill(dateLabel(msg.timeMs, todayStr, yesterdayStr))
                    }
                    // FT-net3 bug-1: цитата удалённого НЕ должна раскрывать
                    // его содержимое. Bubble рендерит плейсхолдер по deletedAtMs,
                    // но захват реплая брал сырой msg.text ⇒ утечка в quote (и
                    // на wire — pendingReply кормит и persist, и отправку).
                    val deletedLabel = stringResource(R.string.chat_msg_deleted)
                    Bubble(
                        msg,
                        ephemeral = ttlSel != null,
                        // IFACE-BACKING: read-receipt видимость + детализация
                        // статуса доставки из персистентных настроек.
                        //
                        // READ-RECEIPTS-OFF-STILL-SHOWS-THEIRS: взаимность
                        // обещана подписью тумблера приватности («если
                        // выключить, вы тоже не будете видеть отметки на
                        // своих»), но управлял ею только `iface.showRead` —
                        // другой тумблер на другом экране. Обещание, которое
                        // человек уже прочитал, дороже кода, поэтому код
                        // приведён к подписи, а не наоборот. `sendReadReceipts`
                        // = строго более сильное условие: не шлёшь — не
                        // видишь; `showRead` остаётся способом скрыть отметки,
                        // продолжая их отправлять.
                        showRead = iface.showRead && MinApp.from(ctx).sendReadReceipts,
                        deliveryDetailed = iface.deliveryDetailed,
                        // MSGR-ATTACH-progress: прогресс крупных вложений
                        // (Resource-over-Link). sender-side: `mine` ⇒
                        // sendProgress[sendId]. receiver-side: `!mine` ⇒
                        // receiveProgress[rhashHex] (rhash = wire-метка из
                        // ev.resourceRhashHex). Симметрия с двух сторон.
                        progress = if (msg.mine) {
                            msg.sendId?.let { ui.sendProgress[it] }
                        } else {
                            msg.rhashHex?.let { ui.receiveProgress[it] }
                        },
                        onRetry = { nodeVm.retry(peerHashHex, msg) },
                        onReply = {
                            pendingReply =
                                if (msg.deletedAtMs != null) deletedLabel else msg.text
                        },
                        // MSGR-REACT (v9): React-меню доступно если у
                        // строки есть wire-ts (legacy/pre-v8 ⇒ null ⇒
                        // Bubble сам скроет item).
                        onReact = msg.lxmfTimestampF64?.let { ts ->
                            { emoji -> nodeVm.react(peerHashHex, ts, emoji) }
                        },
                        // MSGR-EDITDEL B5: Edit/Delete доступны только
                        // для моих own messages с wire-ts (mirror REACT).
                        onEdit = if (msg.mine && msg.lxmfTimestampF64 != null) {
                            { editingMsg = msg }
                        } else null,
                        onDelete = when {
                            // Единица 12: заметку удаляем локально по sendId —
                            // wire-путь `sendDeleteMessage` здесь неприменим
                            // (у заметки нет wire-ts и нет адресата).
                            isSaved -> msg.sendId?.let { sid -> { nodeVm.deleteNote(sid) } }
                            msg.mine && msg.lxmfTimestampF64 != null ->
                                { { nodeVm.sendDeleteMessage(peerHashHex, msg.lxmfTimestampF64) } }
                            else -> null
                        },
                        // Единица 12: «Сохранить в избранное» — в любом чате,
                        // кроме самого «Избранного», и только у строки с
                        // текстом (сохранять нечего у пустой с вложением).
                        // Единица 15 (FWD-POLICY): «Сохранить в избранное» —
                        // единственное действие в Min, копирующее ЧУЖОЕ
                        // сообщение за пределы этого чата. Если собеседник
                        // попросил не выносить (`min:nofwd`), пункт прячется
                        // для ЕГО сообщений; свои собственные человек
                        // сохраняет всегда — его просьба не про них.
                        onSave = if (!isSaved && msg.text.isNotBlank() &&
                            saveOutOfChatAllowed(
                                mine = msg.mine,
                                peerAskedNoForward = peerHashHex in ui.noForwardPeers,
                            )
                        ) {
                            { nodeVm.saveNote(msg.text) }
                        } else null,
                        // PROD-ANDROID-ATTACH-RAM: ленивый загрузчик байт
                        // вложения (Bubble зовёт лишь когда есть вложение без
                        // байт = history). Ключ строки = lxmfTimestampF64;
                        // null ⇒ нет ленивого пути (Bubble падёт на live-байты).
                        loadAttachment = msg.lxmfTimestampF64?.let { ts ->
                            { nodeVm.loadAttachment(peerHashHex, msg.mine, ts) }
                        },
                    )
                }
            }
        }

        // Единица 13: в режиме поиска composer скрыт целиком. Оставить его
        // значило бы дать отправить сообщение в чат, ленты которого сейчас
        // не видно: пузырь ушёл бы в невидимую ленту, а на экране не
        // изменилось бы ничего — «сообщение исчезло» на ровном месте.
        if (!searchOpen) {
            // MSGR-REPLY R3: полоска цитаты над composer. pendingReply
            // усекается в send() (single-cap) — здесь ellipsize в 1 строку.
            pendingReply?.let { quote ->
                val cancelDesc = stringResource(R.string.chat_reply_cancel)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surface)
                        .padding(start = 12.dp, end = 4.dp, top = 6.dp)
                        .height(IntrinsicSize.Min),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Box(
                        modifier = Modifier
                            .width(3.dp)
                            .fillMaxHeight()
                            .background(
                                MaterialTheme.colorScheme.primary,
                                RoundedCornerShape(2.dp),
                            ),
                    )
                    Text(
                        text = quote,
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(start = 8.dp),
                    )
                    IconButton(onClick = { pendingReply = null }) {
                        Text(
                            "✕",
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.titleMedium,
                            modifier = Modifier.semantics {
                                contentDescription = cancelDesc
                            },
                        )
                    }
                }
            }
            // input — UI-REDESIGN M2: glass-pill (design-track). Извлечён в
            // ChatInputBar (FT-QR-STARTCHAT-CRASH register-pressure, см. header).
            ChatInputBar(
                draft = draft,
                onDraftChange = {
                    draft = it
                    // MSGR-TYPING: пнуть marker (debounced в ViewModel).
                    // Только при непустом draft — пустое = «стёр», не печатает.
                    // Единица 12: в «Избранном» некому показывать «печатает».
                    if (it.isNotEmpty() && !isSaved) nodeVm.sendTyping(peerHashHex)
                },
                attachMenu = attachMenu,
                onAttachMenu = { attachMenu = it },
                onPickImage = {
                    pickImage.launch(
                        PickVisualMediaRequest(
                            ActivityResultContracts.PickVisualMedia.ImageOnly,
                        ),
                    )
                },
                onPickFile = { pickFile.launch("*/*") },
                onVoice = { showVoiceDialog = true },
                attachAllowed = !isSaved,
                hint = if (isSaved) {
                    stringResource(R.string.saved_hint)
                } else {
                    stringResource(R.string.chat_input)
                },
                onSend = {
                    if (isSaved) {
                        nodeVm.saveNote(draft.trim())
                        draft = ""
                        pendingReply = null
                        return@ChatInputBar
                    }
                    // MSGR-DELIVERY: единый путь отправки. Развилка «есть сессия →
                    // sendSecure, иначе send» осталась от A-S4d и после флипа
                    // дефолта (PQ-BODY-1 P1b) стала вредной: `sendSecure` не
                    // заводит строку в очереди, поэтому сообщения, отправленные по
                    // живой сессии, не имели ни статуса доставки, ни повтора, ни
                    // записи в истории. `send` шифрует ровно так же (core сам
                    // роутит 1-1 в secure, fail-closed) и вдобавок умеет вложения.
                    // SEC-15: обёрнуто в guardedSend (диалог перед 1-й отправкой
                    // неверифицированному контакту).
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply)
                        draft = ""
                        pendingReply = null
                    }
                },
            )
        }

        // MSGR-EDITDEL B5: Edit-диалог (открывается из Bubble long-press →
        // «Изменить»). Pre-fill текущим editContent ?: text; save → sendEdit.
        editingMsg?.let { m ->
            var text by remember(m.id) { mutableStateOf(m.editContent ?: m.text) }
            MinDialog(
                onDismissRequest = { editingMsg = null },
                title = { Text(stringResource(R.string.chat_edit_title)) },
                text = {
                    androidx.compose.material3.OutlinedTextField(
                        value = text,
                        onValueChange = { v: String -> text = v.take(8192) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                },
                confirmButton = {
                    DialogPrimaryButton(
                        onClick = {
                            nodeVm.sendEdit(peerHashHex, m.lxmfTimestampF64, text.trim())
                            editingMsg = null
                        },
                        enabled = text.trim().isNotEmpty()
                            && text.trim() != (m.editContent ?: m.text),
                    ) { Text(stringResource(R.string.chat_edit_save)) }
                },
                dismissButton = {
                    DialogGhostButton(onClick = { editingMsg = null }) {
                        Text(stringResource(R.string.rosters_cancel))
                    }
                },
            )
        }

        // MSGR-VOICE: модальный recorder. На «Отправить» — sendLxmf с .m4a
        // вложением через R4d attach-base (filename voice_<ts>.ogg, откат .m4a).
        if (showVoiceDialog) {
            VoiceRecordDialog(
                onSend = { filename, bytes ->
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply, file = filename to bytes)
                        draft = ""
                        pendingReply = null
                    }
                },
                onDismiss = { showVoiceDialog = false },
            )
        }

        // MEDIA-IMAGE-RECOMPRESS: выбор «ужатое или оригинал». Обе ветки идут
        // через guardedSend — TOFU-подтверждение не обходится вложением.
        pendingImage?.let { (original, encoded) ->
            ImageSendDialog(
                original = original,
                encoded = encoded,
                onSend = { type, bytes ->
                    pendingImage = null
                    guardedSend {
                        nodeVm.send(peerHashHex, draft.trim(), pendingReply, image = type to bytes)
                        draft = ""
                        pendingReply = null
                    }
                },
                onDismiss = { pendingImage = null },
            )
        }

        // SEC-15 TOFU: диалог подтверждения перед 1-й отправкой
        // неверифицированному контакту. «Отправить» → ack + выполнить
        // отложенное действие; «Проверить» → QR-сверка; scrim/back → отмена.
        pendingSend?.let { action ->
            UnverifiedSendDialog(
                peerName = peerName,
                onSendAnyway = {
                    nodeVm.ackUnverified(peerHashHex)
                    action()
                    pendingSend = null
                },
                onVerify = {
                    pendingSend = null
                    onVerify()
                },
                onDismiss = { pendingSend = null },
            )
        }
    }
}

/**
 * FT-QR-STARTCHAT-CRASH: шапка чата, извлечённая из [ChatScreen]. State
 * остаётся hoisted в [ChatScreen] — сюда приходят значения + колбэки.
 * Извлечение снижает число регистров метода ChatScreen ниже ART-лимита 256.
 */
@Composable
private fun ChatHeader(
    peerName: String,
    peerPhoto: ByteArray?,
    // Единица 12: «Избранное». Собеседника нет ⇒ нет ни статуса связи, ни
    // сверки, ни защищённой сессии, ни исчезающих сообщений. Показывать эти
    // элементы значило бы обещать несуществующее — тот же класс, что снимала
    // единица 10 с режимом `auto`.
    isSaved: Boolean,
    peerStatus: String?,
    verified: Boolean,
    conn: ConnStatus,
    isPeerTyping: Boolean,
    /// ONBOARD-PQ-BOUND-NOT-IN-UI: состояние знакомства с пиром.
    /// `null` — ещё не читали (первый кадр) либо это «Избранное».
    pqBinding: uniffi.min_ffi.PqBinding?,
    ttlSel: Int?,
    ttlMenuOpen: Boolean,
    onTtlMenuOpen: (Boolean) -> Unit,
    onTtlSelect: (Int?) -> Unit,
    muted: Boolean,
    onMutedToggle: () -> Unit,
    secureEstablished: Boolean,
    securePending: Boolean,
    // Единица 13: поиск по этому чату. Есть и в «Избранном» — заметки ищутся
    // ровно тем же путём, что переписка (единица 12 положила их в outbox
    // именно ради этого).
    searchOpen: Boolean,
    onSearchToggle: () -> Unit,
    onBack: () -> Unit,
    onVerify: () -> Unit,
    onEstablishSecure: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = 12.dp, end = 12.dp, top = 8.dp, bottom = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconButton(onClick = onBack) {
            Icon(MinIcons.Back, stringResource(R.string.nav_back), tint = MaterialTheme.colorScheme.onSurface)
        }
        Avatar(name = peerName, size = 38.dp, photo = peerPhoto)
        Column(modifier = Modifier.weight(1f).padding(start = 10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    peerName,
                    color = MaterialTheme.colorScheme.onSurface,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f, fill = false),
                )
                // The timer left the header for the menu; the clock by the
                // name keeps an active one visible.
                if (ttlSel != null && !isSaved) {
                    Icon(
                        MinIcons.Clock,
                        stringResource(R.string.chat_ephemeral),
                        tint = MaterialTheme.minColors.text2,
                        modifier = Modifier.padding(start = 6.dp).size(16.dp),
                    )
                }
                if (verified) {
                    Icon(
                        MinIcons.Check2,
                        stringResource(R.string.chat_identity_verified),
                        tint = MaterialTheme.minColors.ok,
                        modifier = Modifier.padding(start = 6.dp).size(18.dp),
                    )
                }
            }
            // MSGR-PROFILE: статус пира из announce (под именем, если задан).
            if (!peerStatus.isNullOrBlank() && !isSaved) {
                Text(
                    text = peerStatus,
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            // MSGR-TYPING: индикатор "X печатает…" вместо conn-статуса
            // когда peer активно набирает (8s visibility). Заменяет
            // строку, чтобы не плодить три line в header'е.
            if (isSaved) {
                // Ни «онлайн», ни «офлайн» — связи здесь нет по построению.
                // Текст НЕ повторяет подпись поля ввода: две одинаковые
                // строки на экране — шум, а сказать тут есть что своё.
                Text(
                    text = stringResource(R.string.saved_subtitle),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                )
            } else if (isPeerTyping) {
                Text(
                    text = stringResource(R.string.chat_typing),
                    color = MaterialTheme.minColors.ok,
                    style = MaterialTheme.typography.labelMedium,
                )
            } else if (pqBinding != null && pqBinding != uniffi.min_ffi.PqBinding.BOUND) {
                // ONBOARD-PQ-BOUND-NOT-IN-UI: пока PQ-ключ пира не подтянут,
                // «онлайн/офлайн» — не та правда, которая человеку нужна.
                // Узел может быть на связи, а письмо всё равно не уедет,
                // потому что адресата мы ещё не знаем целиком. Поэтому
                // ЗАМЕНЯЕМ строку связи, а не добавляем четвёртую: шапка и
                // так трёхстрочная, и это её же правило (см. MSGR-TYPING).
                //
                // Два состояния разведены намеренно. CORE_ONLY — «само
                // пройдёт, ждём бандл»; UNKNOWN — «ждать нечего, нужен его
                // анонс». Свести их в одно значило бы соврать в одном из
                // двух случаев, а именно на этой развилке человек решает,
                // ждать ему или идти знакомиться заново.
                Text(
                    text = stringResource(
                        if (pqBinding == uniffi.min_ffi.PqBinding.CORE_ONLY) {
                            R.string.pq_core_only
                        } else {
                            R.string.pq_unknown
                        },
                    ),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            } else {
                val statusColor = when (conn) {
                    ConnStatus.CONNECTED -> MaterialTheme.minColors.ok
                    ConnStatus.CONNECTING -> MaterialTheme.minColors.text2
                    ConnStatus.OFFLINE -> MaterialTheme.colorScheme.error
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(statusColor),
                    )
                    Text(
                        stringResource(
                            when (conn) {
                                ConnStatus.CONNECTED -> R.string.chat_conn_online
                                ConnStatus.CONNECTING -> R.string.chat_conn_connecting
                                ConnStatus.OFFLINE -> R.string.chat_conn_offline
                            },
                        ),
                        color = statusColor,
                        style = MaterialTheme.typography.labelMedium,
                    )
                }
            }
        }
        IconButton(onClick = onSearchToggle) {
            Icon(
                MinIcons.Search,
                stringResource(R.string.chat_search_cd),
                tint = if (searchOpen) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurface
                },
            )
        }
        if (!isSaved) Box {
            var moreOpen by remember { mutableStateOf(false) }
            IconButton(onClick = { moreOpen = true }) {
                Icon(
                    MinIcons.More,
                    stringResource(R.string.chat_menu_cd),
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
            // One menu for what used to be three header buttons (timer,
            // shield, lock), in the prototype's order.
            DropdownMenu(expanded = moreOpen, onDismissRequest = { moreOpen = false }) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_ephemeral)) },
                    leadingIcon = { MenuIcon(MinIcons.Clock) },
                    trailingIcon = {
                        Text(
                            stringResource(ephemeralLabel(ttlSel)),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.labelMedium,
                        )
                    },
                    onClick = {
                        moreOpen = false
                        onTtlMenuOpen(true)
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_verify_cd)) },
                    leadingIcon = { MenuIcon(MinIcons.Shield) },
                    onClick = {
                        moreOpen = false
                        onVerify()
                    },
                )
                // A-S4d: tap starts EstablishSecureSession; there is no
                // "disable secure" — after PQ-BODY-1 P1b the 1-1 body goes
                // through MLS without an opportunistic fallback (fail-closed).
                // The check follows the real session, not a local toggle.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_secure_session)) },
                    leadingIcon = { MenuIcon(MinIcons.Lock) },
                    trailingIcon = { if (secureEstablished) MenuCheck() },
                    enabled = !securePending,
                    onClick = {
                        moreOpen = false
                        onEstablishSecure()
                    },
                )
                // MSGR-BLOCK (mute-only): messages still arrive, only the
                // missed-message notification is silenced.
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.chat_mute_notifs)) },
                    leadingIcon = { MenuIcon(MinIcons.BellOff) },
                    trailingIcon = { if (muted) MenuCheck() },
                    onClick = {
                        moreOpen = false
                        onMutedToggle()
                    },
                )
            }
            DropdownMenu(
                expanded = ttlMenuOpen,
                onDismissRequest = { onTtlMenuOpen(false) },
            ) {
                // Честная подсказка (think-фаза A2): не end-to-end
                // enforced — копию получателя его клиент может не удалить.
                DropdownMenuItem(
                    text = {
                        Text(
                            stringResource(R.string.chat_ephemeral_hint),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.minColors.text2,
                        )
                    },
                    onClick = {},
                    enabled = false,
                )
                EPHEMERAL_CHOICES.forEach { secs ->
                    DropdownMenuItem(
                        text = { Text(stringResource(ephemeralLabel(secs))) },
                        leadingIcon = {
                            MenuIcon(if (secs == null) MinIcons.X else MinIcons.Clock)
                        },
                        trailingIcon = { if (ttlSel == secs) MenuCheck() },
                        onClick = { onTtlSelect(secs) },
                    )
                }
            }
        }
    }
}

/** Timer choices of the chat menu, in seconds; `null` is "off". */
private val EPHEMERAL_CHOICES = listOf(null, 3600, 86400)

private fun ephemeralLabel(secs: Int?): Int = when (secs) {
    null -> R.string.chat_ephemeral_off
    3600 -> R.string.chat_ephemeral_1h
    else -> R.string.chat_ephemeral_1d
}

/**
 * FT-QR-STARTCHAT-CRASH: нижняя input-панель чата, извлечённая из [ChatScreen]
 * (glass-pill, UI-REDESIGN M2). State hoisted в [ChatScreen]. Извлечение —
 * часть снижения register-pressure ChatScreen ниже ART-лимита 256.
 */
@Composable
private fun ChatInputBar(
    draft: String,
    onDraftChange: (String) -> Unit,
    attachMenu: Boolean,
    onAttachMenu: (Boolean) -> Unit,
    onPickImage: () -> Unit,
    onPickFile: () -> Unit,
    onVoice: () -> Unit,
    onSend: () -> Unit,
    // Единица 12: вложения в «Избранном» не поддержаны — путь картинки и
    // файла идёт через `send`, то есть через провод и через узел, а у заметки
    // ни адресата, ни узла нет. Скрепку прячем, а не оставляем кнопку,
    // которая молча ничего не сделает; поддержка вложений — честный остаток.
    attachAllowed: Boolean,
    // Единица 12: подпись поля ввода. В «Избранном» это «Заметка себе…» —
    // единственный видимый признак того, что текст никуда не уедет.
    hint: String,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 10.dp, vertical = 8.dp)
            .clip(RoundedCornerShape(26.dp))
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.92f))
            .border(1.dp, MaterialTheme.minColors.border, RoundedCornerShape(26.dp))
            .padding(start = 6.dp, end = 6.dp, top = 4.dp, bottom = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (attachAllowed) Box {
            IconButton(onClick = { onAttachMenu(true) }) {
                Icon(
                    MinIcons.Paperclip,
                    stringResource(R.string.chat_attach_cd),
                    tint = MaterialTheme.minColors.text2,
                )
            }
            DropdownMenu(
                expanded = attachMenu,
                onDismissRequest = { onAttachMenu(false) },
            ) {
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_image)) },
                    leadingIcon = { MenuIcon(MinIcons.Image) },
                    onClick = {
                        onAttachMenu(false)
                        onPickImage()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_file)) },
                    leadingIcon = { MenuIcon(MinIcons.File) },
                    onClick = {
                        onAttachMenu(false)
                        onPickFile()
                    },
                )
                DropdownMenuItem(
                    text = { Text(stringResource(R.string.attach_voice)) },
                    leadingIcon = { MenuIcon(MinIcons.Mic) },
                    onClick = {
                        onAttachMenu(false)
                        onVoice()
                    },
                )
            }
        }
        TextField(
            value = draft,
            onValueChange = onDraftChange,
            modifier = Modifier.weight(1f),
            placeholder = { Text(hint) },
            maxLines = 4,
            shape = RoundedCornerShape(20.dp),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        val canSend = draft.isNotBlank()
        // TASK-182 п. 9: an empty field turns send into mic (prototype
        // `.input-bar` without `has-text`), which opens the same voice
        // recorder as the attach menu. «Избранное» has no voice path, so there
        // the button stays a disabled send.
        val voice = !canSend && attachAllowed
        val active = canSend || voice
        IconButton(
            onClick = if (voice) onVoice else onSend,
            enabled = active,
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(
                        if (active) MaterialTheme.colorScheme.primary
                        else MaterialTheme.minColors.surface2,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    if (voice) MinIcons.Mic else MinIcons.Send,
                    stringResource(if (voice) R.string.chat_voice_cd else R.string.chat_send_cd),
                    tint = if (active) MaterialTheme.colorScheme.onPrimary
                    else MaterialTheme.minColors.text3,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

/**
 * SEC-15 TOFU: баннер доверия под шапкой чата для неверифицированного
 * контакта. Базовый вид — нейтральное «сверьте по QR»; при [collision]
 * (другой контакт носит то же имя, [NodeViewModel.nameCollision]) —
 * эскалация в красное предупреждение о возможной подмене. S8c: смена ключа
 * даёт новый dest-hash (= новый контакт), поэтому единственный реальный
 * TOFU-вектор здесь — подмена именем. Тап ведёт на QR-сверку ([onVerify]).
 * Извлечён отдельным composable ради register-pressure ChatScreen (ART 256).
 */
@Composable
private fun ChatTrustBanner(collision: Boolean, onVerify: () -> Unit) {
    val text = if (collision) {
        stringResource(R.string.sec_impersonation_banner)
    } else {
        stringResource(R.string.sec_unverified_banner)
    }
    val tint = if (collision) {
        MaterialTheme.colorScheme.error
    } else {
        MaterialTheme.minColors.text2
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .clickable(onClick = onVerify)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(MinIcons.Shield, null, tint = tint, modifier = Modifier.size(16.dp))
        Text(
            text = text,
            color = tint,
            style = MaterialTheme.typography.labelMedium,
        )
    }
}

/**
 * SEC-15 TOFU: диалог подтверждения перед первой отправкой сообщения
 * неверифицированному контакту (enforcement «confirm before 1st send»).
 * «Отправить» ([onSendAnyway]) — пометить ack и выполнить отправку;
 * «Проверить» ([onVerify]) — уйти на QR-сверку; scrim/back ([onDismiss]) —
 * отмена. Извлечён ради register-pressure ChatScreen (ART 256).
 */
@Composable
private fun UnverifiedSendDialog(
    peerName: String,
    onSendAnyway: () -> Unit,
    onVerify: () -> Unit,
    onDismiss: () -> Unit,
) {
    MinDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.sec_send_unverified_title)) },
        text = { Text(stringResource(R.string.sec_send_unverified_body, peerName)) },
        confirmButton = {
            DialogPrimaryButton(onClick = onSendAnyway) {
                Text(stringResource(R.string.sec_send_anyway))
            }
        },
        dismissButton = {
            DialogGhostButton(onClick = onVerify) {
                Text(stringResource(R.string.sec_verify_now))
            }
        },
    )
}

/**
 * SCRSEC-2 M3: сервис-строка чата (напр. «N сделал скриншот») — центрированный
 * мелкий серый текст без bubble. Рендерится для [ChatMsg.system].
 */
@Composable
private fun SystemLine(text: String) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp, horizontal = 24.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.minColors.text3,
            textAlign = TextAlign.Center,
        )
    }
}

/**
 * UI-REDESIGN M2: центрированная «пилюля»-разделитель дат (Telegram-style).
 */
@Composable
private fun DatePill(label: String) {
    Box(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(13.dp))
                .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.6f))
                .padding(horizontal = 13.dp, vertical = 4.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.minColors.text2,
            )
        }
    }
}

/**
 * Единица 13: строка поиска под шапкой чата. Своё поле, а не переиспользование
 * composer'а: у них разная судьба текста (запрос никуда не отправляется) и
 * разное состояние. Крестик очищает запрос, но режим не закрывает — закрытие
 * живёт на той же иконке в шапке, что и открытие.
 */
@Composable
private fun ChatSearchBar(
    query: String,
    onQueryChange: (String) -> Unit,
    onClear: () -> Unit,
) {
    val clearDesc = stringResource(R.string.search_clear)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(MaterialTheme.colorScheme.surface)
            .padding(start = 12.dp, end = 6.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        TextField(
            value = query,
            onValueChange = onQueryChange,
            modifier = Modifier.weight(1f),
            singleLine = true,
            placeholder = { Text(stringResource(R.string.chat_search_hint)) },
            shape = RoundedCornerShape(20.dp),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = Color.Transparent,
                unfocusedContainerColor = Color.Transparent,
                focusedIndicatorColor = Color.Transparent,
                unfocusedIndicatorColor = Color.Transparent,
            ),
        )
        if (query.isNotEmpty()) {
            IconButton(onClick = onClear) {
                Text(
                    "✕",
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.semantics { contentDescription = clearDesc },
                )
            }
        }
    }
}

/**
 * Единица 13: совпадения поиска по одному чату. Выдача приходит из Store уже
 * суженной по чату (`searchInChat`) — фильтровать её здесь нельзя: лимит
 * отсекает выдачу ДО фильтра, и совпадение теряется, стоит соседнему чату
 * набрать лимит свежих (замер `arm_before_narrowing_outside_loses_the_chat`).
 * Отдельный composable — ради register-pressure ChatScreen (ART-лимит 256).
 */
@Composable
private fun ChatSearchResults(
    hits: List<MsgSearchResult>,
    todayStr: String,
    yesterdayStr: String,
    modifier: Modifier = Modifier,
) {
    if (hits.isEmpty()) {
        Box(modifier = modifier, contentAlignment = Alignment.Center) {
            Text(
                stringResource(R.string.search_no_results),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        return
    }
    val youPrefix = stringResource(R.string.search_you_prefix)
    LazyColumn(modifier = modifier) {
        itemsIndexed(hits, key = { i, h -> "$i:${h.timeMs}:${h.mine}" }) { _, hit ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
            ) {
                Text(
                    dateLabel(hit.timeMs, todayStr, yesterdayStr) + " · " + timeLabel(hit.timeMs),
                    color = MaterialTheme.minColors.text3,
                    style = MaterialTheme.typography.labelSmall,
                )
                Text(
                    if (hit.mine) "$youPrefix ${hit.text}" else hit.text,
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            HorizontalDivider(color = MaterialTheme.minColors.border)
        }
    }
}

/** Час:минута локальной зоны — подпись строки результата поиска. */
private fun timeLabel(ms: Long): String =
    java.text.SimpleDateFormat("HH:mm", java.util.Locale.getDefault())
        .format(java.util.Date(ms))

/** Один ли календарный день у двух epoch-ms таймстампов (локальная зона). */
private fun sameDay(a: Long, b: Long): Boolean {
    val ca = java.util.Calendar.getInstance().apply { timeInMillis = a }
    val cb = java.util.Calendar.getInstance().apply { timeInMillis = b }
    return ca.get(java.util.Calendar.YEAR) == cb.get(java.util.Calendar.YEAR) &&
        ca.get(java.util.Calendar.DAY_OF_YEAR) == cb.get(java.util.Calendar.DAY_OF_YEAR)
}

/** Подпись date-pill: «Сегодня»/«Вчера»/«d MMMM». */
private fun dateLabel(ms: Long, today: String, yesterday: String): String {
    val now = System.currentTimeMillis()
    if (sameDay(ms, now)) return today
    if (sameDay(ms, now - 86_400_000L)) return yesterday
    return java.text.SimpleDateFormat("d MMMM", java.util.Locale.getDefault())
        .format(java.util.Date(ms))
}
