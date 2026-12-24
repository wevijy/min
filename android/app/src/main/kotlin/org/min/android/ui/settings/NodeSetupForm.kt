// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.min.android.R
import org.min.android.service.NodeSetupLogin
import org.min.android.service.NodeSetupPlace
import org.min.android.service.NodeSetupProblem
import org.min.android.service.NodeSetupState
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.MinSegmented
import org.min.android.ui.components.MinTextField
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.SecretField
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import uniffi.min_ffi.NodeServerLogin

/**
 * How to log in to the server, as typed. A plain object of the screen: not in
 * the saved state, not in a view model, not in the settings (TASK-877, decided
 * 2026-12-24). The strings cannot be wiped from memory, only let go of.
 */
internal class NodeLoginInput {
    var user by mutableStateOf(ROOT)
    var byKey by mutableStateOf(false)
    var password by mutableStateOf("")
    var key by mutableStateOf("")
    var passphrase by mutableStateOf("")
    var sudoPassword by mutableStateOf("")

    /** The rarely needed settings are open. */
    var more by mutableStateOf(false)

    val isRoot: Boolean get() = user.trim() == ROOT
    val hasSecret: Boolean get() = listOf(password, key, passphrase, sudoPassword).any { it.isNotEmpty() }

    val sendsPassword: Boolean get() = forServer().sendsPassword

    fun clear() {
        user = ROOT
        password = ""
        key = ""
        passphrase = ""
        sudoPassword = ""
    }

    fun forServer() = NodeSetupLogin(
        user = user.trim(),
        login = if (byKey) {
            NodeServerLogin.Key(key, passphrase.ifEmpty { null })
        } else {
            NodeServerLogin.Password(password)
        },
        sudoPassword = sudoPassword.ifEmpty { null }.takeUnless { isRoot },
    )

    private companion object {
        const val ROOT = "root"
    }
}

/** A field of the form a refusal can point at. */
internal enum class SetupField { HOST, SSH_PORT, NODE_PORT, USER, PASSWORD, KEY, PASSPHRASE, SUDO }

/** What to do about a refusal, beside correcting the form and sending it again. */
internal enum class SetupRemedy { AGAIN, CHECK_KEY, USE_KEY }

/** How a refusal is worded, where it points and what it offers. */
internal class ProblemText(
    @StringRes val title: Int,
    @StringRes val body: Int,
    val field: SetupField? = null,
    val remedy: SetupRemedy? = null,
)

internal fun problemText(problem: NodeSetupProblem): ProblemText = when (problem) {
    NodeSetupProblem.BAD_REQUEST ->
        ProblemText(R.string.node_setup_bad_request, R.string.node_setup_bad_request_body, SetupField.HOST)
    NodeSetupProblem.UNREACHABLE ->
        ProblemText(R.string.node_setup_unreachable, R.string.node_setup_unreachable_body, SetupField.HOST, SetupRemedy.AGAIN)
    NodeSetupProblem.NOT_SSH ->
        ProblemText(R.string.node_setup_not_ssh, R.string.node_setup_not_ssh_body, SetupField.HOST)
    NodeSetupProblem.HOST_KEY_CHANGED ->
        ProblemText(R.string.node_setup_key_changed, R.string.node_setup_key_changed_body, remedy = SetupRemedy.CHECK_KEY)
    NodeSetupProblem.WRONG_PASSWORD ->
        ProblemText(R.string.node_setup_wrong_password, R.string.node_setup_wrong_password_body, SetupField.PASSWORD)
    NodeSetupProblem.PASSWORD_LOGIN_OFF ->
        ProblemText(R.string.node_setup_password_off, R.string.node_setup_password_off_body, SetupField.PASSWORD, SetupRemedy.USE_KEY)
    NodeSetupProblem.KEY_REJECTED ->
        ProblemText(R.string.node_setup_key_rejected, R.string.node_setup_key_rejected_body, SetupField.KEY)
    NodeSetupProblem.KEY_UNREADABLE ->
        ProblemText(R.string.node_setup_key_unreadable, R.string.node_setup_key_unreadable_body, SetupField.KEY)
    NodeSetupProblem.KEY_NEEDS_PASSPHRASE ->
        ProblemText(R.string.node_setup_key_locked, R.string.node_setup_key_locked_body, SetupField.PASSPHRASE)
    NodeSetupProblem.MORE_AUTH_NEEDED ->
        ProblemText(R.string.node_setup_second_factor, R.string.node_setup_second_factor_body)
    NodeSetupProblem.PASSWORD_EXPIRED ->
        ProblemText(R.string.node_setup_expired, R.string.node_setup_expired_body, SetupField.PASSWORD)
    NodeSetupProblem.SUDO_PASSWORD_NEEDED ->
        ProblemText(R.string.node_setup_sudo_needed, R.string.node_setup_sudo_needed_body, SetupField.SUDO)
    NodeSetupProblem.SUDO_WRONG_PASSWORD ->
        ProblemText(R.string.node_setup_sudo_wrong, R.string.node_setup_sudo_wrong_body, SetupField.SUDO)
    NodeSetupProblem.SUDO_REFUSED ->
        ProblemText(R.string.node_setup_sudo_refused, R.string.node_setup_sudo_refused_body, SetupField.USER)
    NodeSetupProblem.UNSUPPORTED -> ProblemText(R.string.node_setup_unsupported, R.string.node_setup_unsupported_body)
    NodeSetupProblem.NO_RELEASE -> ProblemText(R.string.node_setup_no_release, R.string.node_setup_no_release_body)
    NodeSetupProblem.DOWNLOAD_FAILED ->
        ProblemText(R.string.node_setup_download, R.string.node_setup_download_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.BAD_RELEASE ->
        ProblemText(R.string.node_setup_bad_release, R.string.node_setup_bad_release_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.NODE_DID_NOT_START ->
        ProblemText(R.string.node_setup_not_started, R.string.node_setup_not_started_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.BUSY -> ProblemText(R.string.node_setup_busy, R.string.node_setup_busy_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.INSTALL_FAILED ->
        ProblemText(R.string.node_setup_failed, R.string.node_setup_failed_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.DISCONNECTED ->
        ProblemText(R.string.node_setup_disconnected, R.string.node_setup_repeat_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.TIMED_OUT ->
        ProblemText(R.string.node_setup_timed_out, R.string.node_setup_repeat_body, remedy = SetupRemedy.AGAIN)
    NodeSetupProblem.BAD_ANSWER ->
        ProblemText(R.string.node_setup_bad_answer, R.string.node_setup_bad_answer_body, remedy = SetupRemedy.AGAIN)
}

/** The first field that cannot be sent as it is, with the reason; null when all can. */
internal fun setupFormFault(place: NodeSetupPlace, login: NodeLoginInput): Pair<SetupField, Int>? = when {
    place.host.isBlank() -> SetupField.HOST to R.string.node_setup_need_host
    login.user.isBlank() -> SetupField.USER to R.string.node_setup_need_user
    !login.byKey && login.password.isEmpty() -> SetupField.PASSWORD to R.string.node_setup_need_password
    login.byKey && login.key.isBlank() -> SetupField.KEY to R.string.node_setup_need_key
    !isPort(place.port) -> SetupField.SSH_PORT to R.string.node_setup_need_port
    place.nodePort.isNotBlank() && !isPort(place.nodePort) -> SetupField.NODE_PORT to R.string.node_setup_need_port
    else -> null
}

private fun isPort(text: String) = (text.trim().toUShortOrNull() ?: 0u) > 0u

@Composable
internal fun NodeSetupForm(
    state: NodeSetupState.Form,
    place: NodeSetupPlace,
    login: NodeLoginInput,
    published: Boolean,
    actions: NodeSetupActions,
) {
    val focus = LocalFocusManager.current
    // Found here, before anything is sent; gone with the next change.
    var fault by remember { mutableStateOf<Pair<SetupField, Int>?>(null) }
    val problem = state.problem?.let(::problemText)
    val marks = FieldMarks(fault, problem?.field) { fault = null }
    val send = {
        focus.clearFocus()
        fault = setupFormFault(place, login)
        when (fault?.first) {
            null -> actions.onSubmit()
            SetupField.SSH_PORT, SetupField.NODE_PORT -> login.more = true
            else -> Unit
        }
    }

    if (!published && problem == null) {
        SetupNote(stringResource(R.string.node_setup_unpublished), stringResource(R.string.node_setup_unpublished_body))
    }
    if (problem != null) {
        SetupNote(stringResource(problem.title), stringResource(problem.body), said = true) {
            when (problem.remedy) {
                SetupRemedy.AGAIN -> TonalButton(stringResource(R.string.node_setup_again), send)
                SetupRemedy.CHECK_KEY -> TonalButton(stringResource(R.string.node_setup_check_key), actions.onCheckAgain)
                SetupRemedy.USE_KEY -> if (!login.byKey) {
                    TonalButton(stringResource(R.string.node_setup_use_key), { login.byKey = true })
                }
                null -> Unit
            }
        }
    }
    when (state.stopped) {
        NodeSetupState.Stopped.NOTHING_DONE ->
            SetupNote(stringResource(R.string.node_setup_stopped), stringResource(R.string.node_setup_stopped_body), said = true)
        NodeSetupState.Stopped.MAY_FINISH ->
            SetupNote(stringResource(R.string.node_setup_stopped), stringResource(R.string.node_setup_may_finish), said = true)
        null -> if (problem == null) {
            Text(
                stringResource(R.string.node_setup_intro),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.minColors.text2,
                modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s16),
            )
            Text(
                stringResource(R.string.node_setup_system),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.minColors.text2,
                modifier = Modifier.padding(start = MinSpacing.s28, end = MinSpacing.s28, top = MinSpacing.s8),
            )
        }
    }

    ServerFields(place, login, marks, actions.onEdit)
    MoreFields(place, login, marks, actions.onEdit)
    SetupButtons {
        PillButton(stringResource(R.string.node_setup_go_on), send, Modifier.fillMaxWidth(), primary = true, enabled = published)
        // After a refusal the server's key may be confirmed already, and the password goes at once.
        if (published && problem == null && state.stopped == null) {
            Text(
                stringResource(R.string.node_setup_go_on_hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.minColors.text2,
                modifier = Modifier.padding(horizontal = MinSpacing.s16),
            )
        }
    }
}

/** Which field is marked, and what is said under it. */
private class FieldMarks(
    private val fault: Pair<SetupField, Int>?,
    private val refused: SetupField?,
    val onChange: () -> Unit,
) {
    fun isError(field: SetupField) = fault?.first == field || refused == field

    @Composable
    fun text(field: SetupField): String? = fault?.takeIf { it.first == field }?.let { stringResource(it.second) }
}

/** What happened or what to know, with the way on. [said] — read out when it appears. */
@Composable
internal fun SetupNote(title: String, body: String, said: Boolean = false, action: @Composable () -> Unit = {}) {
    SettingsGroup {
        Column(
            Modifier
                .fillMaxWidth()
                .padding(MinSpacing.s16)
                .then(if (said) Modifier.semantics { liveRegion = LiveRegionMode.Polite } else Modifier),
            verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        ) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
            Text(body, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.minColors.text2)
            action()
        }
    }
}

@Composable
private fun ServerFields(place: NodeSetupPlace, login: NodeLoginInput, marks: FieldMarks, onEdit: (NodeSetupPlace) -> Unit) {
    SettingsGroup(footer = stringResource(R.string.node_setup_not_kept)) {
        Column(Modifier.padding(MinSpacing.s16), verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
            PlainField(place.host, R.string.node_setup_host, SetupField.HOST, marks, KeyboardType.Uri, R.string.node_setup_host_hint) {
                onEdit(place.copy(host = it))
            }
            // The password keyboard keeps the login out of the keyboard's dictionary too.
            PlainField(login.user, R.string.node_setup_user, SetupField.USER, marks, KeyboardType.Password, R.string.node_setup_user_hint) {
                login.user = it
            }
            MinSegmented(
                options = listOf(stringResource(R.string.node_setup_by_password), stringResource(R.string.node_setup_by_key)),
                selected = if (login.byKey) 1 else 0,
                onSelect = {
                    login.byKey = it == 1
                    marks.onChange()
                },
                track = MaterialTheme.minColors.surface2,
            )
            if (login.byKey) {
                KeyField(login, marks)
                Secret(login.passphrase, R.string.node_setup_passphrase, SetupField.PASSPHRASE, marks, R.string.node_setup_passphrase_hint) {
                    login.passphrase = it
                }
            } else {
                Secret(login.password, R.string.node_setup_password, SetupField.PASSWORD, marks) { login.password = it }
            }
            if (!login.isRoot) {
                val hint = if (login.byKey) R.string.node_setup_sudo_hint_key else R.string.node_setup_sudo_hint_password
                Secret(login.sudoPassword, R.string.node_setup_sudo, SetupField.SUDO, marks, hint) { login.sudoPassword = it }
            }
        }
    }
}

/** What has a good default: the role and the two ports. */
@Composable
private fun MoreFields(place: NodeSetupPlace, login: NodeLoginInput, marks: FieldMarks, onEdit: (NodeSetupPlace) -> Unit) {
    SettingsGroup {
        SettingsRow(
            title = stringResource(R.string.node_setup_more),
            subtitle = if (login.more) null else stringResource(R.string.node_setup_more_sub),
            icon = MinIcons.Sliders,
            end = {
                Icon(
                    MinIcons.Caret,
                    stringResource(if (login.more) R.string.node_setup_more_hide else R.string.node_setup_more_show),
                    tint = MaterialTheme.minColors.text2,
                    modifier = Modifier.rotate(if (login.more) 180f else 0f),
                )
            },
            onClick = { login.more = !login.more },
        )
        if (login.more) {
            SettingsRow(
                title = stringResource(R.string.node_setup_mail),
                subtitle = stringResource(R.string.node_setup_mail_sub),
                trailing = Trailing.Switch(place.keepMessages),
                onToggle = { onEdit(place.copy(keepMessages = it)) },
            )
            Column(Modifier.padding(MinSpacing.s16), verticalArrangement = Arrangement.spacedBy(MinSpacing.s12)) {
                PlainField(place.port, R.string.node_setup_ssh_port, SetupField.SSH_PORT, marks, KeyboardType.Number, R.string.node_setup_ssh_port_hint) {
                    onEdit(place.copy(port = it))
                }
                PlainField(place.nodePort, R.string.node_setup_node_port, SetupField.NODE_PORT, marks, KeyboardType.Number, R.string.node_setup_node_port_hint) {
                    onEdit(place.copy(nodePort = it))
                }
            }
        }
    }
}

@Composable
private fun PlainField(
    value: String,
    @StringRes label: Int,
    field: SetupField,
    marks: FieldMarks,
    keyboard: KeyboardType,
    @StringRes hint: Int,
    onChange: (String) -> Unit,
) {
    MinTextField(
        value = value,
        onValueChange = {
            marks.onChange()
            onChange(it)
        },
        singleLine = true,
        label = { Text(stringResource(label)) },
        isError = marks.isError(field),
        supportingText = { Text(marks.text(field) ?: stringResource(hint)) },
        keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun Secret(
    value: String,
    @StringRes label: Int,
    field: SetupField,
    marks: FieldMarks,
    @StringRes hint: Int? = null,
    onChange: (String) -> Unit,
) {
    SecretField(
        value = value,
        onValueChange = {
            marks.onChange()
            onChange(it)
        },
        label = stringResource(label),
        isError = marks.isError(field),
        hint = marks.text(field) ?: hint?.let { stringResource(it) },
    )
}

/** The private key: pasted, or read from its file. Several lines, so not a [SecretField]. */
@Composable
private fun KeyField(login: NodeLoginInput, marks: FieldMarks) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var unread by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch {
                val text = readKeyFile(context, uri)
                unread = text == null
                if (text != null) {
                    login.key = text
                    marks.onChange()
                }
            }
        }
    }
    MinTextField(
        value = login.key,
        onValueChange = {
            unread = false
            marks.onChange()
            login.key = it
        },
        label = { Text(stringResource(R.string.node_setup_key)) },
        isError = unread || marks.isError(SetupField.KEY),
        supportingText = {
            val said = if (unread) stringResource(R.string.node_setup_key_file_bad) else marks.text(SetupField.KEY)
            Text(said ?: stringResource(R.string.node_setup_key_hint))
        },
        maxLines = KEY_LINES,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        modifier = Modifier.fillMaxWidth(),
    )
    TonalButton(stringResource(R.string.node_setup_key_file), { picker.launch(arrayOf("*/*")) }, icon = MinIcons.File)
}

private const val KEY_LINES = 3

/** A private key is a few kilobytes; more is some other file. */
private const val KEY_FILE_MAX = 64 * 1024

private suspend fun readKeyFile(context: Context, uri: Uri): String? = withContext(Dispatchers.IO) {
    runCatching {
        context.contentResolver.openInputStream(uri)?.use { input ->
            val bytes = input.readNBytesCompat(KEY_FILE_MAX + 1)
            if (bytes.size > KEY_FILE_MAX) null else bytes.toString(Charsets.UTF_8)
        }
    }.getOrNull()
}

/** `InputStream.readNBytes` needs API 33. */
private fun java.io.InputStream.readNBytesCompat(limit: Int): ByteArray {
    val buffer = ByteArray(limit)
    var size = 0
    while (size < limit) {
        val read = read(buffer, size, limit - size)
        if (read < 0) break
        size += read
    }
    return buffer.copyOf(size)
}
