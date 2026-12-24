// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.settings

import android.content.res.Configuration
import android.view.View
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import org.min.android.MinApp
import org.min.android.R
import org.min.android.service.NODE_RELEASE_PUBLISHED
import org.min.android.service.NodePing
import org.min.android.service.NodeSetup
import org.min.android.service.NodeSetupPlace
import org.min.android.service.NodeSetupProblem
import org.min.android.service.NodeSetupState
import org.min.android.service.NodeViewModel
import org.min.android.service.pingNode
import org.min.android.ui.components.ConfirmStopDialog
import org.min.android.ui.components.MinIcons
import org.min.android.ui.components.PillButton
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.SecretOnScreen
import org.min.android.ui.components.SettingsGroup
import org.min.android.ui.components.SettingsRow
import org.min.android.ui.components.TonalButton
import org.min.android.ui.components.Trailing
import org.min.android.ui.theme.MinMotion
import org.min.android.ui.theme.MinPreviewSurface
import org.min.android.ui.theme.MinPreviews
import org.min.android.ui.theme.MinSpacing
import org.min.android.ui.theme.minColors
import org.min.android.uri.nodeExpectIdOf
import uniffi.min_ffi.NodeInstallStep

/**
 * TASK-877: puts a node on the person's own server. The login, the password
 * and the key live in [NodeLoginInput] on this screen only; leaving it, a
 * locked app and a finished installation all clear them. The installation
 * itself goes on in [org.min.android.service.NodeSetup].
 */
@Composable
fun NodeSetupScreen(nodeVm: NodeViewModel, onBack: () -> Unit, onOpenNode: (String) -> Unit) {
    val mail = rememberMailNodeChoice(MinApp.from(LocalContext.current), nodeVm)
    NodeSetupFlow(nodeVm.nodeSetup, mail::isChosen, mail::keepOn, onBack, onOpenNode)
}

/** The screen without the app behind it. */
@Composable
internal fun NodeSetupFlow(
    setup: NodeSetup,
    isMailOn: (String) -> Boolean,
    /** Keeps my mail on this node, or on none. */
    keepMailOn: (String?) -> Unit,
    onBack: () -> Unit,
    onOpenNode: (String) -> Unit,
    published: Boolean = NODE_RELEASE_PUBLISHED,
) {
    val state by setup.state.collectAsState()
    val place by setup.place.collectAsState()
    val login = remember { NodeLoginInput() }
    val russian = LocalConfiguration.current.locales[0].language == "ru"

    SecretOnScreen()
    NoAutofill()
    DisposableEffect(setup) {
        setup.entered()
        onDispose {
            setup.left()
            login.clear()
        }
    }
    // The server let us in and answered: nothing here is needed any more.
    val over = state is NodeSetupState.Ready || state is NodeSetupState.OtherAddress
    LaunchedEffect(over) { if (over) login.clear() }

    val ready = (state as? NodeSetupState.Ready)?.node
    val mailId = ready?.let { nodeExpectIdOf(it.saved) }
    var checks by remember { mutableIntStateOf(0) }
    var ping by remember { mutableStateOf<NodePing?>(null) }
    LaunchedEffect(ready?.saved, checks) {
        ping = null
        ping = ready?.let { pingNode(it.saved) }
    }

    NodeSetupPage(
        state = state,
        place = place,
        login = login,
        ping = ping,
        mailHere = mailId?.let(isMailOn),
        published = published,
        actions = NodeSetupActions(
            onBack = onBack,
            onEdit = setup::edit,
            onSubmit = { setup.submit(login.forServer(), russian) },
            onCheckAgain = setup::checkAgain,
            onAllowOld = { setup.allowOldServer(login.forServer()) },
            onConfirm = { setup.confirm(login.forServer(), russian) },
            onBackToForm = setup::backToForm,
            onStop = setup::stop,
            onAnswer = setup::answer,
            onPing = { checks++ },
            onMailHere = { on -> keepMailOn(if (on) mailId else null) },
            onFinish = {
                setup.finish()
                onBack()
            },
            onOpenNode = {
                ready?.let {
                    setup.finish()
                    onOpenNode(it.saved)
                }
            },
        ),
    )
}

/** What the person can do on [NodeSetupPage]. */
internal class NodeSetupActions(
    val onBack: () -> Unit = {},
    val onEdit: (NodeSetupPlace) -> Unit = {},
    val onSubmit: () -> Unit = {},
    val onCheckAgain: () -> Unit = {},
    val onAllowOld: () -> Unit = {},
    val onConfirm: () -> Unit = {},
    val onBackToForm: () -> Unit = {},
    val onStop: () -> Unit = {},
    val onAnswer: (Boolean) -> Unit = {},
    val onPing: () -> Unit = {},
    val onMailHere: (Boolean) -> Unit = {},
    val onFinish: () -> Unit = {},
    val onOpenNode: () -> Unit = {},
)

/** The page of each [state]. */
@Composable
internal fun NodeSetupPage(
    state: NodeSetupState,
    place: NodeSetupPlace,
    login: NodeLoginInput,
    ping: NodePing?,
    /** `null`: the node keeps no mail. */
    mailHere: Boolean?,
    actions: NodeSetupActions,
    published: Boolean = NODE_RELEASE_PUBLISHED,
) {
    // TASK-558: a password or a key typed is not thrown away in silence.
    var leaving by remember { mutableStateOf(false) }
    val back = {
        when (state) {
            is NodeSetupState.Form -> if (login.hasSecret) leaving = true else actions.onBack()
            NodeSetupState.Checking, NodeSetupState.OldServer, is NodeSetupState.ConfirmKey -> actions.onBackToForm()
            // Both go on without the screen; the node list leads back here.
            is NodeSetupState.Installing, is NodeSetupState.OtherAddress -> actions.onBack()
            is NodeSetupState.Ready -> actions.onFinish()
        }
    }
    BackHandler { back() }

    Column(modifier = Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)) {
        ScreenHeader(title = stringResource(R.string.node_setup_title), onBack = back)
        AnimatedContent(
            targetState = state,
            contentKey = { it::class },
            transitionSpec = { MinMotion.contentSwap() },
            label = "node setup",
        ) { shown ->
            Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(bottom = MinSpacing.s28)) {
                when (shown) {
                    is NodeSetupState.Form -> NodeSetupForm(shown, place, login, published, actions)
                    NodeSetupState.Checking -> CheckingPage(actions.onBackToForm)
                    NodeSetupState.OldServer -> OldServerPage(login, actions)
                    is NodeSetupState.ConfirmKey -> ConfirmKeyPage(shown, login, actions)
                    is NodeSetupState.Installing -> InstallingPage(shown, actions.onStop)
                    is NodeSetupState.OtherAddress -> OtherAddressPage(shown.hosts, place.host, actions.onAnswer)
                    is NodeSetupState.Ready -> NodeReadyPage(shown.node, ping, mailHere, actions)
                }
            }
        }
    }

    if (leaving) {
        ConfirmStopDialog(
            title = stringResource(R.string.form_discard_title),
            body = stringResource(R.string.node_setup_leave_body),
            confirmLabel = stringResource(R.string.form_discard),
            cancelLabel = stringResource(R.string.form_keep_editing),
            onConfirm = {
                leaving = false
                actions.onBack()
            },
            onDismiss = { leaving = false },
        )
    }
}

/** No autofill service is offered these fields, neither to fill nor to save them. */
@Composable
private fun NoAutofill() {
    val view = LocalView.current
    DisposableEffect(view) {
        val before = view.importantForAutofill
        view.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        onDispose { view.importantForAutofill = before }
    }
}

/** A heading with plain text under it, the shape of every question here. */
@Composable
internal fun SetupText(title: String, vararg body: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier.fillMaxWidth().padding(horizontal = MinSpacing.s28, vertical = MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        Text(
            title,
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onBackground,
            modifier = Modifier.semantics { heading() },
        )
        body.forEach { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.minColors.text2) }
    }
}

/** The buttons under a page, one per line: their labels are sentences. */
@Composable
internal fun SetupButtons(content: @Composable ColumnScope.() -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().padding(horizontal = MinSpacing.s12, vertical = MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s8),
        content = content,
    )
}

@Composable
private fun CheckingPage(onStop: () -> Unit) {
    SetupText(
        stringResource(R.string.node_setup_checking),
        stringResource(R.string.node_setup_checking_body),
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
    )
    Box(Modifier.fillMaxWidth().padding(MinSpacing.s16), contentAlignment = Alignment.Center) {
        CircularProgressIndicator()
    }
    SetupButtons { PillButton(stringResource(R.string.cancel), onStop, Modifier.fillMaxWidth()) }
}

@Composable
private fun OldServerPage(login: NodeLoginInput, actions: NodeSetupActions) {
    SetupText(
        stringResource(R.string.node_setup_old_title),
        stringResource(R.string.node_setup_old_body),
        *listOfNotNull(
            R.string.node_setup_old_reinstall,
            R.string.node_setup_old_key.takeIf { login.byKey },
            R.string.node_setup_old_password.takeIf { login.sendsPassword },
        ).map { stringResource(it) }.toTypedArray(),
    )
    SetupButtons {
        if (!login.byKey) {
            PillButton(
                stringResource(R.string.node_setup_use_key),
                {
                    login.byKey = true
                    actions.onBackToForm()
                },
                Modifier.fillMaxWidth(),
                primary = true,
            )
        }
        PillButton(stringResource(R.string.node_setup_old_go_on), actions.onAllowOld, Modifier.fillMaxWidth(), primary = login.byKey)
        PillButton(stringResource(R.string.node_setup_back_to_form), actions.onBackToForm, Modifier.fillMaxWidth())
    }
}

@Composable
private fun ConfirmKeyPage(key: NodeSetupState.ConfirmKey, login: NodeLoginInput, actions: NodeSetupActions) {
    SetupText(stringResource(R.string.node_setup_key_title), stringResource(R.string.node_setup_key_body))
    SettingsGroup {
        SelectionContainer(Modifier.padding(MinSpacing.s16)) {
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s4)) {
                Text(key.fingerprint, style = MaterialTheme.typography.bodyLarge, color = MaterialTheme.colorScheme.onSurface)
                Text(key.algorithm, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.minColors.text2)
            }
        }
    }
    Column(
        Modifier.padding(horizontal = MinSpacing.s28, vertical = MinSpacing.s16),
        verticalArrangement = Arrangement.spacedBy(MinSpacing.s12),
    ) {
        val notes = buildList {
            add(R.string.node_setup_key_unknown)
            add(if (login.byKey) R.string.node_setup_key_advice_key else R.string.node_setup_key_advice_password)
            if (!key.postQuantum && login.sendsPassword) add(R.string.node_setup_old_password)
        }
        notes.forEach {
            Text(stringResource(it), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.minColors.text2)
        }
    }
    SetupButtons {
        PillButton(stringResource(R.string.node_setup_install), actions.onConfirm, Modifier.fillMaxWidth(), primary = true)
        PillButton(stringResource(R.string.node_setup_back_to_form), actions.onBackToForm, Modifier.fillMaxWidth())
    }
}

private fun stepText(step: NodeInstallStep): Int = when (step) {
    NodeInstallStep.CONNECT -> R.string.node_setup_step_connect
    NodeInstallStep.LOGIN -> R.string.node_setup_step_login
    NodeInstallStep.PREPARE -> R.string.node_setup_step_prepare
    NodeInstallStep.DOWNLOAD -> R.string.node_setup_step_download
    NodeInstallStep.VERIFY -> R.string.node_setup_step_verify
    NodeInstallStep.START -> R.string.node_setup_step_start
    NodeInstallStep.FIREWALL -> R.string.node_setup_step_firewall
}

@Composable
private fun InstallingPage(state: NodeSetupState.Installing, onStop: () -> Unit) {
    SetupText(stringResource(R.string.node_setup_installing), stringResource(R.string.node_setup_installing_body))
    SettingsGroup {
        Column(Modifier.padding(vertical = MinSpacing.s8)) {
            NodeInstallStep.entries.forEach { step -> StepRow(step, state.step) }
        }
    }
    SetupButtons {
        PillButton(
            stringResource(if (state.stopping) R.string.node_setup_stopping else R.string.node_setup_stop),
            onStop,
            Modifier.fillMaxWidth(),
            enabled = !state.stopping,
        )
    }
}

/** One step: done, going on or still to come; said in words to TalkBack. */
@Composable
private fun StepRow(step: NodeInstallStep, current: NodeInstallStep) {
    val here = step == current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = MinSpacing.s16, vertical = MinSpacing.s12)
            .semantics(mergeDescendants = true) { if (here) liveRegion = LiveRegionMode.Polite },
        horizontalArrangement = Arrangement.spacedBy(MinSpacing.s16),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(StepMark), contentAlignment = Alignment.Center) {
            when {
                step < current -> Icon(
                    MinIcons.Check1,
                    stringResource(R.string.node_setup_step_done),
                    tint = MaterialTheme.minColors.okInk,
                    modifier = Modifier.size(StepMark),
                )
                here -> CircularProgressIndicator(Modifier.size(StepSpinner), strokeWidth = StepStroke)
            }
        }
        Text(
            stringResource(stepText(step)),
            style = if (here) MaterialTheme.typography.titleMedium else MaterialTheme.typography.bodyLarge,
            color = if (step <= current) MaterialTheme.colorScheme.onSurface else MaterialTheme.minColors.text2,
        )
    }
}

private val StepMark = 20.dp
private val StepSpinner = 16.dp
private val StepStroke = 2.dp

@Composable
private fun OtherAddressPage(hosts: List<String>, typed: String, onAnswer: (Boolean) -> Unit) {
    SetupText(
        stringResource(R.string.node_setup_other_title),
        stringResource(R.string.node_setup_other_body, typed.trim()),
    )
    SettingsGroup {
        SelectionContainer(Modifier.padding(MinSpacing.s16)) {
            Column(verticalArrangement = Arrangement.spacedBy(MinSpacing.s4)) {
                hosts.forEach {
                    Text(it, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
    }
    Text(
        stringResource(R.string.node_setup_other_advice),
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.minColors.text2,
        modifier = Modifier.padding(horizontal = MinSpacing.s28, vertical = MinSpacing.s16),
    )
    SetupButtons {
        PillButton(stringResource(R.string.node_setup_other_no), { onAnswer(false) }, Modifier.fillMaxWidth(), primary = true)
        PillButton(stringResource(R.string.node_setup_other_yes), { onAnswer(true) }, Modifier.fillMaxWidth())
    }
}

/** The way to [NodeSetupScreen] in "Add node", under the link and the QR code. */
@Composable
internal fun OwnServerEntry(onClick: () -> Unit, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(MinSpacing.s8)) {
        Text(
            stringResource(R.string.node_setup_entry_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.minColors.text2,
        )
        TonalButton(stringResource(R.string.node_setup_entry), onClick, wide = true, icon = MinIcons.Globe)
    }
}

/** In the node list: an installation that goes on, waits for an answer or has ended unseen. */
@Composable
internal fun NodeSetupRow(state: NodeSetupState, onOpen: () -> Unit) {
    val text = when (state) {
        is NodeSetupState.Installing -> stepText(state.step)
        is NodeSetupState.OtherAddress -> R.string.node_setup_row_question
        is NodeSetupState.Ready -> R.string.node_setup_row_ready
        is NodeSetupState.Form -> if (state.problem != null) R.string.node_setup_row_failed else null
        else -> null
    } ?: return
    SettingsRow(
        title = stringResource(R.string.node_setup_title),
        subtitle = stringResource(text),
        icon = MinIcons.Globe,
        trailing = Trailing.Chevron,
        onClick = onOpen,
    )
}

private val PREVIEW_PLACE = NodeSetupPlace(host = "203.0.113.7")

@Composable
private fun PreviewPage(state: NodeSetupState, login: NodeLoginInput = NodeLoginInput(), published: Boolean = true) {
    MinPreviewSurface {
        NodeSetupPage(state, PREVIEW_PLACE, login, NodePing.Answered(48), true, NodeSetupActions(), published)
    }
}

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 1000, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 1000, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1400, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupFormPreview() = PreviewPage(NodeSetupState.Form(), published = false)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 1200, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 1200, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1700, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupFailedPreview() = PreviewPage(
    NodeSetupState.Form(NodeSetupProblem.PASSWORD_LOGIN_OFF),
    remember { NodeLoginInput().apply { user = "anna"; password = "correct horse" } },
)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 1400, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 1400, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1900, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupKeyFormPreview() = PreviewPage(
    NodeSetupState.Form(stopped = NodeSetupState.Stopped.MAY_FINISH),
    remember { NodeLoginInput().apply { byKey = true; key = "k".repeat(300); more = true } },
)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1200, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupConfirmKeyPreview() =
    PreviewPage(NodeSetupState.ConfirmKey("SHA256:uNiVztksCsDhcc0u9e8BgrJXVGDgH1ob0d9ynnShDkM", "ssh-ed25519", true))

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1000, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupOldServerPreview() = PreviewPage(NodeSetupState.OldServer)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 640, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupCheckingPreview() = PreviewPage(NodeSetupState.Checking)

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 800, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 1000, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupInstallingPreview() = PreviewPage(NodeSetupState.Installing(NodeInstallStep.DOWNLOAD))

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, heightDp = 640, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, heightDp = 640, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Preview(name = "ru-light-font1.3", widthDp = 360, heightDp = 800, locale = "ru", fontScale = 1.3f, uiMode = Configuration.UI_MODE_NIGHT_NO)
@Composable
private fun NodeSetupOtherAddressPreview() = PreviewPage(NodeSetupState.OtherAddress(listOf("node.example.org")))

@MinPreviews
@Preview(name = "ru-light", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_NO)
@Preview(name = "ru-dark", widthDp = 360, locale = "ru", uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
private fun NodeSetupEntriesPreview() {
    MinPreviewSurface {
        Column {
            OwnServerEntry({}, Modifier.padding(MinSpacing.s16))
            listOf(
                NodeSetupState.Installing(NodeInstallStep.DOWNLOAD),
                NodeSetupState.OtherAddress(listOf("node.example.org")),
                NodeSetupState.Form(NodeSetupProblem.UNREACHABLE),
            ).forEach { SettingsGroup { NodeSetupRow(it) {} } }
        }
    }
}
