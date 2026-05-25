package org.min.android.ui.onboarding

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.res.stringResource
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.R
import org.min.android.ui.components.MinLogo
import org.min.android.ui.components.PillButton
import org.min.android.ui.theme.minColors

/**
 * Онбординг 3 шага (Min.html Onboard, Variant A):
 *  0 — лого/тег/питч + поле имени → создание identity (genKeys);
 *  1 — NodesArt + «Готово»;
 *  2 — FakeQr + Сканировать/Пропустить → onComplete.
 *
 * Отклонение от Min.html-мока: добавлено поле имени на шаге 0 — `identityCreate`
 * требует имя (мок его не собирал; «Алексей» в Identity-моке подразумевал
 * источник). Альтернатива (auto-generate) отклонена: имя — seed аватара/UX.
 */
@Composable
fun OnboardingScreen(
    onComplete: () -> Unit,
    vm: OnboardingViewModel = viewModel(),
) {
    val ui by vm.state.collectAsState()
    var step by rememberSaveable { mutableIntStateOf(0) }
    var name by rememberSaveable { mutableStateOf("") }
    // SEC-17 UI: opt-in toggle для 24-слов backup-фразы.
    var highSecurity by rememberSaveable { mutableStateOf(false) }

    // M4: свежесозданная identity (есть мнемоника) → обязательный backup-step
    // (step 1) ДО экрана «готово». Повторный вход (мнемоники нет) → сразу step 2.
    LaunchedEffect(ui.done) { if (ui.done) step = if (ui.mnemonic != null) 1 else 2 }
    val clipboard = LocalClipboardManager.current

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 32.dp),
            contentAlignment = Alignment.Center,
        ) {
            when (step) {
                0 -> Step0(
                    name = name,
                    onName = { name = it },
                    highSecurity = highSecurity,
                    onHighSecurity = { highSecurity = it },
                )
                1 -> StepBackup(phrase = ui.mnemonic.orEmpty())
                2 -> Step1()
                else -> Step2()
            }
        }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 24.dp, end = 24.dp, bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            when (step) {
                0 -> {
                    if (ui.creating) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(20.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = stringResource(R.string.onb_gen_keys),
                                color = MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    } else {
                        PillButton(
                            text = stringResource(R.string.onb_start),
                            onClick = { vm.complete(name.trim(), highSecurity) },
                            modifier = Modifier.fillMaxWidth(),
                            primary = true,
                            enabled = name.isNotBlank(),
                        )
                    }
                    ui.error?.let {
                        Text(
                            it,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
                1 -> {
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(ui.mnemonic.orEmpty()))
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            stringResource(R.string.id_copy),
                            color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                    PillButton(
                        text = stringResource(R.string.onb_backup_saved),
                        onClick = { step = 2 },
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                    )
                }
                2 -> PillButton(
                    text = stringResource(R.string.onb_next),
                    onClick = { step = 3 },
                    modifier = Modifier.fillMaxWidth(),
                    primary = true,
                )
                else -> {
                    PillButton(
                        text = stringResource(R.string.onb_scan_qr),
                        onClick = onComplete,
                        modifier = Modifier.fillMaxWidth(),
                        primary = true,
                    )
                    TextButton(
                        onClick = onComplete,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            stringResource(R.string.onb_skip),
                            color = MaterialTheme.minColors.text2,
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun Step0(
    name: String,
    onName: (String) -> Unit,
    highSecurity: Boolean,
    onHighSecurity: (Boolean) -> Unit,
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MinLogo(size = 80.dp)
        Spacer(Modifier.height(28.dp))
        Text(
            text = stringResource(R.string.onb_tag),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.displaySmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(16.dp))
        Text(
            text = stringResource(R.string.onb_pitch),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(24.dp))
        OutlinedTextField(
            value = name,
            onValueChange = onName,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text(stringResource(R.string.onb_name_label)) },
            placeholder = { Text(stringResource(R.string.onb_name_hint)) },
        )
        Spacer(Modifier.height(16.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = stringResource(R.string.onb_hs_label),
                    color = MaterialTheme.colorScheme.onBackground,
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = stringResource(R.string.onb_hs_hint),
                    color = MaterialTheme.minColors.text2,
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            androidx.compose.material3.Switch(
                checked = highSecurity,
                onCheckedChange = onHighSecurity,
            )
        }
    }
}

/** M4 / SEC-17 UI: показ backup-фразы (12 либо 24 слов) после создания. */
@Composable
private fun StepBackup(phrase: String) {
    val words = phrase.split(" ").filter { it.isNotBlank() }
    val half = (words.size + 1) / 2
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.onb_backup_title),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = stringResource(R.string.onb_backup_hint),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(18.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surface)
                .padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            listOf(words.take(half), words.drop(half)).forEachIndexed { col, group ->
                Column(modifier = Modifier.weight(1f)) {
                    group.forEachIndexed { i, w ->
                        Text(
                            text = "${col * half + i + 1}. $w",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace,
                            // SEC-17 UI: 24 слов = чуть меньший size чтобы влезло без скролла.
                            style = if (words.size > 12) MaterialTheme.typography.bodyMedium
                                    else MaterialTheme.typography.bodyLarge,
                            modifier = Modifier.padding(vertical = 3.dp),
                        )
                    }
                }
            }
        }
        Spacer(Modifier.height(14.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("⚠️", style = MaterialTheme.typography.bodySmall)
            Text(
                stringResource(R.string.id_backup_warn),
                color = MaterialTheme.minColors.text2,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}

@Composable
private fun Step1() {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        NodesArt()
        Spacer(Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.onb_identity_ready),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.headlineSmall,
        )
        Spacer(Modifier.height(12.dp))
        Text(
            text = stringResource(R.string.onb_identity_body),
            color = MaterialTheme.minColors.text2,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun Step2() {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(
            text = stringResource(R.string.onb_add_contact),
            color = MaterialTheme.colorScheme.onBackground,
            style = MaterialTheme.typography.bodyMedium,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(24.dp))
        FakeQr()
    }
}
