package org.min.android.ui.verify

import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import org.min.android.SafetyNumber
import org.min.android.service.NodeViewModel
import org.min.android.ui.components.QrImage
import org.min.android.ui.components.ScreenHeader
import org.min.android.ui.components.Toggle
import org.min.android.ui.theme.minColors

/**
 * MSGR-VERIFY: экран сверки безопасности с контактом.
 *
 * Показывает safety-number (детерминирован из пары dest-hash, симметричен —
 * у собеседника тот же) и собственный contact-QR. Сценарии (advisor):
 *  - **Личная встреча:** собеседник сканирует QR → авто-verified (UX-C
 *    scan-флоу, slice 2c) — повторная ручная сверка номера не нужна.
 *  - **Untrusted-канал** (текст/на слух): сверить число голосом/глазами,
 *    совпало ⇒ нет MITM ⇒ вручную «Отметить проверенным».
 *
 * Крипто здоровó и без этого (announce enforce-ит dest-hash↔pubkey); экран
 * закрывает доверенность канала доставки dest-hash + human-сравниваемость.
 */
@Composable
fun VerifyScreen(
    peerHashHex: String,
    peerName: String,
    onBack: () -> Unit,
    nodeVm: NodeViewModel,
) {
    val vm: VerifyViewModel = viewModel()
    val state by vm.state.collectAsState()
    var verified by rememberSaveable {
        mutableStateOf(nodeVm.isContactVerified(peerHashHex))
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        ScreenHeader(
            title = "Сверка безопасности",
            subtitle = peerName,
            onBack = onBack,
        )
        when (val s = state) {
            is VerifyUi.Loading -> Centered("Загрузка identity…")
            is VerifyUi.Error -> Centered("Ошибка: ${s.message}")
            is VerifyUi.Ready -> {
                val number = rememberSafetyNumber(s.ownDestHashHex, peerHashHex)
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                ) {
                    Text(
                        "Сверьте это число с собеседником по доверенному каналу " +
                            "(личная встреча или звонок). Совпало — сквозное " +
                            "шифрование подтверждено, подмены ключа нет.",
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(16.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surface,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            number ?: "— некорректный hash —",
                            color = MaterialTheme.colorScheme.onSurface,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 20.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 18.dp, horizontal = 12.dp),
                        )
                    }
                    Spacer(Modifier.height(20.dp))
                    Text(
                        "Ваш QR — пусть собеседник отсканирует при личной " +
                            "встрече (это подтвердит контакт автоматически):",
                        color = MaterialTheme.minColors.text2,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Spacer(Modifier.height(12.dp))
                    Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        QrImage(
                            content = "min://contact?hash=${s.ownDestHashHex}" +
                                "&name=${Uri.encode(s.ownName)}",
                            modifier = Modifier.size(220.dp),
                        )
                    }
                    Spacer(Modifier.height(20.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "Отметить проверенным",
                                color = MaterialTheme.colorScheme.onSurface,
                                style = MaterialTheme.typography.bodyLarge,
                            )
                            Text(
                                "После успешной сверки числа вручную",
                                color = MaterialTheme.minColors.text2,
                                style = MaterialTheme.typography.labelMedium,
                            )
                        }
                        Toggle(
                            on = verified,
                            onChange = {
                                verified = it
                                nodeVm.setContactVerified(peerHashHex, it)
                            },
                        )
                    }
                }
            }
        }
    }
}

/** Деривация номера безопасна к некорректному hash (UI не должен падать). */
@Composable
private fun rememberSafetyNumber(ownHashHex: String, peerHashHex: String): String? =
    androidx.compose.runtime.remember(ownHashHex, peerHashHex) {
        runCatching { SafetyNumber.compute(ownHashHex, peerHashHex) }.getOrNull()
    }

@Composable
private fun Centered(text: String) {
    Box(
        modifier = Modifier.fillMaxSize(),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = MaterialTheme.minColors.text2)
    }
}
