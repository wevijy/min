// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.components

import android.app.UiModeManager
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.view.accessibility.AccessibilityManager
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import org.min.android.BuildConfig

/**
 * TASK-644: why the system makes the glass solid. Android names no "reduce
 * transparency" setting; the contrast level (API 34) and high-contrast text
 * (API 36; «Outline text» on a Pixel) stand in for it.
 */
enum class GlassSolidReason { CONTRAST, OUTLINE_TEXT }

/**
 * TASK-644, maintainer decision 2026-12-18 (named to the user): the contrast level
 * that makes the glass solid — the system's «High» (`UiModeManager.contrast`
 * 1.0). «Medium» (0.5) keeps the glass: a Pixel 6a reported 0.50 with no
 * contrast setting its owner could find.
 */
internal const val GLASS_SOLID_CONTRAST = 1f

/** The reason for [contrast] (null below API 34) and [outlineText] (null below API 36); contrast first. */
internal fun glassSolidReason(contrast: Float?, outlineText: Boolean?): GlassSolidReason? = when {
    (contrast ?: 0f) >= GLASS_SOLID_CONTRAST -> GlassSolidReason.CONTRAST
    outlineText == true -> GlassSolidReason.OUTLINE_TEXT
    else -> null
}

/** The system's contrast level, or null below API 34. */
internal fun systemContrast(context: Context): Float? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        context.getSystemService(UiModeManager::class.java)?.contrast ?: 0f
    } else {
        null
    }

/** Whether high-contrast («outline») text is on, or null below API 36. */
internal fun systemOutlineText(context: Context): Boolean? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.BAKLAVA) {
        context.getSystemService(AccessibilityManager::class.java)?.isHighContrastTextEnabled == true
    } else {
        null
    }

/** What draws on a blurred panel; see [glassLayers]. */
internal enum class GlassLayer { BLUR, TINT, LENS, SPECULAR }

/**
 * The layers of a blurred panel. The probe ([GlassProbe]) keeps the blur and
 * the tint and drops the two runtime shaders, so a phone can tell "the shaders
 * break the glass on this GPU" from "no blur at all".
 */
internal fun glassLayers(probe: Boolean): Set<GlassLayer> =
    if (probe) setOf(GlassLayer.BLUR, GlassLayer.TINT) else GlassLayer.entries.toSet()

/**
 * TASK-644, debug builds only: the switch «glass without lens and highlight»
 * on the About screen. Off by default, kept in prefs; a release build never
 * reads it. A snapshot state, so the bars recompose when it flips.
 */
object GlassProbe {
    const val KEY = "glass_probe_plain"

    /** The stored value, read once per process; a plain field, so reading it in composition writes no state. */
    @Volatile
    private var stored: Boolean? = null

    /** A flip made in this process; the snapshot state the bars recompose on. */
    private var flipped by mutableStateOf<Boolean?>(null)

    /** Whether the probe is on; [prefs] is read once per process. */
    fun isOn(prefs: SharedPreferences?): Boolean {
        if (!BuildConfig.DEBUG) return false
        if (stored == null && prefs != null) stored = prefs.getBoolean(KEY, false)
        return current
    }

    /** The probe as last read, without touching prefs (the panel's path). */
    internal val current: Boolean get() = BuildConfig.DEBUG && (flipped ?: stored ?: false)

    fun set(prefs: SharedPreferences, on: Boolean) {
        if (!BuildConfig.DEBUG) return
        prefs.edit().putBoolean(KEY, on).apply()
        flipped = on
    }

    /** Tests: forget the process-wide state. */
    internal fun reset() {
        stored = null
        flipped = null
    }
}

/** The facts of one `glass:` line. */
internal data class GlassFacts(
    val sdk: Int,
    val effects: Boolean,
    val contrast: Float?,
    val outlineText: Boolean?,
    val lensRefused: Boolean,
    val specularRefused: Boolean,
    val probe: Boolean,
    val device: String,
    val soc: String?,
)

/**
 * TASK-644: what the glass of this phone does and why, for the bug report.
 * The two shader refusals are caught where the panel builds its effects
 * ([glassPanel]); a failure on the RenderThread is not seen here, which is
 * what [GlassProbe] is for.
 */
object GlassDiagnostics {
    private val lensRefused = AtomicBoolean(false)
    private val specularRefused = AtomicBoolean(false)

    internal fun noteLensRefused() = lensRefused.set(true)

    internal fun noteSpecularRefused() = specularRefused.set(true)

    internal fun facts(context: Context): GlassFacts = GlassFacts(
        sdk = Build.VERSION.SDK_INT,
        effects = glassEffectsSupported(),
        contrast = systemContrast(context),
        outlineText = systemOutlineText(context),
        lensRefused = lensRefused.get(),
        specularRefused = specularRefused.get(),
        probe = GlassProbe.current,
        device = "${Build.MANUFACTURER} ${Build.MODEL}",
        soc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) "${Build.SOC_MANUFACTURER} ${Build.SOC_MODEL}" else null,
    )

    /** The line for the report header, read now. */
    fun line(context: Context): String = format(facts(context))

    /**
     * `glass: sdk 36 effects true solid no contrast 0.00 outline-text false
     * lens-refused false specular-refused false probe false device Google
     * Pixel 6a soc Google GS101`; `-` for a value the release does not have.
     */
    internal fun format(f: GlassFacts): String = buildString {
        append("glass: sdk ").append(f.sdk)
        append(" effects ").append(f.effects)
        append(" solid ").append(glassSolidReason(f.contrast, f.outlineText)?.name?.lowercase(Locale.ROOT)?.replace('_', '-') ?: "no")
        append(" contrast ").append(f.contrast?.let { String.format(Locale.ROOT, "%.2f", it) } ?: "-")
        append(" outline-text ").append(f.outlineText ?: "-")
        append(" lens-refused ").append(f.lensRefused)
        append(" specular-refused ").append(f.specularRefused)
        append(" probe ").append(f.probe)
        append(" device ").append(f.device)
        append(" soc ").append(f.soc ?: "-")
    }
}
