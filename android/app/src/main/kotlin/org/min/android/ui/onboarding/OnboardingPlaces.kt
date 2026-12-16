// SPDX-License-Identifier: Apache-2.0
package org.min.android.ui.onboarding

import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag

/**
 * TASK-690: the screens of the onboarding after the redesign — the frames of
 * the agreed design page (`target/design-review/onboarding-v1`), with the
 * decisions of 2026-12-12/13 on top: the phrase stays in onboarding,
 * after "Connection nearby".
 */
enum class OnboardingPart {
    /** 1.x — acquaintance and name. */
    NAME,

    /** TASK-804: before the file manager — what the backup file is, where it lives, what opens it. */
    RESTORE,

    /** 2.x — "Min links phones directly": the permissions and "you help the network". */
    CONNECT,

    /** The recovery phrase, hidden until "Show". */
    PHRASE,

    /** Three words of the phrase asked back (TASK-561, unchanged). */
    CHECK,

    /** 3.x — the empty Chats a new account lands on. */
    CHATS_EMPTY,
}

/**
 * TASK-690 AC#2: every element of the onboarding, and the screen it now
 * lives on. A screen marks each with [onboardingTag]; the test
 * `every_onboarding_element_has_a_place` checks each element the app had
 * before the redesign against this list and against the file that draws it.
 */
enum class OnboardingElement(val part: OnboardingPart) {
    LOGO(OnboardingPart.NAME),
    TAGLINE(OnboardingPart.NAME),
    PITCH(OnboardingPart.NAME),
    NAME_FIELD(OnboardingPart.NAME),
    NAME_HINT(OnboardingPart.NAME),
    NAME_REQUIRED(OnboardingPart.NAME),
    NAME_FIXED(OnboardingPart.NAME),

    /** TASK-731: why the core refuses the typed name, before «Create». */
    NAME_REFUSED(OnboardingPart.NAME),
    START(OnboardingPart.NAME),
    HAVE_ACCOUNT(OnboardingPart.NAME),
    BUSY(OnboardingPart.NAME),
    CREATE_ERROR(OnboardingPart.NAME),
    RESTORE_NOTE(OnboardingPart.NAME),

    /** TASK-804: the restore explainer — its title, the three facts, "Choose the file". */
    RESTORE_TITLE(OnboardingPart.RESTORE),
    RESTORE_FACTS(OnboardingPart.RESTORE),
    RESTORE_PICK(OnboardingPart.RESTORE),

    /** "N of 3" in the bar over steps 2 and 3, with Back. */
    STEP_COUNTER(OnboardingPart.CONNECT),
    CONNECT_ART(OnboardingPart.CONNECT),
    CONNECT_TITLE(OnboardingPart.CONNECT),
    CONNECT_BODY(OnboardingPart.CONNECT),
    CONNECT_PERMISSIONS(OnboardingPart.CONNECT),

    CONNECT_GO(OnboardingPart.CONNECT),
    CONNECT_LIMITS(OnboardingPart.CONNECT),

    PHRASE_TITLE(OnboardingPart.PHRASE),
    PHRASE_HINT(OnboardingPart.PHRASE),
    PHRASE_WORDS(OnboardingPart.PHRASE),
    PHRASE_SHOW(OnboardingPart.PHRASE),
    PHRASE_COPY(OnboardingPart.PHRASE),
    PHRASE_WARNING(OnboardingPart.PHRASE),
    PHRASE_SAVED(OnboardingPart.PHRASE),

    CHECK_FIELDS(OnboardingPart.CHECK),
    CHECK_OK(OnboardingPart.CHECK),
    CHECK_LATER(OnboardingPart.CHECK),

    CHATS_EMPTY_STATE(OnboardingPart.CHATS_EMPTY),
    CHATS_NEAR_LINE(OnboardingPart.CHATS_EMPTY),
}

/** Marks a node as the place of [element] (a test tag, so a test finds it too). */
fun Modifier.onboardingTag(element: OnboardingElement): Modifier = testTag("onboarding:${element.name}")
