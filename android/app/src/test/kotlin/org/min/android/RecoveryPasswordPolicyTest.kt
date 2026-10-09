// SPDX-License-Identifier: Apache-2.0
package org.min.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** IDEXPORT #1 — recovery password policy (≥8 chars + ≥2 classes). */
class RecoveryPasswordPolicyTest {

    @Test
    fun too_short_rejected_even_if_diverse() {
        assertFalse(RecoveryPasswordPolicy.isValid("aB3!"))
        assertFalse(RecoveryPasswordPolicy.isValid("aB3!aB1")) // 7 < 8
    }

    @Test
    fun long_but_single_class_rejected() {
        assertFalse(RecoveryPasswordPolicy.isValid("aaaaaaaaaaaa"))
        assertFalse(RecoveryPasswordPolicy.isValid("123456789012"))
    }

    @Test
    fun eight_plus_two_classes_accepted() {
        assertTrue(RecoveryPasswordPolicy.isValid("passw0rd")) // lower+digit, 8
        assertTrue(RecoveryPasswordPolicy.isValid("Hunter22"))
        assertTrue(RecoveryPasswordPolicy.isValid("correct horse")) // lower+space(other)
        assertTrue(RecoveryPasswordPolicy.isValid("AAAAAAAA1"))
    }

    @Test
    fun empty_rejected() {
        assertFalse(RecoveryPasswordPolicy.isValid(""))
    }
}
