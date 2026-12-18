package com.clipsync.core

import com.clipsync.core.ClipPolicy.Decision
import com.clipsync.core.ClipPolicy.Input
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipPolicyTest {
    private val ok = Input(
        featureEnabled = true, paused = false, paired = true, incognito = false,
        passwordField = false, sensitiveClip = false, isText = true, text = "hello",
    )

    @Test fun sendsAnOrdinaryCopy() = assertEquals(Decision.SEND, ClipPolicy.decide(ok))

    @Test fun offByDefaultSettingBlocksEverything() =
        assertEquals(Decision.FEATURE_OFF, ClipPolicy.decide(ok.copy(featureEnabled = false)))

    @Test fun neverSendsFromPasswordFields() =
        assertEquals(Decision.PASSWORD_FIELD, ClipPolicy.decide(ok.copy(passwordField = true)))

    @Test fun neverSendsInIncognito() =
        assertEquals(Decision.INCOGNITO, ClipPolicy.decide(ok.copy(incognito = true)))

    @Test fun neverSendsSensitiveClips() =
        assertEquals(Decision.SENSITIVE_CLIP, ClipPolicy.decide(ok.copy(sensitiveClip = true)))

    @Test fun privacyRulesWinEvenWhenEverythingElseIsFine() {
        // a password manager copy inside a password field in incognito: still blocked, whatever the order of checks
        val worst = ok.copy(passwordField = true, incognito = true, sensitiveClip = true)
        assertTrue(ClipPolicy.decide(worst) != Decision.SEND)
    }

    @Test fun neverBouncesAClipThatCameFromTheMac() =
        assertEquals(Decision.RECEIVED_FROM_MAC, ClipPolicy.decide(ok.copy(receivedFromMac = true)))

    @Test fun respectsPauseAndPairing() {
        assertEquals(Decision.PAUSED, ClipPolicy.decide(ok.copy(paused = true)))
        assertEquals(Decision.NOT_PAIRED, ClipPolicy.decide(ok.copy(paired = false)))
    }

    @Test fun ignoresNonTextAndEmpty() {
        assertEquals(Decision.NOT_TEXT, ClipPolicy.decide(ok.copy(isText = false)))
        assertEquals(Decision.EMPTY, ClipPolicy.decide(ok.copy(text = "")))
        assertEquals(Decision.EMPTY, ClipPolicy.decide(ok.copy(text = null)))
    }

    @Test fun dedupesDoubleCallbacksButNotLaterCopies() {
        var t = 0L
        val d = ClipPolicy.Deduper(windowMs = 2_000) { t }
        assertFalse(d.isDuplicate("a"))
        t += 100
        assertTrue(d.isDuplicate("a"))
        t += 100
        assertFalse(d.isDuplicate("b"))
        t += 5_000
        assertFalse(d.isDuplicate("b")) // copied again later on purpose
    }
}
