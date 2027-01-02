// SPDX-License-Identifier: LicenseRef-PADAM-1.3
package com.codeofdigitaleternity.padam

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StudioSecurityPolicyTest {

    @Test
    fun acceptsLocalLoopbackWithExpectedPort() {
        assertTrue(StudioSecurityPolicy.isTrustedLocalStudioUrl("http://127.0.0.1:8765/", 8765))
        assertTrue(StudioSecurityPolicy.isTrustedLocalStudioUrl("https://localhost:8765/studio", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("http://127.0.0.1:1234", 0))
    }

    @Test
    fun rejectsSpoofedOrExternalStudioUrls() {
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("http://127.0.0.1@evil.com:8765/", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("http://127.0.0.1:9999/", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("http://192.168.1.10:8765/", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("file:///etc/passwd", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl("javascript:alert(1)", 8765))
        assertFalse(StudioSecurityPolicy.isTrustedLocalStudioUrl(null, 8765))
    }

    @Test
    fun externalUrlRequiresHttpsAndHost() {
        assertTrue(StudioSecurityPolicy.isSafeExternalUrl("https://codeofdigitaleternity.com/padam"))
        assertFalse(StudioSecurityPolicy.isSafeExternalUrl("http://example.com"))
        assertFalse(StudioSecurityPolicy.isSafeExternalUrl("intent://scan/#Intent"))
        assertFalse(StudioSecurityPolicy.isSafeExternalUrl("javascript:void(0)"))
        assertFalse(StudioSecurityPolicy.isSafeExternalUrl("https:///missing-host"))
    }

    @Test
    fun lanPairUriRequiresPadamSchemeAndNoUserInfo() {
        assertTrue(StudioSecurityPolicy.isTrustedLanPairUri("padam://pair?host=192.168.0.5&port=8765"))
        assertTrue(StudioSecurityPolicy.isTrustedLanPairUri("padam-sync://connect?token=abc"))
        assertFalse(StudioSecurityPolicy.isTrustedLanPairUri("http://192.168.0.5:8765/pair"))
        assertFalse(StudioSecurityPolicy.isTrustedLanPairUri("padam://user@pair?host=192.168.0.5"))
        assertFalse(StudioSecurityPolicy.isTrustedLanPairUri("padam://"))
    }
}
