// SPDX-License-Identifier: LicenseRef-PADAM-1.1
package com.codeofdigitaleternity.padam

import java.net.URI

/**
 * Чистая JVM-политика валидации локальных и внешних URI для PADAM Android.
 * Без зависимостей на Android Framework, чтобы покрываться быстрыми JVM unit-тестами.
 */
object StudioSecurityPolicy {

    @JvmStatic
    fun isTrustedLocalStudioUrl(rawUrl: String?, expectedPort: Int): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "http" && scheme != "https") return false
        if (!uri.userInfo.isNullOrEmpty()) return false
        val host = uri.host?.lowercase() ?: return false
        if (host != "127.0.0.1" && host != "localhost") return false
        return expectedPort <= 0 || uri.port == expectedPort
    }

    @JvmStatic
    fun isSafeExternalUrl(rawUrl: String?): Boolean {
        if (rawUrl.isNullOrBlank()) return false
        val uri = runCatching { URI(rawUrl.trim()) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "https") return false
        return !uri.host.isNullOrBlank()
    }

    @JvmStatic
    fun isTrustedLanPairUri(rawUri: String?): Boolean {
        if (rawUri.isNullOrBlank()) return false
        val uri = runCatching { URI(rawUri.trim()) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "padam" && scheme != "padam-sync") return false
        if (!uri.userInfo.isNullOrEmpty()) return false
        return !uri.host.isNullOrBlank() || !uri.rawQuery.isNullOrBlank()
    }
}
