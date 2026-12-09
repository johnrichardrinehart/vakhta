package dev.johnrinehart.vakhta

import android.content.Context
import dev.johnrinehart.vakhta.core.KnockProfile
import dev.johnrinehart.vakhta.core.TabnetUrls

class ProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun loadProfiles(): MutableMap<String, KnockProfile> =
        KnockProfile.deserializeMap(prefs.getString(KEY_PROFILES, null))

    fun saveProfiles(profiles: Map<String, KnockProfile>) {
        prefs.edit().putString(KEY_PROFILES, KnockProfile.serializeMap(profiles)).apply()
    }

    fun getLastProfile(): String = prefs.getString(KEY_LAST_PROFILE, "").orEmpty()

    fun setLastProfile(name: String?) {
        val editor = prefs.edit()
        if (name.isNullOrBlank()) {
            editor.remove(KEY_LAST_PROFILE)
        } else {
            editor.putString(KEY_LAST_PROFILE, name)
        }
        editor.apply()
    }

    fun getServerUrl(): String =
        prefs.getString(KEY_SERVER_URL, TabnetUrls.DEFAULT_SERVER_URL)?.takeIf { it.isNotBlank() }
            ?: TabnetUrls.DEFAULT_SERVER_URL

    fun setServerUrl(url: String) {
        prefs.edit().putString(KEY_SERVER_URL, url.trim()).apply()
    }

    fun getFontSizeSp(): Float =
        prefs.getFloat(KEY_FONT_SIZE_SP, DEFAULT_FONT_SIZE_SP).coerceIn(8f, 24f)

    fun setFontSizeSp(sp: Float) {
        prefs.edit().putFloat(KEY_FONT_SIZE_SP, sp.coerceIn(8f, 24f)).apply()
    }

    fun isExtraKeysStacked(): Boolean = prefs.getBoolean(KEY_EXTRA_KEYS_STACKED, false)

    fun setExtraKeysStacked(stacked: Boolean) {
        prefs.edit().putBoolean(KEY_EXTRA_KEYS_STACKED, stacked).apply()
    }

    companion object {
        private const val PREFS_NAME = "vakhta_tabnet"
        private const val KEY_PROFILES = "vakhta.tabnet.profiles.v1"
        private const val KEY_LAST_PROFILE = "vakhta.tabnet.lastProfile.v1"
        private const val KEY_SERVER_URL = "vakhta.tabnet.serverUrl.v1"
        private const val KEY_FONT_SIZE_SP = "vakhta.tabnet.fontSizeSp.v1"
        private const val KEY_EXTRA_KEYS_STACKED = "vakhta.tabnet.extraKeysStacked.v1"
        const val DEFAULT_FONT_SIZE_SP = 12.5f
    }
}
