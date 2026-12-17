package dev.johnrinehart.vakhta

import android.app.Application

class VakhtaApp : Application() {
    lateinit var profileStore: ProfileStore
        private set

    lateinit var controller: SessionController
        private set

    override fun onCreate() {
        super.onCreate()
        profileStore = ProfileStore(this)
        controller = SessionController(this, profileStore)
    }
}
