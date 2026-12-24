package com.clipsync.core

/** The running same-network client, if any, so that code that sends a clip can also hand it to the Macs on this network. */
object LanHub {
    @Volatile
    var client: LanClient? = null

    fun broadcast(id: String, payload: String, createdAt: String) {
        client?.broadcast(id, payload, createdAt)
    }
}
