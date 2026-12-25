package com.clipsync.core

/** The running same-network client, if any, so that code that sends a clip can also hand it to the Macs on this network. */
object LanHub {
    @Volatile
    var client: LanClient? = null

    fun peerCount(): Int = client?.peerCount() ?: 0

    fun offerBlob(id: String, sealed: ByteArray) {
        client?.offerBlob(id, sealed)
    }

    fun broadcast(id: String, payload: String, createdAt: String) {
        client?.broadcast(id, payload, createdAt)
    }
}
