package com.clipsync.core

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import java.net.Inet4Address
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Finds the Macs of this group on the network (mDNS, `_clipsync._tcp`) and tells [onFound] where to dial.
 * Only services whose `t` record equals this group's tag are used, so devices of other groups are ignored.
 * A phone does not advertise itself: it always dials. Everything resolved is re-offered every 10 s so that a connection
 * that dropped (the Mac slept) comes back without waiting for a new announcement.
 */
class LanDiscovery(context: Context, groupKey: ByteArray, private val onFound: (host: String, port: Int) -> Unit) {
    private val nsd = context.applicationContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val tag = LanProtocol.groupTag(groupKey)
    private val known = ConcurrentHashMap<String, Pair<String, Int>>() // service name -> address
    private val pending = ArrayDeque<NsdServiceInfo>()
    private var resolving = false
    private var listener: NsdManager.DiscoveryListener? = null
    private val timer = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "clipsync-lan-discovery").apply { isDaemon = true } }

    fun start() {
        if (listener != null) return
        val l = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onServiceFound(info: NsdServiceInfo) = enqueue(info)
            override fun onServiceLost(info: NsdServiceInfo) {
                known.remove(info.serviceName)
            }
        }
        listener = l
        nsd.discoverServices(LanProtocol.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, l)
        timer.scheduleWithFixedDelay({ known.values.forEach { (h, p) -> onFound(h, p) } }, 10, 10, TimeUnit.SECONDS)
    }

    fun stop() {
        timer.shutdownNow()
        listener?.let { runCatching { nsd.stopServiceDiscovery(it) } }
        listener = null
        known.clear()
    }

    @Synchronized
    private fun enqueue(info: NsdServiceInfo) {
        pending.addLast(info)
        resolveNext()
    }

    // the system resolves one service at a time
    @Synchronized
    private fun resolveNext() {
        if (resolving) return
        val next = pending.removeFirstOrNull() ?: return
        resolving = true
        @Suppress("DEPRECATION")
        nsd.resolveService(next, object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = done()
            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                try {
                    val theirs = serviceInfo.attributes["t"]?.toString(Charsets.UTF_8)
                    // IPv4 only: the agent listens on IPv4 and link-local IPv6 addresses need a scope we do not have
                    val host = serviceInfo.host as? Inet4Address
                    if (theirs == tag && host != null && serviceInfo.port in 1..65535) {
                        known[serviceInfo.serviceName] = host.hostAddress!! to serviceInfo.port
                        onFound(host.hostAddress!!, serviceInfo.port)
                    }
                } finally {
                    done()
                }
            }
        })
    }

    @Synchronized
    private fun done() {
        resolving = false
        resolveNext()
    }
}
