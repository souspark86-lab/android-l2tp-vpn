package com.l2tpvpn.client.ui

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object Formatters {
    private val timeFormat = SimpleDateFormat("HH:mm:ss.SSS", Locale.US)

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes Б"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f КБ", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.2f МБ", mb)
        val gb = mb / 1024.0
        return String.format(Locale.US, "%.2f ГБ", gb)
    }

    fun formatDuration(elapsedMs: Long): String {
        val totalSec = (elapsedMs / 1000L).coerceAtLeast(0L)
        val h = totalSec / 3600
        val m = (totalSec % 3600) / 60
        val s = totalSec % 60
        return String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    }

    fun formatLogTime(timestampMs: Long): String = synchronized(timeFormat) {
        timeFormat.format(Date(timestampMs))
    }
}
