package com.svaka.messenger.vault.pdf

import java.util.concurrent.atomic.AtomicBoolean

/**
 * Registry of open vault-backed file descriptors / viewers. Lock and Panic Lock call [closeAll]
 * synchronously; registration after close-all is rejected until the next unlock cycle creates a
 * fresh registry generation.
 */
class VaultFdRegistry {
    private val lock = Any()
    private val entries = LinkedHashMap<Long, Entry>()
    private var nextId = 1L
    private var generationClosed = false

    private class Entry(val closeable: AutoCloseable) {
        val closed = AtomicBoolean(false)
    }

    fun register(closeable: AutoCloseable): Long = synchronized(lock) {
        check(!generationClosed) { "vault is locked; viewer open refused" }
        val id = nextId++
        entries[id] = Entry(closeable)
        id
    }

    fun unregister(id: Long) {
        val entry = synchronized(lock) { entries.remove(id) }
        closeEntry(entry)
    }

    /** Closes every registered FD/viewer in reverse open order. Idempotent. */
    fun closeAll() {
        val toClose: List<Entry>
        synchronized(lock) {
            generationClosed = true
            toClose = entries.values.toList().asReversed()
            entries.clear()
        }
        for (entry in toClose) closeEntry(entry)
    }

    /** Re-arms the registry when the vault is unlocked again. */
    fun resetForUnlock() {
        synchronized(lock) {
            entries.clear()
            generationClosed = false
        }
    }

    fun openCount(): Int = synchronized(lock) { entries.size }

    fun isClosed(): Boolean = synchronized(lock) { generationClosed }

    private fun closeEntry(entry: Entry?) {
        if (entry == null) return
        if (entry.closed.compareAndSet(false, true)) {
            try {
                entry.closeable.close()
            } catch (_: Exception) {
                // Lock path must continue closing remaining FDs even if one close fails.
            }
        }
    }
}
