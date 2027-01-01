package com.svaka.messenger.vault.pdf

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultFdRegistryTest {
    private class FakeFd(val name: String, val events: MutableList<String>, val failOnClose: Boolean = false) : AutoCloseable {
        var closes = 0

        override fun close() {
            closes++
            events += "close:$name"
            if (failOnClose) throw IllegalStateException("close failed")
        }
    }

    @Test
    fun registers_tracks_and_closes_all_in_reverse_open_order() {
        val events = mutableListOf<String>()
        val registry = VaultFdRegistry()
        val a = FakeFd("a", events)
        val b = FakeFd("b", events)
        val idA = registry.register(a)
        val idB = registry.register(b)
        assertEquals(2, registry.openCount())
        assertFalse(registry.isClosed())

        registry.closeAll()
        assertEquals(listOf("close:b", "close:a"), events)
        assertEquals(0, registry.openCount())
        assertTrue(registry.isClosed())
        // Idempotent: second close does nothing; individual unregister of already-closed entry does nothing.
        registry.closeAll()
        registry.unregister(idA)
        registry.unregister(idB)
        assertEquals(1, a.closes)
        assertEquals(1, b.closes)
    }

    @Test
    fun unregister_closes_once_and_lock_failure_does_not_stop_remaining_closes() {
        val events = mutableListOf<String>()
        val registry = VaultFdRegistry()
        val a = FakeFd("a", events, failOnClose = true)
        val b = FakeFd("b", events)
        registry.register(a)
        val idB = registry.register(b)
        registry.unregister(idB)
        assertEquals(1, b.closes)
        assertEquals(listOf("close:b"), events)
        registry.unregister(idB)
        assertEquals(1, b.closes)
        registry.register(FakeFd("c", events))
        // closeAll closes c first, then a whose close throws; both attempted.
        registry.closeAll()
        assertEquals(1, a.closes)
        assertTrue(events.contains("close:c"))
        assertTrue(events.contains("close:a"))
    }

    @Test
    fun registering_after_lock_is_refused_until_unlock_reset() {
        val events = mutableListOf<String>()
        val registry = VaultFdRegistry()
        registry.closeAll()
        assertThrows(IllegalStateException::class.java) { registry.register(FakeFd("late", events)) }
        registry.resetForUnlock()
        assertFalse(registry.isClosed())
        val id = registry.register(FakeFd("ok", events))
        assertEquals(1, registry.openCount())
        registry.unregister(id)
        assertEquals(listOf("close:ok"), events)
    }
}
