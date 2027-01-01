package com.svaka.messenger

import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.svaka.messenger.data.db.ConversationEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.vault.pdf.MemfdPdfSource
import com.svaka.messenger.vault.pdf.PdfViewerSession
import com.svaka.messenger.vault.pdf.VaultFdRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.FileInputStream

/** Real SQLCipher native + memfd + framework PdfRenderer verification on device. */
@RunWith(AndroidJUnit4::class)
class SqlCipherAndMemfdPdfInstrumentedTest {
    private val dbName = "instrumented-sqlcipher-proof.db"
    private var opened: SvakaDatabase? = null

    @After
    fun tearDown() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        runCatching { opened?.close() }
        ctx.deleteDatabase(dbName)
        for (suffix in listOf("-wal", "-shm")) File(ctx.getDatabasePath(dbName).path + suffix).delete()
    }

    @Test
    fun sqlcipher_file_is_encrypted_at_rest_and_wrong_key_cannot_read_it() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        val key = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        val originalKeyCopy = key.copyOf()
        val db1 = SvakaDatabaseFactory.openEncrypted(ctx, key, dbName)
        opened = db1
        val convId = ByteArray(16) { 0x33 }
        db1.mlsDao().insertConversation(ConversationEntity(conversationId = convId, kind = 1, groupDescriptor = byteArrayOf(1, 2, 3)))
        db1.close()
        opened = null
        key.fill(0)

        val dbFile = ctx.getDatabasePath(dbName)
        val head = ByteArray(16)
        FileInputStream(dbFile).use { it.read(head) }
        assertFalse("Database file has plaintext SQLite magic — SQLCipher not active!", String(head).startsWith("SQLite format 3"))

        // Wrong key must fail opening / querying (never return data).
        val wrongKey = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        try {
            val wrongDb = SvakaDatabaseFactory.openEncrypted(ctx, wrongKey, dbName)
            wrongDb.rosterDao().familyMeta()
            wrongDb.close()
            fail("SQLCipher opened database with wrong key")
        } catch (_: Exception) {
            // expected: bad key / file is not a database
        } finally {
            wrongKey.fill(0)
        }

        // Correct key reopens the same file and still reads the inserted row
        // (proves the wrong-key attempt above did not delete/recreate the database).
        val savedCopy = originalKeyCopy
        val reopenDb = SvakaDatabaseFactory.openEncrypted(ctx, savedCopy, dbName)
        assertNotNull(reopenDb.mlsDao().conversation(convId))
        reopenDb.close()
        savedCopy.fill(0)
    }

    @Test
    fun memfd_pdf_renderer_opens_and_closes_fd_on_lock_without_files_on_disk() {
        val ctx = ApplicationProvider.getApplicationContext<android.app.Application>()
        val pdfBytes = minimalPdfOnePage()
        val registry = VaultFdRegistry()

        val beforeFdCount = File("/proc/self/fd").list()?.size ?: 0
        val session = PdfViewerSession.openFromEncrypted(
            openPlaintext = { pdfBytes.inputStream() },
            registry = registry,
            source = MemfdPdfSource(),
        )
        assertEquals(1, session.pageCount)
        val bmp = session.renderPage(0, 200, 282)
        assertEquals(200, bmp.width)
        assertTrue(registry.openCount() == 1)
        session.close()
        assertEquals(0, registry.openCount())

        // Now leave one open and close via registry closeAll (simulates LockController wipeRamKeysAndCloseViewers).
        val session2 = PdfViewerSession.openFromEncrypted(
            openPlaintext = { pdfBytes.inputStream() },
            registry = registry,
            source = MemfdPdfSource(),
        )
        registry.closeAll()
        assertEquals(0, registry.openCount())
        assertTrue(session2.pageCount == 0)
        try {
            session2.renderPage(0, 100, 140)
            fail("closed PDF session rendered after lock")
        } catch (_: IllegalStateException) {
        }

        val afterFdCount = File("/proc/self/fd").list()?.size ?: 0
        // FD count must not leak beyond baseline (+/- 2 allowance for runtime background handles).
        assertTrue("FD count leaked: before=$beforeFdCount after=$afterFdCount", afterFdCount <= beforeFdCount + 2)
        // No plaintext PDF files written to app files/cache directories.
        val leakedPdfs = (ctx.filesDir.listFiles()?.toList() ?: emptyList()).filter {
            it.isFile && it.extension.equals("pdf", ignoreCase = true)
        } + (ctx.cacheDir.listFiles()?.toList() ?: emptyList()).filter {
            it.isFile && it.extension.equals("pdf", ignoreCase = true)
        }
        assertTrue(leakedPdfs.isEmpty())
    }

    private fun minimalPdfOnePage(): ByteArray {
        val pdf = (
            "%PDF-1.4\n" +
                "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n" +
                "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n" +
                "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 282] >>\nendobj\n" +
                "trailer\n<< /Root 1 0 R /Size 4 >>\n%%EOF\n"
        ).toByteArray(Charsets.US_ASCII)
        return pdf
    }
}
