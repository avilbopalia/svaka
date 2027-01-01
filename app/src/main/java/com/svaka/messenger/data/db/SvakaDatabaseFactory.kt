package com.svaka.messenger.data.db

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteConnection
import net.zetetic.database.sqlcipher.SQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteDatabaseHook
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import java.util.Arrays

/** Creates the single encrypted Room database. The passphrase is always a raw 32-byte DB key. */
object SvakaDatabaseFactory {
    const val DATABASE_NAME = "svaka.db"
    const val DATABASE_KEY_BYTES = 32

    private val cipherHook =
        object : SQLiteDatabaseHook {
            override fun preKey(connection: SQLiteConnection) = Unit

            override fun postKey(connection: SQLiteConnection) {
                // executeRaw (not execute): several PRAGMAs return a result row, and
                // SQLiteConnection.execute() rejects those ("Queries can be performed
                // using SQLiteDatabase query or rawQuery methods only") — that crashed
                // DB open on real devices while Robolectric's in-memory DB never ran this hook.
                connection.executeRaw("PRAGMA cipher_memory_security = ON", null, null)
                connection.executeRaw("PRAGMA foreign_keys = ON", null, null)
                connection.executeRaw("PRAGMA secure_delete = ON", null, null)
                connection.executeRaw("PRAGMA synchronous = FULL", null, null)
                connection.executeRaw("PRAGMA journal_mode = WAL", null, null)
                connection.executeRaw("PRAGMA busy_timeout = 5000", null, null)
            }
        }

    // Partial unique index cannot be expressed with Room's @Index annotation.
    private val partialIndexes =
        object : RoomDatabase.Callback() {
            override fun onOpen(db: SupportSQLiteDatabase) {
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_conv_family_singleton " +
                        "ON conversations(family_group) WHERE family_group = 1",
                )
            }
        }

    /**
     * Opens SVAKA's SQLCipher-backed Room database. The caller owns [databaseKey] and is
     * responsible for zeroizing it after this call returns; the helper clears its own copy.
     */
    fun openEncrypted(
        context: Context,
        databaseKey: ByteArray,
        databaseName: String = DATABASE_NAME,
    ): SvakaDatabase {
        require(databaseKey.size == DATABASE_KEY_BYTES) {
            "SQLCipher database key must be exactly $DATABASE_KEY_BYTES bytes"
        }
        require(databaseKey.any { it.toInt() != 0 }) { "SQLCipher database key must not be all zeroes" }
        System.loadLibrary("sqlcipher")
        // NOTE: SupportOpenHelperFactory retains this exact array until the DB is opened
        // (lazily, on first query). It must NOT be zeroized after build() — doing so silently
        // re-keys the database to an all-zero derived key (caught by the instrumented
        // wrong-key test). The caller still owns and zeroizes their own databaseKey copy.
        val passphrase = databaseKey.copyOf()
        try {
            // Fail closed on wrong key/corruption BEFORE Room's open helper can apply the
            // framework default for corrupt databases (delete file + recreate empty), which
            // would silently destroy the only copy. A raw SQLCipher probe open + query
            // validates the key without that delete-and-recreate path.
            val dbFile = context.getDatabasePath(databaseName)
            if (dbFile.isFile && dbFile.length() > 0) {
                val probe = SQLiteDatabase.openDatabase(
                    dbFile.path, passphrase, null, SQLiteDatabase.OPEN_READWRITE, cipherHook,
                )
                try {
                    probe.rawQuery("SELECT count(*) FROM sqlite_master", null).use { it.moveToFirst() }
                } catch (e: Exception) {
                    throw IllegalStateException(
                        "SQLCipher database open failed (wrong key or corruption); refusing to open",
                        e,
                    )
                } finally {
                    probe.close()
                }
            }
            return Room.databaseBuilder(context.applicationContext, SvakaDatabase::class.java, databaseName)
                .openHelperFactory(SupportOpenHelperFactory(passphrase, cipherHook, true))
                .addCallback(partialIndexes)
                .setJournalMode(RoomDatabase.JournalMode.WRITE_AHEAD_LOGGING)
                .build()
        } catch (e: Exception) {
            Arrays.fill(passphrase, 0)
            throw e
        }
    }

    internal fun openInMemoryForTest(context: Context): SvakaDatabase =
        Room.inMemoryDatabaseBuilder(context, SvakaDatabase::class.java)
            .addCallback(partialIndexes)
            .allowMainThreadQueries()
            .build()
}
