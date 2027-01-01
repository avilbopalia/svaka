package com.svaka.messenger.data.db

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.sqlite.db.SupportSQLiteDatabase
import net.zetetic.database.sqlcipher.SQLiteConnection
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
                connection.execute("PRAGMA cipher_memory_security = ON", null, null)
                connection.execute("PRAGMA foreign_keys = ON", null, null)
                connection.execute("PRAGMA secure_delete = ON", null, null)
                connection.execute("PRAGMA synchronous = FULL", null, null)
                connection.execute("PRAGMA journal_mode = WAL", null, null)
                connection.execute("PRAGMA busy_timeout = 5000", null, null)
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
        val passphrase = databaseKey.copyOf()
        try {
            return Room.databaseBuilder(context.applicationContext, SvakaDatabase::class.java, databaseName)
                .openHelperFactory(SupportOpenHelperFactory(passphrase, cipherHook, true))
                .addCallback(partialIndexes)
                .setJournalMode(RoomDatabase.JournalMode.WRITE_AHEAD_LOGGING)
                .build()
        } finally {
            Arrays.fill(passphrase, 0)
        }
    }

    internal fun openInMemoryForTest(context: Context): SvakaDatabase =
        Room.inMemoryDatabaseBuilder(context, SvakaDatabase::class.java)
            .addCallback(partialIndexes)
            .allowMainThreadQueries()
            .build()
}
