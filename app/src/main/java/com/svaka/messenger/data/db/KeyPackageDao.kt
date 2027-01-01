package com.svaka.messenger.data.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Upsert

@Dao
interface KeyPackageDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun insertKeyPackagesIgnored(rows: List<AvailableKeyPackageEntity>): List<Long>

    @Query("SELECT * FROM available_key_packages WHERE target_device_id = :deviceId AND expires_at_sec > :nowSec ORDER BY expires_at_sec ASC")
    fun availableForDevice(deviceId: ByteArray, nowSec: Long): List<AvailableKeyPackageEntity>

    @Query("SELECT COUNT(*) FROM available_key_packages WHERE target_device_id = :deviceId AND expires_at_sec > :nowSec")
    fun availableCountForDevice(deviceId: ByteArray, nowSec: Long): Int

    @Query("DELETE FROM available_key_packages WHERE key_package_hash = :hash")
    fun deleteAvailable(hash: ByteArray): Int

    @Query("DELETE FROM available_key_packages WHERE expires_at_sec <= :nowSec")
    fun deleteExpired(nowSec: Long): Int

    @Query("DELETE FROM available_key_packages WHERE target_device_id = :deviceId AND expires_at_sec <= :nowSec")
    fun deleteExpiredForTargetSync(deviceId: ByteArray, nowSec: Long): Int

    @Query("SELECT * FROM available_key_packages WHERE target_device_id = :deviceId AND expires_at_sec > :nowSec ORDER BY expires_at_sec ASC, key_package_hash ASC LIMIT 1")
    fun findOldestAvailableSync(deviceId: ByteArray, nowSec: Long): AvailableKeyPackageEntity?

    @Query("DELETE FROM available_key_packages WHERE key_package_hash = :hash")
    fun deleteByHashSync(hash: ByteArray): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    fun logIssued(row: IssuedKeyPackageLogEntity): Long

    @Query("UPDATE issued_key_package_log SET used_in_commit_hash = :commitHash WHERE key_package_hash = :hash")
    fun markIssuedUsed(hash: ByteArray, commitHash: ByteArray): Int

    @Query("SELECT * FROM issued_key_package_log WHERE key_package_hash = :hash")
    fun issued(hash: ByteArray): IssuedKeyPackageLogEntity?

    @Upsert
    fun upsertSequencerGrant(grant: SequencerGrantEntity)

    @Query("SELECT * FROM sequencer_grants WHERE group_id = :groupId AND term = :term")
    fun sequencerGrant(groupId: ByteArray, term: Long): SequencerGrantEntity?

    @Query("SELECT * FROM sequencer_grants WHERE group_id = :groupId ORDER BY term DESC LIMIT 1")
    fun latestSequencerGrant(groupId: ByteArray): SequencerGrantEntity?
}
