package com.svaka.messenger.data.db

import androidx.room.Database
import androidx.room.RoomDatabase

@Database(
    entities = [
        ConversationEntity::class,
        GroupStateEntity::class,
        CommitLogEntity::class,
        ProcessedMlsHashEntity::class,
        OutboxEntity::class,
        FamilyMetaEntity::class,
        MemberEntity::class,
        DeviceEntity::class,
        PushTargetEntity::class,
        InviteNonceEntity::class,
        SafetyVerificationEntity::class,
        SecurityEventEntity::class,
        SequencerGrantEntity::class,
        AvailableKeyPackageEntity::class,
        IssuedKeyPackageLogEntity::class,
        LocalSendCounterEntity::class,
        OriginSeqFloorEntity::class,
        RelayEnvelopeEntity::class,
        SeenPushTicketEntity::class,
        CallHistoryEntity::class,
        MessageEntity::class,
        MessageFtsEntity::class,
        MessageReceiptEntity::class,
        BlobEntity::class,
        PartialBlobEntity::class,
        PartialBlobIntervalEntity::class,
        VaultManifestEntity::class,
        SealedDekEnvelopeEntity::class,
        BlobReferenceEntity::class,
    ],
    version = 1,
    exportSchema = true,
)
abstract class SvakaDatabase : RoomDatabase() {
    abstract fun mlsDao(): MlsPersistenceDao

    abstract fun rosterDao(): RosterDao

    abstract fun inviteDao(): InviteDao

    abstract fun keyPackageDao(): KeyPackageDao

    abstract fun messagingDao(): MessagingDao

    abstract fun vaultDao(): VaultDao

    abstract fun safetyDao(): SafetyDao

    companion object {
        const val STATE_ENCODING_FULL_SNAPSHOT = 1
        const val STATE_ENCODING_KV_MAP_BLOB = 2
        const val STATE_ENCODING_KV_DELTA = 3
    }
}
