package com.svaka.messenger.vault

import androidx.test.core.app.ApplicationProvider
import com.svaka.messenger.crypto.P256
import com.svaka.messenger.data.db.BlobEntity
import com.svaka.messenger.data.db.BlobReferenceEntity
import com.svaka.messenger.data.db.SealedDekEnvelopeEntity
import com.svaka.messenger.data.db.SvakaDatabase
import com.svaka.messenger.data.db.SvakaDatabaseFactory
import com.svaka.messenger.roster.AuthorityVerdict
import com.svaka.messenger.roster.ConversationScope
import com.svaka.messenger.roster.ConversationType
import com.svaka.messenger.roster.DeviceStatus
import com.svaka.messenger.roster.FamilyPolicy
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.MemberStatus
import com.svaka.messenger.roster.MembershipPolicy
import com.svaka.messenger.roster.RosterDeviceView
import com.svaka.messenger.roster.RosterMemberView
import com.svaka.messenger.roster.RosterStateView
import com.svaka.messenger.vault.storage.LocalBlobStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files
import java.util.UUID
import kotlin.random.Random

/**
 * Model-based invariants per productmap §9.3:
 * - reference-count/DEK GC conservation against an independent in-memory model;
 * - group authorization safety + explicit mutation sanity check proving oracle catches violations.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultGcAndAuthorizationPropertyTest {
    private lateinit var db: SvakaDatabase
    private lateinit var root: File

    @Before
    fun setUp() {
        db = SvakaDatabaseFactory.openInMemoryForTest(ApplicationProvider.getApplicationContext())
        root = Files.createTempDirectory("gc-model").toFile()
    }

    @After
    fun tearDown() {
        db.close()
        root.deleteRecursively()
    }

    @Test
    fun model_based_gc_never_deletes_referenced_or_partial_blobs_and_cleans_deks_and_intervals() {
        val rng = Random(0xB10B2027L)
        val nowStart = 1_000_000L
        var simulatedTime = nowStart

        val modelBlobs = HashMap<String, Long>() // blobId -> committedAtMs
        val modelRefs = HashMap<String, MutableSet<String>>() // blobId -> ownerHex set
        val modelPartials = HashSet<String>()

        var store = LocalBlobStore(root, db, clock = { simulatedTime }, syncFile = {})

        fun realBlobIds(): Set<String> = db.vaultDao().let { dao ->
            modelBlobs.keys.filter { dao.blob(it) != null }.toSet()
        }

        repeat(150) { opIndex ->
            when (rng.nextInt(5)) {
                0 -> { // Insert a new committed blob row + sealed DEK row + fake ciphertext file.
                    val id = UUID.randomUUID().toString()
                    val committedAt = simulatedTime
                    db.vaultDao().insertBlob(BlobEntity(id, java.security.MessageDigest.getInstance("SHA-256").digest(id.toByteArray()), 1024, committedAt))
                    db.vaultDao().upsertSealedDek(SealedDekEnvelopeEntity(id, ByteArray(40) { 1 }, ByteArray(8) { 2 }, simulatedTime))
                    File(store.committedDir, "$id.svblob").writeBytes(ByteArray(64) { 3 })
                    modelBlobs[id] = committedAt
                }
                1 -> { // Add a reference to a random known model blob.
                    val id = modelBlobs.keys.randomOrNull(rng)
                    if (id != null) {
                        val ownerId = ByteArray(16) { (opIndex and 0xff).toByte() }
                        db.vaultDao().insertBlobReferenceIfAbsent(BlobReferenceEntity(ownerKind = 1, ownerId = ownerId, blobId = id, createdAtMs = simulatedTime))
                        modelRefs.getOrPut(id) { HashSet() }.add(toHexLocal(ownerId))
                    }
                }
                2 -> { // Remove a reference from a blob that currently has model references.
                    val candidates = modelRefs.entries.filter { it.value.isNotEmpty() }.toList()
                    if (candidates.isNotEmpty()) {
                        val chosen = candidates[rng.nextInt(candidates.size)]
                        val id = chosen.key
                        val ownerHex = chosen.value.random(rng)
                        val ownerBytes = hexToBytesLocal(ownerHex)
                        db.vaultDao().deleteBlobReference(1, ownerBytes, id)
                        chosen.value.remove(ownerHex)
                        if (chosen.value.isEmpty()) modelRefs.remove(id)
                    }
                }
                3 -> { // Create partial blob row (and optionally overlapping blobs row via previous op).
                    val id = UUID.randomUUID().toString()
                    val tmp = UUID.randomUUID().toString()
                    val bytes = ByteArray(100) { 0x5A }
                    store.createPartial(id, ByteArray(32) { 9 }, 200L, tmp)
                    store.writePartialRange(id, 0L, bytes)
                    modelPartials.add(id)
                }
                4 -> { // Advance clock then run two-phase GC with grace cutoff (or crash-restart store).
                    simulatedTime += 500L
                    if (rng.nextBoolean()) {
                        // Simulated process restart: fresh LocalBlobStore instance on same DB/files.
                        store = LocalBlobStore(root, db, clock = { simulatedTime }, syncFile = {})
                    }
                    val graceCutoff = simulatedTime - 1_000L
                    store.gcUnreferencedBlobs(graceCutoff)
                    store.gcStalePartials(graceCutoff)

                    // Update model for GC results:
                    val dao = db.vaultDao()
                    val it = modelBlobs.entries.iterator()
                    while (it.hasNext()) {
                        val (id, committedAt) = it.next()
                        if (dao.blob(id) == null) {
                            // Deleted by GC: only legal when zero refs, zero partials, older than grace.
                            assertEquals("live refs survived on deleted blob $id", 0, dao.referenceCount(id))
                            assertTrue("partial survived on deleted blob $id", !modelPartials.contains(id))
                            assertTrue("recent blob deleted inside grace window $id", committedAt < graceCutoff)
                            assertEquals("sealed DEK not cleaned with blob $id", null, dao.sealedDek(id))
                            assertTrue("physical file still exists for deleted blob $id", !File(store.committedDir, "$id.svblob").exists())
                            modelRefs.remove(id)
                            it.remove()
                        }
                    }
                    // Protected blobs (refs>0 or partial or within grace) must never be deleted:
                    for ((id, committedAt) in modelBlobs) {
                        if (modelRefs[id]?.isNotEmpty() == true || modelPartials.contains(id) || committedAt >= graceCutoff) {
                            assertEquals("protected blob $id wrongly deleted at op $opIndex", true, dao.blob(id) != null)
                            assertEquals("sealed DEK missing for live blob $id", true, dao.sealedDek(id) != null)
                        }
                    }
                    // Stale partial cleanup must remove its intervals too:
                    for (pid in modelPartials.toList()) {
                        if (dao.partialBlob(pid) == null) {
                            assertEquals("interval rows orphaned for deleted partial $pid", 0, dao.partialIntervals(pid).size)
                            modelPartials.remove(pid)
                        }
                    }
                }
            }
        }
    }

    @Test
    fun group_authorization_invariant_property_and_mutation_sanity_check() {
        val rng = Random(0xA0172027L)
        val mA = ByteArray(16) { 1 }
        val mB = ByteArray(16) { 2 }
        val mC = ByteArray(16) { 3 }

        val p1 = P256.encode(P256.generateKeyPair().public).uncompressed
        val p2 = P256.encode(P256.generateKeyPair().public).uncompressed
        val p3 = P256.encode(P256.generateKeyPair().public).uncompressed

        fun pubFor(n: Int) = when (n) {
            1 -> p1
            2 -> p2
            else -> p3
        }

        val dA = P256.deviceId(pubFor(1))
        val dB = P256.deviceId(pubFor(2))
        val dC = P256.deviceId(pubFor(3))
        val devices = listOf(
            RosterDeviceView(dA, mA, pubFor(1), DeviceStatus.ACTIVE),
            RosterDeviceView(dB, mB, pubFor(2), DeviceStatus.ACTIVE),
            RosterDeviceView(dC, mC, pubFor(3), DeviceStatus.ACTIVE),
        )
        val members = listOf(
            RosterMemberView(mA, MemberRole.FOUNDING_ADMIN, MemberStatus.ACTIVE),
            RosterMemberView(mB, MemberRole.MEMBER, MemberStatus.ACTIVE),
            RosterMemberView(mC, MemberRole.MEMBER, MemberStatus.ACTIVE),
        )
        val roster = RosterStateView(members, devices, FamilyPolicy(1, 1, listOf(dA)), ByteArray(32) { 1 })

        val scope = ConversationScope(ConversationType.DIRECT, memberA = mA, memberB = mB)

        fun propertyHolds(after: List<ByteArray>, signer: ByteArray, auth: List<ByteArray>): Boolean {
            val v = MembershipPolicy.evaluateMembershipDiff(scope, listOf(dA, dB), after, signer, roster, auth)
            return if (v is AuthorityVerdict.Allowed) {
                // Independent oracle: all resulting leaves in DIRECT(A,B) must be ACTIVE devices of member A or B.
                after.all { id ->
                    val d = roster.device(id)
                    d != null && d.status == DeviceStatus.ACTIVE && (d.memberId.contentEquals(mA) || d.memberId.contentEquals(mB))
                }
            } else {
                true
            }
        }

        // 2,000 generated traces; policy must NEVER allow an unauthorized tree.
        repeat(2_000) { i ->
            val candidate = when (rng.nextInt(4)) {
                0 -> listOf(dA, dB)
                1 -> listOf(dA, dC)
                2 -> listOf(dB)
                else -> listOf(dC)
            }.distinct()
            val signer = if (rng.nextBoolean()) {
                dA
            } else if (rng.nextBoolean()) {
                dB
            } else {
                dC
            }
            assertTrue("authorization invariant violated at trace $i candidate=${candidate.size}", propertyHolds(candidate, signer, listOf(dA, dB, dC)))
        }

        // Mutation sanity check (§9.3 mandatory negative proof): an intentionally broken policy
        // predicate that always Allows IS caught by our oracle on trace 1 (third member C in DIRECT).
        val mutatedAlwaysAllowPolicy: (List<ByteArray>, List<ByteArray>, ByteArray) -> AuthorityVerdict = { _, _, _ ->
            AuthorityVerdict.Allowed // test-only mutant — NEVER in production sources
        }

        val badTree = listOf(dA, dC)
        val mutantAllowed = mutatedAlwaysAllowPolicy(listOf(dA, dB), badTree, dA) == AuthorityVerdict.Allowed
        assertTrue("precondition: mutant allows bad tree", mutantAllowed)
        val oracleCatches = mutantAllowed && !badTree.all { id ->
            val d = roster.device(id)
            d != null && d.status == DeviceStatus.ACTIVE && (d.memberId.contentEquals(mA) || d.memberId.contentEquals(mB))
        }
        assertTrue("mutation sanity check failed: oracle did not catch mutant", oracleCatches)
    }

    private fun toHexLocal(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun hexToBytesLocal(s: String): ByteArray = ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}
