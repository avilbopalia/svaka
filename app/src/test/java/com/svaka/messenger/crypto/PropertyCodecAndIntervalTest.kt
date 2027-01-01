package com.svaka.messenger.crypto

import com.svaka.messenger.messaging.AppEnvelope
import com.svaka.messenger.messaging.AppEnvelopeKind
import com.svaka.messenger.roster.InviteMode
import com.svaka.messenger.roster.MemberRole
import com.svaka.messenger.roster.QrInvite
import com.svaka.messenger.roster.SignedKeyPackage
import com.svaka.messenger.transport.RelayEnvelope
import com.svaka.messenger.vault.storage.BlobIntervalSet
import com.svaka.messenger.wire.CanonicalCbor
import com.svaka.messenger.wire.CborMapBuilder
import com.svaka.messenger.wire.CborValue
import com.svaka.messenger.wire.WireFormatException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.math.BigInteger
import java.util.Random

/**
 * Seeded property suite per productmap §9.3 formulas (fixed seed replay; generators construct
 * valid-domain inputs directly so 0 inputs are discarded via `assume()`).
 */
class PropertyCodecAndIntervalTest {
    private val seed = 0x5AA4A2027L

    @Test
    fun p1363_der_roundtrip_10000_scalars_zero_filtering() {
        val rng = Random(seed)
        val halfN = EcdsaP1363.HALF_N
        var executed = 0
        repeat(10_000) { i ->
            // Constructed directly in 1..halfN (zero filtering).
            val r = BigInteger(halfN.bitLength(), rng).mod(halfN).add(BigInteger.ONE)
            val s = BigInteger(halfN.bitLength(), rng).mod(halfN).add(BigInteger.ONE)
            val raw = left32(r) + left32(s)
            try {
                val roundtrip = EcdsaP1363.derToP1363Strict(EcdsaP1363.p1363ToDer(raw))
                assertArrayEquals(raw, roundtrip)
                assertTrue(EcdsaP1363.isLowS(roundtrip))
            } catch (e: AssertionError) {
                throw AssertionError("Counterexample seed=$seed index=$i r=$r s=$s", e)
            }
            executed++
        }
        assertEquals(10_000, executed) // anti-vacuity check
    }

    @Test
    fun canonical_cbor_map_insertion_order_determinism_and_strict_rejections() {
        val rng = Random(seed + 1)
        repeat(500) { trial ->
            val count = 1 + rng.nextInt(24)
            val keys = (1..60).shuffled(rng).take(count)
            val entries = keys.map { k ->
                val value: CborValue = when (rng.nextInt(5)) {
                    0 -> CborValue.UInt(rng.nextInt(1_000_000).toULong())
                    1 -> CborValue.Bytes(ByteArray(rng.nextInt(16)) { rng.nextInt(256).toByte() })
                    2 -> CborValue.Text("v$k-${rng.nextInt(100)}")
                    3 -> CborValue.Bool(rng.nextBoolean())
                    else -> CborValue.Arr(listOf(CborValue.UInt(k.toULong()), CborValue.Null))
                }
                CanonicalCbor.int(k) to value
            }
            val baseline = CanonicalCbor.encode(CborValue.Map(entries))
            repeat(3) {
                val shuffled = entries.shuffled(rng)
                val enc2 = CanonicalCbor.encode(CborValue.Map(shuffled))
                assertArrayEquals("map order changed encoding trial=$trial", baseline, enc2)
            }
            val decoded = CanonicalCbor.decodeCanonical(baseline)
            assertArrayEquals(baseline, CanonicalCbor.encode(decoded))
        }

        // Duplicate keys rejected by builder and by decoder.
        try {
            CborMapBuilder().put(1, 1L).put(1, 2L).build()
            fail("duplicate key accepted by builder")
        } catch (_: WireFormatException) {
        }
        val dupBytes = byteArrayOf(0xa2.toByte(), 0x01, 0x01, 0x01, 0x02)
        try {
            CanonicalCbor.decodeCanonical(dupBytes)
            fail("duplicate CBOR map key bytes accepted")
        } catch (_: WireFormatException) {
        }
        // Non-minimal uint (0x18 0x01 for 1), negative int, trailing byte, indefinite array rejected.
        for (bad in listOf(
            byteArrayOf(0x18, 0x01),
            byteArrayOf(0x20),
            byteArrayOf(0x01, 0x00),
            byteArrayOf(0x9f.toByte(), 0x01, 0xff.toByte()),
            byteArrayOf(0xfa.toByte(), 0, 0, 0, 0),
            // / unsorted keys 2 then 1
            byteArrayOf(0xa2.toByte(), 0x02, 0x01, 0x01, 0x01),
        )) {
            try {
                CanonicalCbor.decodeCanonical(bad)
                fail("non-canonical CBOR accepted: ${bad.joinToString()}")
            } catch (_: WireFormatException) {
            }
        }
    }

    @Test
    fun blob_interval_algebra_and_independent_boolean_coverage_oracle() {
        val rng = Random(seed + 2)
        repeat(2_000) { trial ->
            val a = randomIntervals(rng)
            val b = randomIntervals(rng)
            val c = randomIntervals(rng)
            val ab = BlobIntervalSet.merge(a, b)
            val ba = BlobIntervalSet.merge(b, a)
            assertEquals("commutativity trial=$trial", ab, ba)
            assertEquals("associativity trial=$trial", BlobIntervalSet.merge(ab, c), BlobIntervalSet.merge(a, BlobIntervalSet.merge(b, c)))
            assertEquals("idempotence trial=$trial", ab, BlobIntervalSet.merge(ab, emptyList()))
            assertTrue(BlobIntervalSet.isCanonical(ab))

            // Strong independent oracle: boolean coverage array over coordinates 0..1024.
            val coveredByMerge = BooleanArray(1025)
            for ((s, e) in ab) {
                for (p in s until minOf(e, 1025L)) coveredByMerge[p.toInt()] = true
            }
            val coveredByRaw = BooleanArray(1025)
            for ((s, e) in a + b) {
                for (p in s until e) if (p <= 1024) coveredByRaw[p.toInt()] = true
            }
            for (p in 0..1024) {
                assertEquals("oracle mismatch at p=$p trial=$trial", coveredByRaw[p], coveredByMerge[p])
            }

            val expectedSize = 1 + rng.nextInt(1024)
            val fullList = listOf(0L to expectedSize.toLong())
            assertTrue(BlobIntervalSet.isComplete(fullList, expectedSize.toLong()))
            assertFalse(BlobIntervalSet.isComplete(BlobIntervalSet.normalize(fullList + listOf(expectedSize.toLong() + 1 to expectedSize + 50L)), expectedSize.toLong()))
        }
    }

    private fun randomIntervals(rng: Random): List<Pair<Long, Long>> {
        val n = rng.nextInt(5)
        return List(n) {
            val s = rng.nextInt(1024).toLong()
            val len = rng.nextInt(64).toLong()
            val e = minOf(1024L, s + len)
            s to e
        }
    }

    @Test
    fun wire_envelope_random_domain_roundtrips_500_each() {
        val rng = Random(seed + 3)
        val kp = P256.generateKeyPair()
        val pub65 = P256.encode(kp.public).uncompressed
        val pub33 = P256.encode(kp.public).compressed
        val devId = P256.deviceId(pub65)
        val transport = Ed25519Transport.generate()

        repeat(500) { i ->
            val mode = if (rng.nextBoolean()) InviteMode.NEW_MEMBER else InviteMode.ADD_DEVICE_FOR_MEMBER
            val target = if (mode == InviteMode.ADD_DEVICE_FOR_MEMBER) ByteArray(16) { rng.nextInt().toByte() } else null
            val issued = rng.nextInt(1_000_000).toLong() + 1_000L
            val qr = QrInvite.create(
                mode = mode, familyGenesisHash = ByteArray(32) { rng.nextInt().toByte() },
                inviteId = ByteArray(16) { rng.nextInt().toByte() }, inviteSecret = ByteArray(32) { rng.nextInt().toByte() },
                targetMemberId = target, role = if (rng.nextBoolean()) MemberRole.MEMBER else MemberRole.CO_ADMIN,
                adminDeviceId = devId, adminPublicKeySec1 = pub33,
                bootstrapTlsPubKeySec1 = pub33, bootstrapHostHint = if (rng.nextBoolean()) null else "10.0.0.${1 + rng.nextInt(250)}",
                bootstrapPort = 1024 + rng.nextInt(65535 - 1024), issuedAtUnixSec = issued, expiryUnixSec = issued + 1 + rng.nextInt(300),
            ) { msg -> P256.signRaw(kp.private, msg) }
            val qrDecoded = QrInvite.decodeAndVerify(qr.encode(), qr.familyGenesisHash, issued + 5)
            assertArrayEquals(qr.encode(), qrDecoded.encode())

            val kind = AppEnvelopeKind.entries[rng.nextInt(AppEnvelopeKind.entries.size)]
            val body = if (kind == AppEnvelopeKind.TEXT) "msg $i".toByteArray() else ByteArray(rng.nextInt(512)) { rng.nextInt().toByte() }
            val env = AppEnvelope(
                ByteArray(16) { rng.nextInt().toByte() }, ByteArray(16) { rng.nextInt().toByte() }, devId,
                ByteArray(16) { rng.nextInt().toByte() }, 1 + rng.nextInt(1_000_000).toLong(),
                null, null, kind, body,
            )
            assertEquals(env.kind, AppEnvelope.decode(env.encode()).kind)
            assertArrayEquals(env.bodyBytes, AppEnvelope.decode(env.encode()).bodyBytes)

            val relay = RelayEnvelope.createSigned(
                ByteArray(16) { rng.nextInt().toByte() }, devId, 1 + rng.nextInt(100_000).toLong(),
                10_000L, ByteArray(1 + rng.nextInt(8192)) { rng.nextInt().toByte() }, transport.privateSeed,
            )
            val relayDec = RelayEnvelope.decodeAndVerify(relay.encode(), 5_000L, transportPublicKeyFor = { transport.publicKey })
            assertArrayEquals(relay.mlsCiphertextBytes, relayDec.mlsCiphertextBytes)

            val skp = SignedKeyPackage.create(ByteArray(64) { rng.nextInt().toByte() }, pub65, ByteArray(16) { rng.nextInt().toByte() }) { P256.signRaw(kp.private, it) }
            assertTrue(SignedKeyPackage.decodeAndVerify(skp.encode()).keyPackageHash().contentEquals(skp.keyPackageHash()))
        }
    }

    private fun left32(v: BigInteger): ByteArray {
        val out = ByteArray(32)
        val raw = v.toByteArray()
        if (raw.size == 32) {
            raw.copyInto(out)
        } else if (raw.size == 33 && raw[0] == 0.toByte()) {
            raw.copyInto(out, 0, 1, 33)
        } else {
            raw.copyInto(out, 32 - raw.size)
        }
        return out
    }
}
