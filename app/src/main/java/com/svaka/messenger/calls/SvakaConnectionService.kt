package com.svaka.messenger.calls

import android.content.ComponentName
import android.content.Context
import android.net.Uri
import android.os.Bundle
import android.telecom.Connection
import android.telecom.ConnectionService
import android.telecom.PhoneAccount
import android.telecom.PhoneAccountHandle
import android.telecom.TelecomManager

/**
 * Self-managed Telecom integration (FF-19): SVAKA registers its own phone account, so system
 * call UI / Bluetooth / headset controls work without the default dialer or any CallLog writes.
 * The [Connection] only mirrors state into [CallController]; all media stays in `:calls`.
 */
class SvakaConnectionService : ConnectionService() {
    companion object {
        const val EXTRA_SESSION_HEX = "com.svaka.sessionHex"
        const val EXTRA_PEER_HEX = "com.svaka.peerHex"
        const val EXTRA_VIDEO = "com.svaka.video"
        private const val ACCOUNT_ID = "svaka-self-managed"

        @Volatile
        var controller: CallController? = null

        fun phoneAccountHandle(context: Context): PhoneAccountHandle =
            PhoneAccountHandle(ComponentName(context, SvakaConnectionService::class.java), ACCOUNT_ID)

        fun registerPhoneAccount(context: Context) {
            runCatching {
                val telecom = context.getSystemService(TelecomManager::class.java) ?: return
                telecom.registerPhoneAccount(
                    PhoneAccount.builder(phoneAccountHandle(context), "SVAKA")
                        .setCapabilities(PhoneAccount.CAPABILITY_SELF_MANAGED)
                        .setShortDescription("SVAKA encrypted calls")
                        .build(),
                )
            }
        }

        fun ringIncoming(context: Context, callSessionId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean) {
            runCatching {
                val telecom = context.getSystemService(TelecomManager::class.java) ?: return
                val extras = Bundle().apply {
                    putString(EXTRA_SESSION_HEX, hexOf(callSessionId))
                    putString(EXTRA_PEER_HEX, hexOf(peerDeviceId))
                    putBoolean(EXTRA_VIDEO, isVideo)
                }
                telecom.addNewIncomingCall(phoneAccountHandle(context), extras)
            }
        }

        fun placeOutgoing(context: Context, callSessionId: ByteArray, peerDeviceId: ByteArray, isVideo: Boolean) {
            try {
                val telecom = context.getSystemService(TelecomManager::class.java) ?: return
                val extras = Bundle().apply {
                    putString(EXTRA_SESSION_HEX, hexOf(callSessionId))
                    putString(EXTRA_PEER_HEX, hexOf(peerDeviceId))
                    putBoolean(EXTRA_VIDEO, isVideo)
                    putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, phoneAccountHandle(context))
                }
                telecom.placeCall(Uri.parse("svaka:${hexOf(peerDeviceId)}"), extras)
            } catch (_: SecurityException) {
            } catch (_: Exception) {
            }
        }

        fun hexOf(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    override fun onCreateIncomingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: android.telecom.ConnectionRequest?,
    ): Connection {
        val extras = request?.extras
        val peerHex = extras?.getString(EXTRA_PEER_HEX).orEmpty()
        val isVideo = extras?.getBoolean(EXTRA_VIDEO, false) == true
        return SvakaConnection(isVideo).apply {
            setCallerDisplayName(peerHex.take(8), android.telecom.TelecomManager.PRESENTATION_ALLOWED)
            setRinging()
        }
    }

    override fun onCreateOutgoingConnection(
        connectionManagerPhoneAccount: PhoneAccountHandle?,
        request: android.telecom.ConnectionRequest?,
    ): Connection {
        val extras = request?.extras
        val peerHex = extras?.getString(EXTRA_PEER_HEX)
            ?: request?.address?.schemeSpecificPart.orEmpty()
        val isVideo = extras?.getBoolean(EXTRA_VIDEO, false) == true
        return SvakaConnection(isVideo).apply {
            setCallerDisplayName(peerHex.take(8), android.telecom.TelecomManager.PRESENTATION_ALLOWED)
            setDialing()
        }
    }

    private class SvakaConnection(isVideo: Boolean) : Connection() {
        init {
            connectionCapabilities = if (isVideo) {
                Connection.CAPABILITY_SUPPORTS_VT_LOCAL_BIDIRECTIONAL or
                    Connection.CAPABILITY_SUPPORTS_VT_REMOTE_BIDIRECTIONAL or
                    Connection.CAPABILITY_MUTE
            } else {
                Connection.CAPABILITY_MUTE
            }
            audioModeIsVoip = true
        }

        override fun onAnswer() {
            super.onAnswer()
            val c = controller
            if (c != null && c.machine.value.state == CallState.INCOMING_OFFER_RECEIVED) {
                c.acceptIncoming()
            }
            setActive()
        }

        override fun onReject() {
            controller?.declineIncoming()
            setDisconnected(android.telecom.DisconnectCause(android.telecom.DisconnectCause.REJECTED))
            destroy()
        }

        override fun onDisconnect() {
            val c = controller
            if (c != null) {
                if (c.machine.value.state == CallState.INCOMING_OFFER_RECEIVED) c.declineIncoming() else c.hangup()
            }
            setDisconnected(android.telecom.DisconnectCause(android.telecom.DisconnectCause.LOCAL))
            destroy()
        }
    }
}
