package com.svaka.messenger.security.biometric

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import java.util.concurrent.Executor
import javax.crypto.Cipher

/**
 * Thin BiometricPrompt controller enforcing `BIOMETRIC_STRONG` and `CryptoObject(Cipher)`
 * (productmap FF-03). UI screens pass already-localized prompt strings and a main-executor
 * callback. Never decides unlock success without a positive onAuthenticationSucceeded.
 */
class BiometricVaultPromptController(
    private val activity: FragmentActivity,
    private val executor: Executor,
) {
    sealed interface Result {
        data class Success(val cipher: Cipher) : Result

        data object UserCanceled : Result

        data object NegativeButton : Result

        data class Error(val code: Int, val message: String) : Result
    }

    fun canAuthenticate(): Boolean {
        val result = BiometricManager.from(activity).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return result == BiometricManager.BIOMETRIC_SUCCESS
    }

    /** Calls [onResult] exactly once on [executor]. [cipher] must be an initialized CryptoObject cipher. */
    fun authenticate(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cipher: Cipher,
        onResult: (Result) -> Unit,
    ) {
        require(title.isNotBlank() && negativeButtonText.isNotBlank()) { "prompt strings required" }
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authenticatedCipher = result.cryptoObject?.cipher
                    if (authenticatedCipher != null) {
                        onResult(Result.Success(authenticatedCipher))
                    } else {
                        onResult(Result.Error(BiometricPrompt.ERROR_CANCELED, "authenticated without cipher"))
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_CANCELED -> onResult(Result.UserCanceled)
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON -> onResult(Result.NegativeButton)
                        else -> onResult(Result.Error(errorCode, errString.toString()))
                    }
                }

                // onAuthenticationFailed (non-terminal mismatch) deliberately does not call onResult.
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText(negativeButtonText)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(true)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
