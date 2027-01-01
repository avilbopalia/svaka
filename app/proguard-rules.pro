# SVAKA release rules. Native JNI entry points are private and resolved by name.
-keep class com.svaka.messenger.nativebridge.NativeCore { *; }
-keep class com.svaka.messenger.nativebridge.NativeMlsJni { *; }
-keep class com.svaka.messenger.nativebridge.NativeKdfJni { *; }
-keep class com.svaka.messenger.nativebridge.NativeMemfdJni { *; }
-keep class org.webrtc.** { *; }
-keep class com.svaka.messenger.ipc.** { *; }
-keepclasseswithmembernames class * { native <methods>; }
# Tink uses reflection for key managers; keep provider classes.
-keep class com.google.crypto.tink.** { *; }
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
# SQLCipher native methods.
-keep class net.zetetic.database.** { *; }
# Room generated implementations.
-keep class * extends androidx.room.RoomDatabase { *; }
# Kotlin serialization.
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
# BouncyCastle optional classes pulled by Tink.
-dontwarn org.bouncycastle.**
# Tink optional XWing HPKE path references Android 16+ framework classes.
-dontwarn android.crypto.hpke.**
-dontwarn org.conscrypt.**

# Native MLS JNI boundary (raw external methods are private on this class).
-keep class com.svaka.messenger.nativebridge.NativeMlsJni { *; }
-keep class com.svaka.messenger.nativebridge.NativeKdfJni { *; }
-keep class com.svaka.messenger.nativebridge.NativeMemfdJni { *; }
-keep class org.webrtc.** { *; }
-keep class com.svaka.messenger.ipc.** { *; }
-keep class com.svaka.messenger.nativebridge.MlsBridgeException { *; }
