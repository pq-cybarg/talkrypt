package com.talkrypt.app

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.talkrypt_ffi.HardwareKeyWrapper
import uniffi.talkrypt_ffi.sealSecret
import uniffi.talkrypt_ffi.unsealSecret

/** Wraps the seal KEK with a non-exportable Android Keystore AES key (StrongBox
 *  when available), so chat history is hardware-gated at rest. Implements the
 *  same HardwareKeyWrapper contract as docs/hardware-backed-sealing.md. */
class KeystoreWrapper(private val strongBox: Boolean) : HardwareKeyWrapper {
    private val alias = if (strongBox) "talkrypt.history.kek.sb" else "talkrypt.history.kek"
    private val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun key(): SecretKey {
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .apply { if (strongBox) setIsStrongBoxBacked(true) }
            .build()
        kg.init(spec)
        return kg.generateKey()
    }

    override fun wrap(kek: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        return c.iv + c.doFinal(kek)            // iv(12) ‖ ciphertext‖tag
    }

    override fun unwrap(wrapped: ByteArray): ByteArray {
        val iv = wrapped.copyOfRange(0, 12)
        val ct = wrapped.copyOfRange(12, wrapped.size)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
            .apply { init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv)) }
        return c.doFinal(ct)
    }

    /** The Android Keystore (StrongBox/TEE) is a CLASSICAL secure element — it holds
     *  an AES-256 key, but a store-and-forget QROM adversary that later extracts it
     *  would recover a symmetric key of full strength. StrongBox custody is not itself
     *  the L5/QROM guarantee (the sealed contents are AES-256-GCM either way), and this
     *  wrapper is never the sole factor for a QROM-L5 seal; a passphrase factor carries
     *  that. So we report `false` — the core then refuses a hardware-only QROM-L5 seal
     *  unless the caller explicitly opted into the classical hardware-bound tier
     *  (`allow_weak_hardware_only`). See PQC-not-in-secure-elements / R-8. */
    override fun qromSafe(): Boolean = false
}

/** Sealed at-rest store for chat metadata + history, under `filesDir/chats/`. */
class ChatStore(ctx: Context) {
    private val dir = File(ctx.filesDir, "chats").apply { mkdirs() }
    private val index = File(dir, "index")

    // Prefer a StrongBox-backed wrapper; fall back to TEE if the secure element
    // can't mint the key (probe by actually wrapping once).
    private val wrapper: HardwareKeyWrapper =
        runCatching { KeystoreWrapper(true).also { it.wrap(ByteArray(32)) } }.getOrNull()
            ?: KeystoreWrapper(false)

    private fun blobFile(id: String) = File(dir, "$id.tkc")

    /**
     * Durable, atomic write (L4-01/L4-02): write a pid-tagged temp sibling, fsync it,
     * then rename over the target. `onPause` persistence runs exactly in the window
     * Android kills a backgrounded process, so an in-place `writeBytes` could leave a
     * truncated blob whose AEAD then fails to open — silently losing the WHOLE chat.
     * Temp+fsync+rename makes the update all-or-nothing; the old blob survives a
     * mid-write kill. The temp holds only AEAD-sealed ciphertext (never plaintext).
     */
    private fun writeAtomic(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp.${android.os.Process.myPid()}")
        FileOutputStream(tmp).use { fos ->
            fos.write(bytes)
            fos.fd.sync() // flush data+metadata to stable storage before the rename
        }
        if (!tmp.renameTo(target)) {
            // Some filesystems refuse rename-over-existing; retry after unlinking.
            target.delete()
            if (!tmp.renameTo(target)) {
                tmp.delete()
                throw IOException("atomic write failed for ${target.name}")
            }
        }
    }

    /** Persist one kept chat (meta + history). Ephemeral chats must not call this. */
    fun save(meta: ChatMeta, history: List<ChatMsg>) {
        // meta.encode()/msg.encode() never contain a raw '\n' (the codec escapes
        // newlines), so a single '\n' cleanly separates meta from the history blob.
        val plain = (meta.encode() + "\n" + ChatMsg.encodeList(history)).toByteArray(Charsets.UTF_8)
        try {
            val sealed = sealSecret(plain, null, wrapper)
            writeAtomic(blobFile(meta.id), sealed)
            writeIndex((readIndex() + meta.id).distinct())
        } finally {
            // L4-04: wipe the decrypted history plaintext from the managed heap as
            // soon as it is sealed, so it doesn't linger for a heap dump / cold-boot.
            plain.fill(0)
        }
    }

    /** Load one chat's (meta, history), or null if missing/corrupt. */
    fun load(id: String): Pair<ChatMeta, List<ChatMsg>>? = runCatching {
        val text = unsealSecret(blobFile(id).readBytes(), null, wrapper).toString(Charsets.UTF_8)
        val nl = text.indexOf('\n')
        ChatMeta.decode(text.substring(0, nl)) to ChatMsg.decodeList(text.substring(nl + 1))
    }.getOrNull()

    /** All kept chat ids whose blob still exists. */
    fun ids(): List<String> = readIndex().filter { blobFile(it).exists() }

    fun delete(id: String) {
        blobFile(id).delete()
        writeIndex(readIndex() - id)
    }

    private fun readIndex(): List<String> =
        if (index.exists()) index.readText().split("\n").filter { it.isNotBlank() } else emptyList()

    private fun writeIndex(ids: List<String>) =
        writeAtomic(index, ids.joinToString("\n").toByteArray(Charsets.UTF_8))
}
