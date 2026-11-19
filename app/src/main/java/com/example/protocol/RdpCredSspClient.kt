package com.example.protocol

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.SSLSocket
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.digests.MD4Digest
import org.bouncycastle.crypto.engines.RC4Engine
import org.bouncycastle.crypto.params.KeyParameter

/**
 * Pure-Kotlin MS-CSSP (CredSSP v3 & v6) + MS-NLMP (NTLMv2 with Extended Session Security,
 * MIC, and RFC 5929 TLS Channel Bindings) for Windows 10/11 & Windows Server RDP NLA.
 */
object RdpCredSspClient {

  private const val CLIENT_CREDSSP_VERSION = 6
  private val NTLM_SIGNATURE = byteArrayOf('N'.code.toByte(), 'T'.code.toByte(), 'L'.code.toByte(), 'M'.code.toByte(), 'S'.code.toByte(), 'S'.code.toByte(), 'P'.code.toByte(), 0)

  private const val NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
  private const val NTLMSSP_REQUEST_TARGET = 0x00000004
  private const val NTLMSSP_NEGOTIATE_SIGN = 0x00000010
  private const val NTLMSSP_NEGOTIATE_SEAL = 0x00000020
  private const val NTLMSSP_NEGOTIATE_NTLM = 0x00000200
  private const val NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
  private const val NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
  private const val NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000
  private const val NTLMSSP_NEGOTIATE_VERSION = 0x02000000
  private const val NTLMSSP_NEGOTIATE_128 = 0x20000000
  private const val NTLMSSP_NEGOTIATE_KEY_EXCH = 0x40000000
  private const val NTLMSSP_NEGOTIATE_56 = -0x80000000 // 0x80000000

  private const val CLIENT_TO_SERVER_HASH_MAGIC = "CredSSP Client-To-Server Binding Hash\u0000"
  private const val SERVER_TO_CLIENT_HASH_MAGIC = "CredSSP Server-To-Client Binding Hash\u0000"

  fun authenticate(
    sslSocket: SSLSocket,
    input: DataInputStream,
    output: DataOutputStream,
    rawUsername: String,
    password: String,
    explicitDomain: String,
    log: (String) -> Unit,
  ) {
    val (domain, username) = resolveDomainAndUser(rawUsername, explicitDomain)
    if (username.isBlank()) {
      throw SecurityException("RDP NLA requires a username. Edit the host profile and enter your Windows username and password.")
    }

    val peerCert = sslSocket.session.peerCertificates.firstOrNull() as? X509Certificate
      ?: throw SecurityException("RDP server did not present an X.509 TLS certificate for CredSSP binding.")

    // MS-CSSP §2.2.1: raw BIT STRING bytes of subjectPublicKey (without DER tag/length/unused-bits byte)
    val serverPublicKeyBytes = SubjectPublicKeyInfo.getInstance(peerCert.publicKey.encoded).publicKeyData.bytes

    // 1. Send TSRequest(version=6, negoTokens=[NTLM Type 1])
    val type1 = buildNtlmNegotiateMessage()
    writeTsRequest(output, version = CLIENT_CREDSSP_VERSION, negoToken = type1)
    log("CredSSP: Sent NTLM Negotiate (v$CLIENT_CREDSSP_VERSION)")

    // 2. Receive TSRequest(version, negoTokens=[NTLM Type 2])
    val resp1 = readTsRequest(input)
    resp1.errorCode?.let { throw SecurityException(describeNtStatus(it)) }
    val effectiveVersion = minOf(CLIENT_CREDSSP_VERSION, resp1.version.coerceAtLeast(2))
    val type2 = resp1.negoToken
      ?: throw SecurityException("CredSSP server did not return an NTLM Challenge token.")
    val challenge = parseNtlmChallengeMessage(type2)
    log("CredSSP: Received NTLM Challenge (negotiated CredSSP v$effectiveVersion)")

    // 3. Build NTLM Type 3 (NTLMv2 + MIC + RFC 5929 Channel Bindings) & derive Seal/Sign keys
    val ntlmResult = buildNtlmAuthenticateMessage(
      type1 = type1,
      type2 = type2,
      challenge = challenge,
      domain = domain,
      username = username,
      password = password,
      peerCert = peerCert,
    )

    // 4. Encrypt pubKeyAuth (CredSSP v5/v6 uses SHA-256 binding hash with 32-byte clientNonce; v2..v4 encrypts raw pubKey)
    val clientNonce: ByteArray? = if (effectiveVersion >= 5) {
      ByteArray(32).also { SecureRandom().nextBytes(it) }
    } else null

    val pubKeyPlain = if (clientNonce != null) {
      computeCredSspBindingHash(CLIENT_TO_SERVER_HASH_MAGIC, clientNonce, serverPublicKeyBytes)
    } else {
      serverPublicKeyBytes
    }
    val pubKeyAuth = ntlmResult.sealClientMessage(pubKeyPlain)

    writeTsRequest(
      out = output,
      version = effectiveVersion,
      negoToken = ntlmResult.type3Bytes,
      pubKeyAuth = pubKeyAuth,
      clientNonce = clientNonce,
    )
    log("CredSSP: Sent NTLMv2 Authenticate + pubKeyAuth for '${if (domain.isNotEmpty()) "$domain\\$username" else username}'")

    // 5. Receive server pubKeyAuth verification
    val resp2 = readTsRequest(input)
    resp2.errorCode?.let { throw SecurityException(describeNtStatus(it)) }
    val serverPubKeyAuth = resp2.pubKeyAuth
      ?: throw SecurityException("CredSSP authentication rejected by host (missing server pubKeyAuth). Check your username and password.")
    val decryptedServerPubKey = ntlmResult.unsealServerMessage(serverPubKeyAuth)

    val expectedServerPubKey = if (clientNonce != null) {
      computeCredSspBindingHash(SERVER_TO_CLIENT_HASH_MAGIC, clientNonce, serverPublicKeyBytes)
    } else {
      serverPublicKeyBytes.copyOf().also { if (it.isNotEmpty()) it[0] = (it[0].toInt() + 1).toByte() }
    }
    if (!decryptedServerPubKey.contentEquals(expectedServerPubKey)) {
      throw SecurityException("CredSSP server public key binding verification failed.")
    }

    // 6. Send encrypted TSCredentials (TSPasswordCreds) in authInfo
    val tsCredentialsDer = encodeTsPasswordCredentials(domain, username, password)
    val authInfo = ntlmResult.sealClientMessage(tsCredentialsDer)
    writeTsRequest(
      out = output,
      version = effectiveVersion,
      authInfo = authInfo,
    )
    log("CredSSP/NLA authentication succeeded!")
  }

  private fun resolveDomainAndUser(rawUsername: String, explicitDomain: String): Pair<String, String> {
    val cleanUser = rawUsername.trim()
    val cleanDomain = explicitDomain.trim()
    if (cleanDomain.isNotEmpty()) return cleanDomain to cleanUser
    val backslashIdx = cleanUser.indexOf('\\')
    if (backslashIdx > 0 && backslashIdx < cleanUser.length - 1) {
      return cleanUser.substring(0, backslashIdx) to cleanUser.substring(backslashIdx + 1)
    }
    return "" to cleanUser
  }

  // --- NTLMv2 Message Construction & Cryptography (MS-NLMP) ---

  private data class NtlmChallenge(
    val serverChallenge: ByteArray,
    val flags: Int,
    val targetInfo: ByteArray,
  )

  private class NtlmSessionContext(
    val type3Bytes: ByteArray,
    private val clientSignKey: ByteArray,
    private val serverSignKey: ByteArray,
    private val clientSealRc4: RC4Engine,
    private val serverSealRc4: RC4Engine,
    private val negotiatedKeyExch: Boolean,
  ) {
    private var clientSeqNum: Int = 0
    private var serverSeqNum: Int = 0

    fun sealClientMessage(plaintext: ByteArray): ByteArray {
      val seq = clientSeqNum++
      val sealed = rc4Process(clientSealRc4, plaintext)
      val sig = computeNtlmV2Signature(clientSignKey, clientSealRc4, seq, plaintext, negotiatedKeyExch)
      return sig + sealed
    }

    fun unsealServerMessage(wrapped: ByteArray): ByteArray {
      if (wrapped.size < 16) throw SecurityException("Invalid CredSSP wrapped message length (${wrapped.size})")
      val seq = serverSeqNum++
      val ciphertext = wrapped.copyOfRange(16, wrapped.size)
      val plaintext = rc4Process(serverSealRc4, ciphertext)
      // Advance server RC4 keystream by 8 bytes to match the encrypted checksum in the signature
      val expectedSig = computeNtlmV2Signature(serverSignKey, serverSealRc4, seq, plaintext, negotiatedKeyExch)
      val actualSig = wrapped.copyOfRange(0, 16)
      if (!expectedSig.contentEquals(actualSig)) {
        throw SecurityException("CredSSP NTLM message integrity check failed.")
      }
      return plaintext
    }
  }

  private fun buildNtlmNegotiateMessage(): ByteArray {
    val flags = NTLMSSP_NEGOTIATE_UNICODE or
      NTLMSSP_REQUEST_TARGET or
      NTLMSSP_NEGOTIATE_SIGN or
      NTLMSSP_NEGOTIATE_SEAL or
      NTLMSSP_NEGOTIATE_NTLM or
      NTLMSSP_NEGOTIATE_ALWAYS_SIGN or
      NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY or
      NTLMSSP_NEGOTIATE_VERSION or
      NTLMSSP_NEGOTIATE_128 or
      NTLMSSP_NEGOTIATE_KEY_EXCH or
      NTLMSSP_NEGOTIATE_56

    return ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN).apply {
      put(NTLM_SIGNATURE) // 0..7
      putInt(1)           // 8..11: MessageType = 1
      putInt(flags)       // 12..15: NegotiateFlags
      putShort(0); putShort(0); putInt(0) // 16..23: DomainNameFields
      putShort(0); putShort(0); putInt(0) // 24..31: WorkstationFields
      // 32..39: Version (Windows 10 / 6.1.7601, NTLMRevisionCurrent=15)
      put(6); put(1); putShort(7601); put(0); put(0); put(0); put(15)
    }.array()
  }

  private fun parseNtlmChallengeMessage(data: ByteArray): NtlmChallenge {
    if (data.size < 32 || !data.copyOfRange(0, 8).contentEquals(NTLM_SIGNATURE)) {
      throw SecurityException("Invalid NTLM Challenge message signature")
    }
    val bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
    bb.position(8)
    val msgType = bb.int
    if (msgType != 2) throw SecurityException("Expected NTLM Type 2 Challenge, got type $msgType")
    bb.position(20)
    val flags = bb.int
    val serverChallenge = ByteArray(8).also { bb.get(it) }
    var targetInfo = ByteArray(0)
    if (data.size >= 48 && (flags and NTLMSSP_NEGOTIATE_TARGET_INFO) != 0) {
      bb.position(40)
      val tiLen = bb.short.toInt() and 0xFFFF
      bb.short // maxLen
      val tiOffset = bb.int
      if (tiLen > 0 && tiOffset >= 0 && tiOffset + tiLen <= data.size) {
        targetInfo = data.copyOfRange(tiOffset, tiOffset + tiLen)
      }
    }
    return NtlmChallenge(serverChallenge = serverChallenge, flags = flags, targetInfo = targetInfo)
  }

  private fun buildNtlmAuthenticateMessage(
    type1: ByteArray,
    type2: ByteArray,
    challenge: NtlmChallenge,
    domain: String,
    username: String,
    password: String,
    peerCert: X509Certificate,
  ): NtlmSessionContext {
    val domainBytes = domain.toByteArray(StandardCharsets.UTF_16LE)
    val userBytes = username.toByteArray(StandardCharsets.UTF_16LE)
    val workstationBytes = "BASTION".toByteArray(StandardCharsets.UTF_16LE)

    // 1. NTOWFv2 = HMAC_MD5(MD4(UTF16LE(password)), UTF16LE(user.uppercase() + domain))
    val ntHash = md4(password.toByteArray(StandardCharsets.UTF_16LE))
    val identityBytes = (username.uppercase(java.util.Locale.ROOT) + domain).toByteArray(StandardCharsets.UTF_16LE)
    val responseKeyNt = hmacMd5(ntHash, identityBytes)

    // 2. Patch TargetInfo with MsvAvFlags (MIC_PRESENT = 0x02) + RFC 5929 Channel Bindings (MsvAvChannelBindings = 0x0A)
    val (timestampBytes, hasServerTimestamp, modifiedTargetInfo) = prepareTargetInfo(challenge.targetInfo, peerCert)

    val clientChallenge = ByteArray(8).also { SecureRandom().nextBytes(it) }
    val clientBlob = ByteArrayOutputStream().apply {
      write(byteArrayOf(0x01, 0x01, 0x00, 0x00)) // RespType=1, HiRespType=1, Reserved1=0
      write(byteArrayOf(0x00, 0x00, 0x00, 0x00)) // Reserved2=0
      write(timestampBytes)                       // TimeStamp (8 bytes)
      write(clientChallenge)                      // ChallengeFromClient (8 bytes)
      write(byteArrayOf(0x00, 0x00, 0x00, 0x00)) // Reserved3=0
      write(modifiedTargetInfo)                   // AvPairs ending with MsvAvEOL
      write(byteArrayOf(0x00, 0x00, 0x00, 0x00)) // Trailing 4 zero bytes
    }.toByteArray()

    val ntProofStr = hmacMd5(responseKeyNt, challenge.serverChallenge + clientBlob)
    val ntChallengeResponse = ntProofStr + clientBlob
    val lmChallengeResponse = if (hasServerTimestamp) {
      ByteArray(24) // MS-NLMP §3.1.5.1.2: zero LM response when MsvAvTimestamp is present
    } else {
      hmacMd5(responseKeyNt, challenge.serverChallenge + clientChallenge) + clientChallenge
    }

    val sessionBaseKey = hmacMd5(responseKeyNt, ntProofStr)
    val keyExchangeKey = sessionBaseKey
    val useKeyExch = (challenge.flags and NTLMSSP_NEGOTIATE_KEY_EXCH) != 0

    val exportedSessionKey: ByteArray
    val encryptedSessionKey: ByteArray
    if (useKeyExch) {
      exportedSessionKey = ByteArray(16).also { SecureRandom().nextBytes(it) }
      encryptedSessionKey = rc4OneShot(keyExchangeKey, exportedSessionKey)
    } else {
      exportedSessionKey = keyExchangeKey
      encryptedSessionKey = ByteArray(0)
    }

    val negFlags = NTLMSSP_NEGOTIATE_UNICODE or
      NTLMSSP_REQUEST_TARGET or
      NTLMSSP_NEGOTIATE_SIGN or
      NTLMSSP_NEGOTIATE_SEAL or
      NTLMSSP_NEGOTIATE_NTLM or
      NTLMSSP_NEGOTIATE_ALWAYS_SIGN or
      NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY or
      NTLMSSP_NEGOTIATE_TARGET_INFO or
      NTLMSSP_NEGOTIATE_VERSION or
      (if ((challenge.flags and NTLMSSP_NEGOTIATE_128) != 0) NTLMSSP_NEGOTIATE_128 else 0) or
      (if ((challenge.flags and NTLMSSP_NEGOTIATE_56) != 0) NTLMSSP_NEGOTIATE_56 else 0) or
      (if (useKeyExch) NTLMSSP_NEGOTIATE_KEY_EXCH else 0)

    // Header (64) + Version (8) + MIC (16) = 88 bytes
    val headerLen = 88
    var offset = headerLen
    val domainOffset = offset; offset += domainBytes.size
    val userOffset = offset; offset += userBytes.size
    val wsOffset = offset; offset += workstationBytes.size
    val lmOffset = offset; offset += lmChallengeResponse.size
    val ntOffset = offset; offset += ntChallengeResponse.size
    val keyOffset = offset; offset += encryptedSessionKey.size

    val type3 = ByteBuffer.allocate(offset).order(ByteOrder.LITTLE_ENDIAN).apply {
      put(NTLM_SIGNATURE)                                              // 0..7
      putInt(3)                                                        // 8..11: MessageType = 3
      putSecBuf(lmChallengeResponse.size, lmOffset)                    // 12..19
      putSecBuf(ntChallengeResponse.size, ntOffset)                    // 20..27
      putSecBuf(domainBytes.size, domainOffset)                        // 28..35
      putSecBuf(userBytes.size, userOffset)                            // 36..43
      putSecBuf(workstationBytes.size, wsOffset)                       // 44..51
      putSecBuf(encryptedSessionKey.size, keyOffset)                   // 52..59
      putInt(negFlags)                                                 // 60..63
      put(6); put(1); putShort(7601); put(0); put(0); put(0); put(15)  // 64..71: Version
      put(ByteArray(16))                                               // 72..87: MIC placeholder
      put(domainBytes)
      put(userBytes)
      put(workstationBytes)
      put(lmChallengeResponse)
      put(ntChallengeResponse)
      put(encryptedSessionKey)
    }.array()

    // Compute MIC = HMAC_MD5(exportedSessionKey, Type1 || Type2 || Type3_with_zero_MIC)
    val mic = hmacMd5(exportedSessionKey, type1 + type2 + type3)
    System.arraycopy(mic, 0, type3, 72, 16)

    // Derive NTLM v2 Extended Session Security Sign & Seal keys
    val clientSignKey = md5(exportedSessionKey + "session key to client-to-server signing key magic constant\u0000".toByteArray(StandardCharsets.US_ASCII))
    val serverSignKey = md5(exportedSessionKey + "session key to server-to-client signing key magic constant\u0000".toByteArray(StandardCharsets.US_ASCII))
    val clientSealKey = md5(exportedSessionKey + "session key to client-to-server sealing key magic constant\u0000".toByteArray(StandardCharsets.US_ASCII))
    val serverSealKey = md5(exportedSessionKey + "session key to server-to-client sealing key magic constant\u0000".toByteArray(StandardCharsets.US_ASCII))

    val clientRc4 = RC4Engine().apply { init(true, KeyParameter(clientSealKey)) }
    val serverRc4 = RC4Engine().apply { init(false, KeyParameter(serverSealKey)) }

    return NtlmSessionContext(
      type3Bytes = type3,
      clientSignKey = clientSignKey,
      serverSignKey = serverSignKey,
      clientSealRc4 = clientRc4,
      serverSealRc4 = serverRc4,
      negotiatedKeyExch = useKeyExch,
    )
  }

  private fun prepareTargetInfo(
    rawTargetInfo: ByteArray,
    peerCert: X509Certificate,
  ): Triple<ByteArray, Boolean, ByteArray> {
    var serverTimestamp: ByteArray? = null
    var existingFlags = 0
    val preservedPairs = ByteArrayOutputStream()

    var pos = 0
    while (pos + 4 <= rawTargetInfo.size) {
      val avId = (rawTargetInfo[pos].toInt() and 0xFF) or ((rawTargetInfo[pos + 1].toInt() and 0xFF) shl 8)
      val avLen = (rawTargetInfo[pos + 2].toInt() and 0xFF) or ((rawTargetInfo[pos + 3].toInt() and 0xFF) shl 8)
      pos += 4
      if (avId == 0x0000) break // MsvAvEOL
      if (pos + avLen > rawTargetInfo.size) break
      val value = rawTargetInfo.copyOfRange(pos, pos + avLen)
      pos += avLen

      when (avId) {
        0x0007 -> { // MsvAvTimestamp
          if (value.size == 8) serverTimestamp = value
          writeAvPair(preservedPairs, avId, value)
        }
        0x0006 -> { // MsvAvFlags
          if (value.size == 4) {
            existingFlags = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).int
          }
        }
        0x000A -> { /* Replaced below with computed RFC 5929 CBT */ }
        else -> writeAvPair(preservedPairs, avId, value)
      }
    }

    // Set MIC_PRESENT (0x00000002) in MsvAvFlags
    val flagsBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
      .putInt(existingFlags or 0x00000002)
      .array()
    writeAvPair(preservedPairs, 0x0006, flagsBytes)

    // RFC 5929 tls-server-end-point Channel Binding hash for Extended Protection for Authentication (EPA)
    val cbtHash = computeChannelBindingHash(peerCert)
    writeAvPair(preservedPairs, 0x000A, cbtHash)

    // MsvAvEOL
    writeAvPair(preservedPairs, 0x0000, ByteArray(0))

    val hasServerTs = serverTimestamp != null
    val finalTs = serverTimestamp ?: ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .putLong((System.currentTimeMillis() + 11644473600000L) * 10_000L)
      .array()

    return Triple(finalTs, hasServerTs, preservedPairs.toByteArray())
  }

  private fun computeChannelBindingHash(cert: X509Certificate): ByteArray {
    // RFC 5929 §4.1: SHA-256 (or matching cert hash if SHA-384/SHA-512) of DER cert
    val sigAlg = cert.sigAlgName.uppercase()
    val digestAlg = when {
      sigAlg.contains("SHA384") -> "SHA-384"
      sigAlg.contains("SHA512") -> "SHA-512"
      else -> "SHA-256"
    }
    val certHash = MessageDigest.getInstance(digestAlg).digest(cert.encoded)
    val appData = "tls-server-end-point:".toByteArray(StandardCharsets.US_ASCII) + certHash

    // gss_channel_bindings_struct: 16 zero bytes (initiator/acceptor addrtype+len) + uint32 LE appData.size + appData
    val struct = ByteBuffer.allocate(20 + appData.size).order(ByteOrder.LITTLE_ENDIAN).apply {
      putInt(0); putInt(0); putInt(0); putInt(0)
      putInt(appData.size)
      put(appData)
    }.array()
    return md5(struct)
  }

  private fun writeAvPair(out: ByteArrayOutputStream, avId: Int, value: ByteArray) {
    out.write(avId and 0xFF); out.write((avId shr 8) and 0xFF)
    out.write(value.size and 0xFF); out.write((value.size shr 8) and 0xFF)
    out.write(value)
  }

  private fun ByteBuffer.putSecBuf(len: Int, offset: Int) {
    putShort(len.toShort())
    putShort(len.toShort())
    putInt(offset)
  }

  private fun computeNtlmV2Signature(
    signKey: ByteArray,
    sealRc4: RC4Engine,
    seqNum: Int,
    plaintext: ByteArray,
    encryptChecksum: Boolean,
  ): ByteArray {
    val seqBytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(seqNum).array()
    val rawChecksum = hmacMd5(signKey, seqBytes + plaintext).copyOf(8)
    val checksum = if (encryptChecksum) rc4Process(sealRc4, rawChecksum) else rawChecksum
    return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
      putInt(1) // Version = 1
      put(checksum)
      putInt(seqNum)
    }.array()
  }

  private fun computeCredSspBindingHash(magic: String, clientNonce: ByteArray, serverPubKey: ByteArray): ByteArray {
    val md = MessageDigest.getInstance("SHA-256")
    md.update(magic.toByteArray(StandardCharsets.US_ASCII))
    md.update(clientNonce)
    md.update(serverPubKey)
    return md.digest()
  }

  private fun md4(data: ByteArray): ByteArray {
    val digest = MD4Digest()
    digest.update(data, 0, data.size)
    return ByteArray(digest.digestSize).also { digest.doFinal(it, 0) }
  }

  private fun md5(data: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(data)

  private fun hmacMd5(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacMD5")
    mac.init(SecretKeySpec(key, "HmacMD5"))
    return mac.doFinal(data)
  }

  private fun rc4OneShot(key: ByteArray, data: ByteArray): ByteArray {
    val rc4 = RC4Engine()
    rc4.init(true, KeyParameter(key))
    return rc4Process(rc4, data)
  }

  private fun rc4Process(rc4: RC4Engine, data: ByteArray): ByteArray {
    val out = ByteArray(data.size)
    rc4.processBytes(data, 0, data.size, out, 0)
    return out
  }

  // --- ASN.1 DER Codec for CredSSP TSRequest & TSCredentials ---

  private data class TsRequestMessage(
    val version: Int,
    val negoToken: ByteArray?,
    val authInfo: ByteArray?,
    val pubKeyAuth: ByteArray?,
    val errorCode: Int?,
  )

  private fun encodeTsPasswordCredentials(domain: String, username: String, password: String): ByteArray {
    val domField = derExplicit(0, derOctetString(domain.toByteArray(StandardCharsets.UTF_16LE)))
    val usrField = derExplicit(1, derOctetString(username.toByteArray(StandardCharsets.UTF_16LE)))
    val pwdField = derExplicit(2, derOctetString(password.toByteArray(StandardCharsets.UTF_16LE)))
    val tsPasswordCreds = derSequence(domField + usrField + pwdField)

    val credType = derExplicit(0, derInteger(1)) // 1 = password credentials
    val credsOctet = derExplicit(1, derOctetString(tsPasswordCreds))
    return derSequence(credType + credsOctet)
  }

  private fun writeTsRequest(
    out: DataOutputStream,
    version: Int,
    negoToken: ByteArray? = null,
    authInfo: ByteArray? = null,
    pubKeyAuth: ByteArray? = null,
    clientNonce: ByteArray? = null,
  ) {
    val body = ByteArrayOutputStream()
    body.write(derExplicit(0, derInteger(version)))
    if (negoToken != null) {
      val item = derSequence(derExplicit(0, derOctetString(negoToken)))
      body.write(derExplicit(1, derSequence(item)))
    }
    if (authInfo != null) {
      body.write(derExplicit(2, derOctetString(authInfo)))
    }
    if (pubKeyAuth != null) {
      body.write(derExplicit(3, derOctetString(pubKeyAuth)))
    }
    if (clientNonce != null) {
      body.write(derExplicit(5, derOctetString(clientNonce)))
    }
    val packet = derSequence(body.toByteArray())
    out.write(packet)
    out.flush()
  }

  private fun readTsRequest(input: DataInputStream): TsRequestMessage {
    val tag = input.readUnsignedByte()
    if (tag != 0x30) {
      throw SecurityException("Unexpected CredSSP ASN.1 tag 0x${tag.toString(16)} (expected SEQUENCE 0x30)")
    }
    val contentLen = readDerLengthFromStream(input)
    val content = ByteArray(contentLen).also { input.readFully(it) }

    var version = 2
    var negoToken: ByteArray? = null
    var authInfo: ByteArray? = null
    var pubKeyAuth: ByteArray? = null
    var errorCode: Int? = null

    val buf = ByteBuffer.wrap(content)
    while (buf.hasRemaining()) {
      val fieldTag = buf.get().toInt() and 0xFF
      val fieldLen = readDerLength(buf)
      val fieldBytes = ByteArray(fieldLen).also { buf.get(it) }
      when (fieldTag) {
        0xA0 -> version = parseDerInteger(fieldBytes)
        0xA1 -> negoToken = parseFirstNegoToken(fieldBytes)
        0xA2 -> authInfo = parseDerOctetString(fieldBytes)
        0xA3 -> pubKeyAuth = parseDerOctetString(fieldBytes)
        0xA4 -> errorCode = parseDerInteger(fieldBytes)
      }
    }
    return TsRequestMessage(version, negoToken, authInfo, pubKeyAuth, errorCode)
  }

  private fun parseFirstNegoToken(negoDataBytes: ByteArray): ByteArray? {
    val outer = ByteBuffer.wrap(negoDataBytes)
    if (!outer.hasRemaining() || (outer.get().toInt() and 0xFF) != 0x30) return null
    val seqLen = readDerLength(outer)
    if (seqLen > outer.remaining()) return null
    if (!outer.hasRemaining() || (outer.get().toInt() and 0xFF) != 0x30) return null
    val itemLen = readDerLength(outer)
    if (itemLen > outer.remaining()) return null
    if (!outer.hasRemaining() || (outer.get().toInt() and 0xFF) != 0xA0) return null
    val ctxLen = readDerLength(outer)
    val octBytes = ByteArray(ctxLen).also { outer.get(it) }
    return parseDerOctetString(octBytes)
  }

  private fun parseDerOctetString(bytes: ByteArray): ByteArray {
    val buf = ByteBuffer.wrap(bytes)
    val tag = buf.get().toInt() and 0xFF
    if (tag != 0x04) throw SecurityException("Expected DER OCTET STRING (0x04), got 0x${tag.toString(16)}")
    val len = readDerLength(buf)
    return ByteArray(len).also { buf.get(it) }
  }

  private fun parseDerInteger(bytes: ByteArray): Int {
    val buf = ByteBuffer.wrap(bytes)
    val tag = buf.get().toInt() and 0xFF
    if (tag != 0x02) throw SecurityException("Expected DER INTEGER (0x02), got 0x${tag.toString(16)}")
    val len = readDerLength(buf)
    var value = 0
    for (i in 0 until len) {
      value = (value shl 8) or (buf.get().toInt() and 0xFF)
    }
    return value
  }

  private fun readDerLengthFromStream(input: DataInputStream): Int {
    val first = input.readUnsignedByte()
    if ((first and 0x80) == 0) return first
    val numBytes = first and 0x7F
    var len = 0
    repeat(numBytes) { len = (len shl 8) or input.readUnsignedByte() }
    return len
  }

  private fun readDerLength(buf: ByteBuffer): Int {
    val first = buf.get().toInt() and 0xFF
    if ((first and 0x80) == 0) return first
    val numBytes = first and 0x7F
    var len = 0
    repeat(numBytes) { len = (len shl 8) or (buf.get().toInt() and 0xFF) }
    return len
  }

  private fun derSequence(content: ByteArray): ByteArray = derTag(0x30, content)
  private fun derExplicit(ctxTag: Int, content: ByteArray): ByteArray = derTag(0xA0 or ctxTag, content)
  private fun derOctetString(content: ByteArray): ByteArray = derTag(0x04, content)

  private fun derInteger(v: Int): ByteArray {
    val bytes = if (v in 0..127) {
      byteArrayOf(v.toByte())
    } else if (v in 128..32767) {
      byteArrayOf(((v shr 8) and 0xFF).toByte(), (v and 0xFF).toByte())
    } else {
      ByteBuffer.allocate(4).putInt(v).array()
    }
    return derTag(0x02, bytes)
  }

  private fun derTag(tag: Int, content: ByteArray): ByteArray {
    val out = ByteArrayOutputStream()
    out.write(tag)
    val len = content.size
    when {
      len < 0x80 -> out.write(len)
      len < 0x100 -> { out.write(0x81); out.write(len) }
      len < 0x10000 -> { out.write(0x82); out.write((len shr 8) and 0xFF); out.write(len and 0xFF) }
      else -> {
        out.write(0x83)
        out.write((len shr 16) and 0xFF); out.write((len shr 8) and 0xFF); out.write(len and 0xFF)
      }
    }
    out.write(content)
    return out.toByteArray()
  }

  private fun describeNtStatus(code: Int): String = when (code) {
    -0x3FFFFF93 /* 0xC000006D */ -> "NLA Logon failed: invalid username or password (STATUS_LOGON_FAILURE)."
    -0x3FFFFF92 /* 0xC000006E */ -> "NLA Account restriction prevented logon (STATUS_ACCOUNT_RESTRICTION)."
    -0x3FFFFF8F /* 0xC0000071 */ -> "NLA Password expired (STATUS_PASSWORD_EXPIRED)."
    -0x3FFFFF8E /* 0xC0000072 */ -> "NLA Account disabled (STATUS_ACCOUNT_DISABLED)."
    -0x3FFFFDC8 /* 0xC0000234 */ -> "NLA Account locked out (STATUS_ACCOUNT_LOCKED_OUT)."
    -0x3FFFFEA5 /* 0xC000015B */ -> "NLA Logon type not granted for this user (add user to Remote Desktop Users)."
    else -> "CredSSP/NLA authentication failed (NTSTATUS 0x${Integer.toHexString(code).uppercase()})."
  }
}
