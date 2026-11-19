package com.example.crypto

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbManager
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Build
import android.util.Base64
import com.example.data.model.Fido2KeyHandlePayload
import com.example.data.model.KeyType
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

data class Fido2EnrollmentResult(
  val keyType: KeyType,
  val publicKeyOpenSsh: String,
  val fingerprintSha256: String,
  val payload: Fido2KeyHandlePayload,
  val transportLabel: String,
)

data class Fido2AssertionResult(
  val rawSignature: ByteArray,
  val flags: Byte,
  val signCount: Long,
)

/**
 * Pure-Kotlin FIDO2 CTAP2 engine supporting USB-C HID (CTAPHID) and NFC ISO-DEP
 * for OpenSSH `sk-ssh-ed25519@openssh.com` (COSE -8) and `sk-ecdsa-sha2-nistp256@openssh.com` (COSE -7).
 */
object Fido2Ctap2Engine {
  private val FIDO_AID = byteArrayOf(0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01)
  private const val ACTION_USB_PERMISSION = "com.example.bastionshell.USB_FIDO_PERMISSION"
  private const val CTAP2_MAKE_CREDENTIAL: Byte = 0x01
  private const val CTAP2_GET_ASSERTION: Byte = 0x02
  private const val CTAP2_CLIENT_PIN: Byte = 0x06

  interface CtapTransport : AutoCloseable {
    val label: String
    fun transceiveCtap2(commandByte: Byte, cborPayload: ByteArray): ByteArray
  }

  // --- USB-C HID (CTAPHID) Transport ---

  private fun findFidoHidInterface(device: UsbDevice): Triple<android.hardware.usb.UsbInterface, UsbEndpoint, UsbEndpoint>? {
    var fallback: Triple<android.hardware.usb.UsbInterface, UsbEndpoint, UsbEndpoint>? = null
    for (idx in 0 until device.interfaceCount) {
      val intf = device.getInterface(idx)
      if (intf.interfaceClass != UsbConstants.USB_CLASS_HID) continue
      var epIn: UsbEndpoint? = null
      var epOut: UsbEndpoint? = null
      for (epIdx in 0 until intf.endpointCount) {
        val ep = intf.getEndpoint(epIdx)
        if (ep.type == UsbConstants.USB_ENDPOINT_XFER_INT) {
          if (ep.direction == UsbConstants.USB_DIR_IN && epIn == null) epIn = ep
          else if (ep.direction == UsbConstants.USB_DIR_OUT && epOut == null) epOut = ep
        }
      }
      if (epIn != null && epOut != null) {
        val candidate = Triple(intf, epIn, epOut)
        // Prefer FIDO CTAPHID interface (subClass=0, protocol=0) over boot keyboard/mouse HID interfaces
        if (intf.interfaceSubclass == 0 && intf.interfaceProtocol == 0) {
          return candidate
        }
        if (fallback == null) fallback = candidate
      }
    }
    return fallback
  }

  fun findConnectedFidoUsbDevice(context: Context): UsbDevice? {
    val usbManager = context.getSystemService(Context.USB_SERVICE) as? UsbManager ?: return null
    return usbManager.deviceList.values.firstOrNull { device ->
      findFidoHidInterface(device) != null
    }
  }

  suspend fun openUsbTransport(context: Context, device: UsbDevice): CtapTransport = withContext(Dispatchers.IO) {
    val appContext = context.applicationContext
    val usbManager = appContext.getSystemService(Context.USB_SERVICE) as UsbManager
    if (!usbManager.hasPermission(device)) {
      val granted = requestUsbPermission(appContext, usbManager, device)
      if (!granted) throw SecurityException("USB permission denied for FIDO2 security key.")
    }
    val (hidInterface, inEp, outEp) = findFidoHidInterface(device)
      ?: throw IllegalStateException("No FIDO2 CTAPHID interface (IN+OUT interrupt endpoints) found on USB device.")

    val conn = usbManager.openDevice(device) ?: throw IllegalStateException("Could not open USB FIDO2 device.")
    if (!conn.claimInterface(hidInterface, true)) {
      conn.close()
      throw IllegalStateException("Could not claim USB FIDO2 HID interface.")
    }
    UsbCtapHidTransport(
      label = device.productName?.takeIf { it.isNotBlank() } ?: "USB-C FIDO2 Key",
      connection = conn,
      usbInterface = hidInterface,
      epIn = inEp,
      epOut = outEp,
    ).apply { initializeChannel() }
  }

  private suspend fun requestUsbPermission(
    context: Context,
    usbManager: UsbManager,
    device: UsbDevice,
  ): Boolean {
    val appContext = context.applicationContext
    val deferred = CompletableDeferred<Boolean>()
    val receiver = object : BroadcastReceiver() {
      override fun onReceive(ctx: Context?, intent: Intent?) {
        if (intent?.action == ACTION_USB_PERMISSION) {
          val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false) ||
            usbManager.hasPermission(device)
          if (!deferred.isCompleted) deferred.complete(granted)
        }
      }
    }
    val filter = IntentFilter(ACTION_USB_PERMISSION)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
    } else {
      @Suppress("DEPRECATION")
      appContext.registerReceiver(receiver, filter)
    }
    try {
      // Android 14+ (API 34+) requires an explicit Intent (with setPackage) when using FLAG_MUTABLE.
      val permissionIntent = Intent(ACTION_USB_PERMISSION).apply {
        setPackage(appContext.packageName)
      }
      val flags = PendingIntent.FLAG_UPDATE_CURRENT or
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0
      val pi = PendingIntent.getBroadcast(appContext, 0, permissionIntent, flags)
      usbManager.requestPermission(device, pi)
      return deferred.await()
    } finally {
      try {
        appContext.unregisterReceiver(receiver)
      } catch (_: Exception) {
      }
    }
  }

  // --- NFC ISO-DEP Transport ---

  fun openNfcTransport(tag: Tag): CtapTransport {
    val isoDep = IsoDep.get(tag) ?: throw IllegalStateException("Tapped NFC tag does not support ISO-DEP FIDO2.")
    isoDep.connect()
    isoDep.timeout = 8000
    val selectCmd = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, FIDO_AID.size.toByte()) + FIDO_AID + byteArrayOf(0x00)
    val resp = isoDep.transceive(selectCmd)
    if (resp.size < 2 || resp[resp.size - 2] != 0x90.toByte() || resp[resp.size - 1] != 0x00.toByte()) {
      isoDep.close()
      throw IllegalStateException("NFC security key did not accept FIDO2 application selection.")
    }
    return NfcIsoDepCtapTransport("NFC FIDO2 Key", isoDep)
  }

  // --- CTAP2 High-Level OpenSSH Operations ---

  fun makeOpenSshCredential(
    transport: CtapTransport,
    preferEd25519: Boolean = true,
    rpId: String = "ssh:",
    userLabel: String = "bastion-shell",
    residentKey: Boolean = false,
    userVerificationRequired: Boolean = false,
    pin: String? = null,
  ): Fido2EnrollmentResult {
    val clientDataHash = MessageDigest.getInstance("SHA-256")
      .digest("bastion-enroll-${System.currentTimeMillis()}".toByteArray(StandardCharsets.UTF_8))
    val userId = ByteArray(16).also { SecureRandom().nextBytes(it) }

    val pinAuth: ByteArray? = if (!pin.isNullOrEmpty()) {
      val token = obtainPinToken(transport, pin)
      hmacSha256(token, clientDataHash).copyOf(16)
    } else null

    val algs = if (preferEd25519) listOf(-8, -7) else listOf(-7, -8)
    val paramsList = algs.map { alg -> mapOf("alg" to alg, "type" to "public-key") }
    val options = mutableMapOf<String, Any>()
    if (residentKey) options["rk"] = true
    if (userVerificationRequired && pinAuth == null) options["uv"] = true

    val reqMap = linkedMapOf<Int, Any>(
      1 to clientDataHash,
      2 to mapOf("id" to rpId, "name" to rpId),
      3 to mapOf("id" to userId, "name" to userLabel, "displayName" to userLabel),
      4 to paramsList,
    )
    if (options.isNotEmpty()) reqMap[7] = options
    if (pinAuth != null) {
      reqMap[8] = pinAuth
      reqMap[9] = 1
    }

    val rawResp = transport.transceiveCtap2(CTAP2_MAKE_CREDENTIAL, CborCodec.encode(reqMap))
    checkCtapStatus(rawResp)
    val decoded = CborCodec.decode(rawResp.copyOfRange(1, rawResp.size)) as? Map<*, *>
      ?: throw IllegalStateException("Invalid CBOR response from MakeCredential")
    val authData = decoded[2] as? ByteArray
      ?: throw IllegalStateException("Missing authData in MakeCredential response")

    return parseAttestedCredential(
      authData = authData,
      rpId = rpId,
      comment = userLabel,
      residentKey = residentKey,
      userVerificationRequired = userVerificationRequired,
      transportLabel = transport.label,
    )
  }

  fun getOpenSshAssertion(
    transport: CtapTransport,
    payload: Fido2KeyHandlePayload,
    sshDataToSign: ByteArray,
    pin: String? = null,
  ): Fido2AssertionResult {
    // OpenSSH protocol: clientDataHash = SHA256(sshDataToSign)
    val clientDataHash = MessageDigest.getInstance("SHA-256").digest(sshDataToSign)
    val credId = Base64.decode(payload.credentialIdBase64, Base64.DEFAULT)

    val pinAuth: ByteArray? = if (!pin.isNullOrEmpty()) {
      val token = obtainPinToken(transport, pin)
      hmacSha256(token, clientDataHash).copyOf(16)
    } else null

    val reqMap = linkedMapOf<Int, Any>(
      1 to payload.rpId,
      2 to clientDataHash,
      3 to listOf(mapOf("id" to credId, "type" to "public-key")),
    )
    val options = mutableMapOf<String, Any>("up" to true)
    if (payload.userVerificationRequired && pinAuth == null) {
      options["uv"] = true
    }
    reqMap[5] = options
    if (pinAuth != null) {
      reqMap[6] = pinAuth
      reqMap[7] = 1
    }

    val rawResp = transport.transceiveCtap2(CTAP2_GET_ASSERTION, CborCodec.encode(reqMap))
    checkCtapStatus(rawResp)
    val decoded = CborCodec.decode(rawResp.copyOfRange(1, rawResp.size)) as? Map<*, *>
      ?: throw IllegalStateException("Invalid CBOR response from GetAssertion")
    val authData = decoded[2] as? ByteArray ?: throw IllegalStateException("Missing authData")
    val signature = decoded[3] as? ByteArray ?: throw IllegalStateException("Missing assertion signature")
    require(authData.size >= 37) { "Authenticator data too short" }

    val flags = authData[32]
    val signCount = ((authData[33].toLong() and 0xFF) shl 24) or
      ((authData[34].toLong() and 0xFF) shl 16) or
      ((authData[35].toLong() and 0xFF) shl 8) or
      (authData[36].toLong() and 0xFF)

    return Fido2AssertionResult(
      rawSignature = signature,
      flags = flags,
      signCount = signCount,
    )
  }

  // --- CTAP2 ClientPIN Protocol v1 (ECDH P-256 + AES-256-CBC) ---

  private fun obtainPinToken(transport: CtapTransport, pin: String): ByteArray {
    // Subcommand 0x02: getKeyAgreement
    val kaReq = mapOf(1 to 1, 2 to 2)
    val kaResp = transport.transceiveCtap2(CTAP2_CLIENT_PIN, CborCodec.encode(kaReq))
    checkCtapStatus(kaResp)
    val kaMap = CborCodec.decode(kaResp.copyOfRange(1, kaResp.size)) as? Map<*, *>
      ?: throw IllegalStateException("Invalid getKeyAgreement response")
    val authCoseKey = kaMap[1] as? Map<*, *>
      ?: throw IllegalStateException("Missing authenticator COSE key")

    val authX = authCoseKey[-2] as ByteArray
    val authY = authCoseKey[-3] as ByteArray

    val kpg = KeyPairGenerator.getInstance("EC")
    kpg.initialize(ECGenParameterSpec("secp256r1"))
    val platformKp = kpg.generateKeyPair()
    val platformPub = platformKp.public as ECPublicKey
    val platX = to32Bytes(platformPub.w.affineX.toByteArray())
    val platY = to32Bytes(platformPub.w.affineY.toByteArray())

    val ecSpec = platformPub.params
    val authPubSpec = ECPublicKeySpec(
      ECPoint(java.math.BigInteger(1, authX), java.math.BigInteger(1, authY)),
      ecSpec,
    )
    val authPubKey = KeyFactory.getInstance("EC").generatePublic(authPubSpec)

    val ka = KeyAgreement.getInstance("ECDH")
    ka.init(platformKp.private)
    ka.doPhase(authPubKey, true)
    val sharedSecret = MessageDigest.getInstance("SHA-256").digest(ka.generateSecret())

    val pinHash16 = MessageDigest.getInstance("SHA-256")
      .digest(pin.toByteArray(StandardCharsets.UTF_8))
      .copyOf(16)
    val cipherEnc = Cipher.getInstance("AES/CBC/NoPadding")
    cipherEnc.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sharedSecret, "AES"), IvParameterSpec(ByteArray(16)))
    val pinHashEnc = cipherEnc.doFinal(pinHash16)

    val platCose = linkedMapOf<Int, Any>(
      1 to 2,
      3 to -25,
      -1 to 1,
      -2 to platX,
      -3 to platY,
    )
    // Subcommand 0x05: getPINToken
    val tokenReq = linkedMapOf<Int, Any>(
      1 to 1,
      2 to 5,
      3 to platCose,
      6 to pinHashEnc,
    )
    val tokenResp = transport.transceiveCtap2(CTAP2_CLIENT_PIN, CborCodec.encode(tokenReq))
    checkCtapStatus(tokenResp)
    val tokenMap = CborCodec.decode(tokenResp.copyOfRange(1, tokenResp.size)) as? Map<*, *>
      ?: throw IllegalStateException("Invalid getPINToken response")
    val encToken = tokenMap[2] as? ByteArray ?: throw IllegalStateException("Missing encrypted PIN token")

    val cipherDec = Cipher.getInstance("AES/CBC/NoPadding")
    cipherDec.init(Cipher.DECRYPT_MODE, SecretKeySpec(sharedSecret, "AES"), IvParameterSpec(ByteArray(16)))
    return cipherDec.doFinal(encToken)
  }

  private fun parseAttestedCredential(
    authData: ByteArray,
    rpId: String,
    comment: String,
    residentKey: Boolean,
    userVerificationRequired: Boolean,
    transportLabel: String,
  ): Fido2EnrollmentResult {
    require(authData.size > 55) { "Attested credential data missing in authenticator response" }
    val credIdLen = ((authData[53].toInt() and 0xFF) shl 8) or (authData[54].toInt() and 0xFF)
    val credId = authData.copyOfRange(55, 55 + credIdLen)
    val coseBytes = authData.copyOfRange(55 + credIdLen, authData.size)
    val coseKey = CborCodec.decode(coseBytes) as? Map<*, *>
      ?: throw IllegalStateException("Failed to decode COSE public key")

    val alg = (coseKey[3] as? Number)?.toInt() ?: -8
    return if (alg == -8) {
      val pubBytes = coseKey[-2] as? ByteArray
        ?: throw IllegalStateException("Missing Ed25519 COSE x-coordinate")
      val blob = SshKeyGenerator.encodeSkEd25519PublicKeyBlob(pubBytes, rpId)
      val openSsh = SshKeyGenerator.formatOpenSshPublicKey("sk-ssh-ed25519@openssh.com", blob, comment)
      val fp = SshKeyGenerator.computeSha256Fingerprint(blob)
      Fido2EnrollmentResult(
        keyType = KeyType.FIDO2_ED25519_SK,
        publicKeyOpenSsh = openSsh,
        fingerprintSha256 = fp,
        payload = Fido2KeyHandlePayload(
          credentialIdBase64 = Base64.encodeToString(credId, Base64.NO_WRAP),
          rpId = rpId,
          userVerificationRequired = userVerificationRequired,
          residentKey = residentKey,
          coseAlgorithm = -8,
          rawPublicKeyBase64 = Base64.encodeToString(pubBytes, Base64.NO_WRAP),
          sshKeyType = "sk-ssh-ed25519@openssh.com",
        ),
        transportLabel = transportLabel,
      )
    } else {
      val x = coseKey[-2] as? ByteArray ?: throw IllegalStateException("Missing ECDSA x-coordinate")
      val y = coseKey[-3] as? ByteArray ?: throw IllegalStateException("Missing ECDSA y-coordinate")
      val point = ByteArray(65).apply {
        this[0] = 0x04
        System.arraycopy(to32Bytes(x), 0, this, 1, 32)
        System.arraycopy(to32Bytes(y), 0, this, 33, 32)
      }
      val blob = SshKeyGenerator.encodeSkEcdsaP256PublicKeyBlob(point, rpId)
      val openSsh = SshKeyGenerator.formatOpenSshPublicKey("sk-ecdsa-sha2-nistp256@openssh.com", blob, comment)
      val fp = SshKeyGenerator.computeSha256Fingerprint(blob)
      Fido2EnrollmentResult(
        keyType = KeyType.FIDO2_ECDSA_SK,
        publicKeyOpenSsh = openSsh,
        fingerprintSha256 = fp,
        payload = Fido2KeyHandlePayload(
          credentialIdBase64 = Base64.encodeToString(credId, Base64.NO_WRAP),
          rpId = rpId,
          userVerificationRequired = userVerificationRequired,
          residentKey = residentKey,
          coseAlgorithm = -7,
          rawPublicKeyBase64 = Base64.encodeToString(point, Base64.NO_WRAP),
          sshKeyType = "sk-ecdsa-sha2-nistp256@openssh.com",
        ),
        transportLabel = transportLabel,
      )
    }
  }

  private fun checkCtapStatus(resp: ByteArray) {
    if (resp.isEmpty()) throw IllegalStateException("Empty CTAP2 response from security key")
    val status = resp[0].toInt() and 0xFF
    if (status == 0x00) return
    val msg = when (status) {
      0x11 -> "Security key rejected CBOR encoding (0x11)."
      0x12 -> "Security key rejected an invalid parameter (0x12)."
      0x19 -> "Credential already exists on this security key."
      0x26 -> "Requested algorithm is not supported by this security key."
      0x27 -> "Operation denied by security key."
      0x2D -> "Security key user presence check timed out."
      0x2E -> "No matching credential found on this security key."
      0x31 -> "Incorrect FIDO2 PIN."
      0x32 -> "FIDO2 PIN blocked. Reset security key PIN."
      0x33 -> "FIDO2 PIN authentication invalid — check your PIN."
      0x34 -> "FIDO2 PIN temporarily blocked — unplug and replug your security key."
      0x35 -> "No FIDO2 PIN is set on this key — leave the PIN field empty."
      0x36 -> "FIDO2 PIN required for this operation — enter your security key PIN."
      else -> "FIDO2 security key returned CTAP2 error 0x${status.toString(16).uppercase()}"
    }
    throw SecurityException(msg)
  }

  private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(data)
  }

  private fun to32Bytes(src: ByteArray): ByteArray {
    val out = ByteArray(32)
    val start = if (src.size > 32) src.size - 32 else 0
    val len = minOf(src.size, 32)
    System.arraycopy(src, start, out, 32 - len, len)
    return out
  }

  // --- USB CTAPHID Wire Framing ---

  private class UsbCtapHidTransport(
    override val label: String,
    private val connection: android.hardware.usb.UsbDeviceConnection,
    private val usbInterface: android.hardware.usb.UsbInterface,
    private val epIn: UsbEndpoint,
    private val epOut: UsbEndpoint,
  ) : CtapTransport {
    private var cid: ByteArray = byteArrayOf(0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte())
    private val packetSize = epOut.maxPacketSize.coerceIn(64, 64)

    fun initializeChannel() {
      val nonce = ByteArray(8).also { SecureRandom().nextBytes(it) }
      val resp = sendHidCommand(0x86.toByte(), nonce) // CTAPHID_INIT
      require(resp.size >= 17) { "Invalid CTAPHID_INIT response" }
      cid = resp.copyOfRange(8, 12)
    }

    override fun transceiveCtap2(commandByte: Byte, cborPayload: ByteArray): ByteArray {
      return sendHidCommand(0x90.toByte(), byteArrayOf(commandByte) + cborPayload) // CTAPHID_CBOR
    }

    private fun sendHidCommand(cmd: Byte, payload: ByteArray): ByteArray {
      val initPkt = ByteArray(packetSize)
      System.arraycopy(cid, 0, initPkt, 0, 4)
      initPkt[4] = cmd
      initPkt[5] = ((payload.size shr 8) and 0xFF).toByte()
      initPkt[6] = (payload.size and 0xFF).toByte()
      val firstChunk = minOf(payload.size, packetSize - 7)
      System.arraycopy(payload, 0, initPkt, 7, firstChunk)
      writePacket(initPkt)

      var offset = firstChunk
      var seq = 0
      while (offset < payload.size) {
        val contPkt = ByteArray(packetSize)
        System.arraycopy(cid, 0, contPkt, 0, 4)
        contPkt[4] = (seq++ and 0x7F).toByte()
        val chunk = minOf(payload.size - offset, packetSize - 5)
        System.arraycopy(payload, offset, contPkt, 5, chunk)
        writePacket(contPkt)
        offset += chunk
      }

      // Read response packets (ignoring mismatched CIDs and CTAPHID_KEEPALIVE 0xBB while waiting for touch)
      while (true) {
        val firstIn = readPacket(packetSize)
        if (!matchesCid(firstIn)) continue
        val respCmd = firstIn[4]
        if (respCmd == 0xBB.toByte()) continue // Keep-alive while user touches key
        if (respCmd == 0xBF.toByte()) {
          val errCode = firstIn[7].toInt() and 0xFF
          throw IllegalStateException("USB CTAPHID transport error 0x${errCode.toString(16).uppercase()}")
        }
        val totalLen = ((firstIn[5].toInt() and 0xFF) shl 8) or (firstIn[6].toInt() and 0xFF)
        val out = ByteArrayOutputStream(totalLen)
        val firstRead = minOf(totalLen, packetSize - 7)
        out.write(firstIn, 7, firstRead)
        while (out.size() < totalLen) {
          val contIn = readPacket(packetSize)
          if (!matchesCid(contIn)) continue
          if (contIn[4] == 0xBB.toByte()) continue
          val rem = minOf(totalLen - out.size(), packetSize - 5)
          out.write(contIn, 5, rem)
        }
        return out.toByteArray()
      }
    }

    private fun matchesCid(pkt: ByteArray): Boolean =
      pkt.size >= 7 && pkt[0] == cid[0] && pkt[1] == cid[1] && pkt[2] == cid[2] && pkt[3] == cid[3]

    private fun writePacket(pkt: ByteArray) {
      val sent = connection.bulkTransfer(epOut, pkt, pkt.size, 5000)
      if (sent < 0) throw IllegalStateException("USB HID write failed")
    }

    private fun readPacket(size: Int): ByteArray {
      val buf = ByteArray(size)
      val read = connection.bulkTransfer(epIn, buf, buf.size, 25_000)
      if (read < 0) throw IllegalStateException("Timed out waiting for USB security key touch")
      return buf
    }

    override fun close() {
      try {
        connection.releaseInterface(usbInterface)
      } catch (_: Exception) {
      }
      connection.close()
    }
  }

  // --- NFC ISO-DEP APDU Framing ---

  private class NfcIsoDepCtapTransport(
    override val label: String,
    private val isoDep: IsoDep,
  ) : CtapTransport {
    override fun transceiveCtap2(commandByte: Byte, cborPayload: ByteArray): ByteArray {
      val data = byteArrayOf(commandByte) + cborPayload
      // Extended-length CTAP2 NFC APDU: CLA=0x80, INS=0x10, P1=0x00, P2=0x00
      val apdu = ByteArrayOutputStream().apply {
        write(0x80)
        write(0x10)
        write(0x00)
        write(0x00)
        write(0x00)
        write((data.size shr 8) and 0xFF)
        write(data.size and 0xFF)
        write(data)
        write(0x00)
        write(0x00)
      }.toByteArray()

      val raw = isoDep.transceive(apdu)
      val out = ByteArrayOutputStream()
      var current = raw
      while (current.size >= 2) {
        val sw1 = current[current.size - 2].toInt() and 0xFF
        val sw2 = current[current.size - 1].toInt() and 0xFF
        out.write(current, 0, current.size - 2)
        if (sw1 == 0x61) {
          val getResp = byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, sw2.toByte())
          current = isoDep.transceive(getResp)
        } else {
          break
        }
      }
      return out.toByteArray()
    }

    override fun close() {
      try {
        isoDep.close()
      } catch (_: Exception) {
      }
    }
  }

  // --- Strict Canonical RFC 8949 / CTAP2 CBOR Encoder & Decoder ---

  private object CborCodec {
    fun encode(value: Any?): ByteArray {
      val out = ByteArrayOutputStream()
      writeValue(DataOutputStream(out), value)
      return out.toByteArray()
    }

    private fun compareCborBytes(a: ByteArray, b: ByteArray): Int {
      if (a.size != b.size) return a.size - b.size
      for (i in a.indices) {
        val diff = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
        if (diff != 0) return diff
      }
      return 0
    }

    private fun writeValue(dos: DataOutputStream, value: Any?) {
      when (value) {
        null -> dos.writeByte(0xF6)
        is Boolean -> dos.writeByte(if (value) 0xF5 else 0xF4)
        is Int -> writeInt(dos, value.toLong())
        is Long -> writeInt(dos, value)
        is ByteArray -> {
          writeHeader(dos, 2, value.size.toLong())
          dos.write(value)
        }
        is String -> {
          val bytes = value.toByteArray(StandardCharsets.UTF_8)
          writeHeader(dos, 3, bytes.size.toLong())
          dos.write(bytes)
        }
        is List<*> -> {
          writeHeader(dos, 4, value.size.toLong())
          value.forEach { writeValue(dos, it) }
        }
        is Map<*, *> -> {
          // CTAP2 requires strict canonical CBOR map key ordering (shortest encoded key first, then unsigned byte order)
          val sortedEntries = value.entries
            .map { (k, v) -> encode(k) to v }
            .sortedWith { a, b -> compareCborBytes(a.first, b.first) }
          writeHeader(dos, 5, sortedEntries.size.toLong())
          for ((encodedKey, v) in sortedEntries) {
            dos.write(encodedKey)
            writeValue(dos, v)
          }
        }
        else -> throw IllegalArgumentException("Unsupported CBOR type: ${value::class.java}")
      }
    }

    private fun writeInt(dos: DataOutputStream, v: Long) {
      if (v >= 0) writeHeader(dos, 0, v) else writeHeader(dos, 1, -1L - v)
    }

    private fun writeHeader(dos: DataOutputStream, major: Int, value: Long) {
      val prefix = major shl 5
      when {
        value < 24 -> dos.writeByte(prefix or value.toInt())
        value < 256 -> {
          dos.writeByte(prefix or 24)
          dos.writeByte(value.toInt())
        }
        value < 65536 -> {
          dos.writeByte(prefix or 25)
          dos.writeShort(value.toInt())
        }
        else -> {
          dos.writeByte(prefix or 26)
          dos.writeInt(value.toInt())
        }
      }
    }

    fun decode(bytes: ByteArray): Any? = readValue(ByteBuffer.wrap(bytes))

    private fun readValue(buf: ByteBuffer): Any? {
      val initial = buf.get().toInt() and 0xFF
      val major = initial ushr 5
      val ai = initial and 0x1F
      val arg = when {
        ai < 24 -> ai.toLong()
        ai == 24 -> (buf.get().toInt() and 0xFF).toLong()
        ai == 25 -> (buf.short.toInt() and 0xFFFF).toLong()
        ai == 26 -> buf.int.toLong() and 0xFFFFFFFFL
        ai == 27 -> buf.long
        else -> 0L
      }
      return when (major) {
        0 -> arg.toInt()
        1 -> (-1L - arg).toInt()
        2 -> ByteArray(arg.toInt()).also { buf.get(it) }
        3 -> ByteArray(arg.toInt()).also { buf.get(it) }.toString(StandardCharsets.UTF_8)
        4 -> List(arg.toInt()) { readValue(buf) }
        5 -> linkedMapOf<Any?, Any?>().apply {
          repeat(arg.toInt()) {
            val k = readValue(buf)
            val v = readValue(buf)
            this[k] = v
          }
        }
        7 -> when (ai) {
          20 -> false
          21 -> true
          else -> null
        }
        else -> null
      }
    }
  }
}
