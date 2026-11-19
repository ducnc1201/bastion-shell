package com.example.protocol

import android.graphics.Bitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.example.data.model.SessionProfile
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Pure-Kotlin MS-RDPBCGR (Remote Desktop Protocol) engine over TPKT / X.224 / TLS / CredSSP (NLA):
 * - X.224 Connection Request/Confirm supporting CredSSP/NLA (PROTOCOL_HYBRID), TLS (PROTOCOL_SSL), and Standard RDP
 * - Full CredSSP v3/v6 + NTLMv2 Network Level Authentication via [RdpCredSspClient]
 * - MCS Connect-Initial / Erect Domain / Attach User / Channel Join sequence
 * - Client Info PDU, Demand Active / Confirm Active + Connection Finalization (Synchronize, Control, FontList)
 * - Slow-path & multi-record Fast-path Bitmap updates (16/24/32-bit raw + Interleaved RLE decompression) + Mouse/Keyboard input PDUs
 */
class RdpSessionEngine(
  private val profile: SessionProfile,
  private val scope: CoroutineScope,
) : RemoteDesktopSessionEngine {

  private val _status = MutableStateFlow(ConnectionStatus.CONNECTING)
  override val status = _status.asStateFlow()

  private val _errorMessage = MutableStateFlow<String?>(null)
  override val errorMessage = _errorMessage.asStateFlow()

  private val _frameState = MutableStateFlow(DesktopFrameState())
  override val frameState = _frameState.asStateFlow()

  private val _diagnosticsLog = MutableStateFlow<List<String>>(emptyList())
  override val diagnosticsLog = _diagnosticsLog.asStateFlow()

  override val viewOnly: Boolean = false

  private val width = profile.secrets.rdpWidth.coerceIn(640, 1920)
  private val height = profile.secrets.rdpHeight.coerceIn(480, 1080)
  private var pixels = IntArray(width * height) { 0xFF0E1722.toInt() }
  private var version = 0L

  private var rawSocket: Socket? = null
  private var outStream: DataOutputStream? = null
  private var ioJob: Job? = null
  private var userChannelId = 1004
  private var ioChannelId = 1003
  private var shareId = 0
  private val writeLock = Any()
  private val fpFragmentBuffer = ByteArrayOutputStream()
  private var fpFragmentCode = -1

  private fun log(msg: String) {
    _diagnosticsLog.value = (_diagnosticsLog.value + msg).takeLast(50)
  }

  override fun connect() {
    disconnect()
    _status.value = ConnectionStatus.CONNECTING
    _errorMessage.value = null
    log("Connecting RDP (MS-RDPBCGR) to ${profile.host}:${profile.port} (${width}x$height)...")

    ioJob = scope.launch(Dispatchers.IO) {
      try {
        val tcp = Socket()
        tcp.tcpNoDelay = true
        tcp.connect(InetSocketAddress(profile.host.trim(), profile.port), 15_000)
        tcp.soTimeout = 20_000
        rawSocket = tcp

        val plainIn = DataInputStream(BufferedInputStream(tcp.getInputStream()))
        val plainOut = DataOutputStream(BufferedOutputStream(tcp.getOutputStream()))

        // 1. X.224 Connection Request advertising NLA (PROTOCOL_HYBRID) | TLS | Standard RDP
        val requestedProtos = PROTOCOL_HYBRID or PROTOCOL_SSL or PROTOCOL_RDP
        sendX224ConnectionRequest(plainOut, requestedProtocols = requestedProtos)
        val confirm = readTpktPacket(plainIn)
        val selectedProto = parseX224ConfirmProtocol(confirm)
        val useTls = (selectedProto and (PROTOCOL_SSL or PROTOCOL_HYBRID)) != 0
        val useNla = (selectedProto and PROTOCOL_HYBRID) != 0
        log("X.224 Confirm — selected security: 0x${selectedProto.toString(16)} (TLS=$useTls, NLA=$useNla)")

        // 2. Upgrade socket to TLS when server chooses PROTOCOL_SSL or PROTOCOL_HYBRID
        val activeSocket: Socket = if (useTls) {
          log("Upgrading RDP transport to TLS...")
          val sslCtx = createRdpTlsContext()
          val sslSock = sslCtx.socketFactory.createSocket(tcp, profile.host.trim(), profile.port, true) as SSLSocket
          sslSock.startHandshake()
          log("TLS handshake complete (${sslSock.session.protocol} / ${sslSock.session.cipherSuite})")
          sslSock
        } else {
          tcp
        }
        rawSocket = activeSocket
        val input = DataInputStream(BufferedInputStream(activeSocket.getInputStream()))
        val output = DataOutputStream(BufferedOutputStream(activeSocket.getOutputStream()))
        outStream = output

        // 2b. Perform CredSSP v3/v6 + NTLMv2 NLA authentication when PROTOCOL_HYBRID is selected
        if (useNla) {
          RdpCredSspClient.authenticate(
            sslSocket = activeSocket as SSLSocket,
            input = input,
            output = output,
            rawUsername = profile.username,
            password = profile.secrets.password,
            explicitDomain = profile.secrets.rdpDomain,
            log = ::log,
          )
        }

        // 3. MCS Connect-Initial + Server Response
        sendMcsConnectInitial(output, width, height, selectedProto)
        val mcsResp = readTpktPacket(input)
        log("MCS Connect-Response received (${mcsResp.size} bytes)")

        // 4. MCS Erect Domain Request & Attach User Request
        sendMcsErectDomain(output)
        sendMcsAttachUserRequest(output)
        val attachResp = readTpktPacket(input)
        if (attachResp.size >= 11) {
          userChannelId = (((attachResp[9].toInt() and 0xFF) shl 8) or (attachResp[10].toInt() and 0xFF)) + 1001
        }
        log("MCS Attached User ID: $userChannelId")

        // 5. MCS Channel Join (user channel & global IO channel 1003)
        sendMcsChannelJoin(output, userChannelId, userChannelId)
        readTpktPacket(input)
        sendMcsChannelJoin(output, userChannelId, ioChannelId)
        readTpktPacket(input)
        log("Joined MCS channels ($userChannelId, $ioChannelId)")

        // 6. Client Info PDU (credentials + domain)
        sendClientInfoPdu(output, isNla = useNla)
        log("Sent RDP Client Info PDU for '${profile.username.ifBlank { "Administrator" }}'")

        _status.value = ConnectionStatus.CONNECTED
        publishFrame("${profile.host}:${profile.port} (RDP${if (useNla) " NLA" else ""})")

        // 7. Read Server PDUs (License, Demand Active, Bitmap Updates)
        activeSocket.soTimeout = 0
        while (isActive && !activeSocket.isClosed) {
          val firstByte = input.read()
          if (firstByte < 0) break
          if (firstByte == 0x03) {
            val pkt = readTpktRemainder(input)
            handleSlowPathPdu(pkt, output)
          } else {
            handleFastPathPdu(firstByte, input)
          }
        }
        if (_status.value == ConnectionStatus.CONNECTED) {
          _status.value = ConnectionStatus.DISCONNECTED
          log("RDP session closed by host.")
        }
      } catch (e: Exception) {
        val msg = e.localizedMessage ?: e.javaClass.simpleName
        _errorMessage.value = msg
        _status.value = ConnectionStatus.ERROR
        log("RDP error: $msg")
      } finally {
        cleanup()
      }
    }
  }

  override fun disconnect() {
    ioJob?.cancel()
    ioJob = null
    cleanup()
    if (_status.value != ConnectionStatus.ERROR) {
      _status.value = ConnectionStatus.DISCONNECTED
    }
  }

  override fun sendPointerEvent(x: Int, y: Int, buttonMask: Int) {
    if (_status.value != ConnectionStatus.CONNECTED) return
    val px = x.coerceIn(0, width - 1)
    val py = y.coerceIn(0, height - 1)
    val flags = when {
      (buttonMask and 1) != 0 -> 0x8000 or 0x1000 // PTRFLAGS_DOWN | PTRFLAGS_BUTTON1
      (buttonMask and 4) != 0 -> 0x8000 or 0x2000 // PTRFLAGS_DOWN | PTRFLAGS_BUTTON2
      else -> 0x0800 // PTRFLAGS_MOVE
    }
    sendSlowPathInputEvent(messageType = 0x8001, flags = flags, param1 = px, param2 = py)
  }

  override fun sendKeyText(text: String) {
    if (_status.value != ConnectionStatus.CONNECTED) return
    for (ch in text) {
      sendSlowPathInputEvent(messageType = 0x0005, flags = 0x0000, param1 = ch.code, param2 = 0)
      sendSlowPathInputEvent(messageType = 0x0005, flags = 0x8000, param1 = ch.code, param2 = 0)
    }
  }

  override fun sendSpecialKey(key: DesktopSpecialKey) {
    if (_status.value != ConnectionStatus.CONNECTED) return
    if (key == DesktopSpecialKey.CTRL_ALT_DEL) {
      sendScancode(0x1D, down = true)
      sendScancode(0x38, down = true)
      sendScancode(0x53, down = true)
      sendScancode(0x53, down = false)
      sendScancode(0x38, down = false)
      sendScancode(0x1D, down = false)
    } else {
      sendScancode(key.rdpScanCode, down = true)
      sendScancode(key.rdpScanCode, down = false)
    }
  }

  private fun sendScancode(code: Int, down: Boolean) {
    val flags = if (down) 0x0000 else 0x8000
    sendSlowPathInputEvent(messageType = 0x0004, flags = flags, param1 = code, param2 = 0)
  }

  private fun sendSlowPathInputEvent(messageType: Int, flags: Int, param1: Int, param2: Int) {
    scope.launch(Dispatchers.IO) {
      synchronized(writeLock) {
        try {
          val out = outStream ?: return@launch
          val ev = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(1) // numEvents
            putShort(0) // pad2
            putInt(0)   // eventTime
            putShort(messageType.toShort())
            putShort(flags.toShort())
            putShort(param1.toShort())
            putShort(param2.toShort())
          }.array()
          sendShareDataPdu(out, pduType2 = 0x1C, payload = ev)
        } catch (_: Exception) {
        }
      }
    }
  }

  private fun handleSlowPathPdu(pkt: ByteArray, output: DataOutputStream) {
    // TPKT body starts with X.224 DT (3 bytes: 02 F0 80), then MCS SendDataIndication (0x68 ...)
    if (pkt.size < 16) return
    val mcsOffset = 3
    val mcsTag = pkt[mcsOffset].toInt() and 0xFF
    if ((mcsTag and 0xFC) == 0x20) { // DisconnectProviderUltimatum
      log("RDP server sent MCS DisconnectProviderUltimatum")
      return
    }
    // Locate MCS SendDataIndication userData payload offset
    if ((mcsTag and 0xFC) != 0x68) return
    var pos = mcsOffset + 6 // 0x68 + initiator(2) + channelId(2) + flags(1)
    if (pos >= pkt.size) return
    val lenByte = pkt[pos++].toInt() and 0xFF
    if ((lenByte and 0x80) != 0) pos++ // 2-byte PER length
    if (pos + 6 > pkt.size) return

    val pduType = (pkt[pos + 2].toInt() and 0xFF) or ((pkt[pos + 3].toInt() and 0xFF) shl 8)
    when (pduType and 0x0F) {
      0x01 -> { // PDUTYPE_DEMANDACTIVEPDU
        if (pos + 10 <= pkt.size) {
          shareId = ByteBuffer.wrap(pkt, pos + 6, 4).order(ByteOrder.LITTLE_ENDIAN).int
        }
        log("Demand Active PDU received (shareId=$shareId) — sending Confirm Active + Finalization PDUs")
        synchronized(writeLock) {
          sendConfirmActiveAndFinalize(output)
        }
      }
      0x07 -> { // PDUTYPE_DATAPDU
        if (pos + 18 <= pkt.size) {
          val pduType2 = pkt[pos + 14].toInt() and 0xFF
          when (pduType2) {
            0x02 -> parseBitmapUpdate(pkt, pos + 18) // PDUTYPE2_UPDATE
            0x2F -> { // PDUTYPE2_SET_ERROR_INFO_PDU
              if (pos + 22 <= pkt.size) {
                val errInfo = ByteBuffer.wrap(pkt, pos + 18, 4).order(ByteOrder.LITTLE_ENDIAN).int
                if (errInfo != 0) {
                  log("RDP server ErrorInfo: 0x${errInfo.toString(16)}")
                }
              }
            }
          }
        }
      }
    }
  }

  private fun handleFastPathPdu(actionHeader: Int, input: DataInputStream) {
    val len1 = input.readUnsignedByte()
    val totalLen = if ((len1 and 0x80) != 0) {
      val len2 = input.readUnsignedByte()
      ((len1 and 0x7F) shl 8) or len2
    } else len1
    val headerLen = if ((len1 and 0x80) != 0) 3 else 2
    val remaining = (totalLen - headerLen).coerceAtLeast(0)
    if (remaining == 0) return
    val payload = ByteArray(remaining)
    input.readFully(payload)

    var pos = 0
    var frameUpdated = false
    while (pos < payload.size) {
      val updateHeader = payload[pos++].toInt() and 0xFF
      val updateCode = updateHeader and 0x0F
      val fragmentation = (updateHeader shr 4) and 0x03
      val compression = (updateHeader shr 6) and 0x03
      if ((compression and 0x02) != 0) {
        if (pos >= payload.size) break
        pos++ // compressionFlags
      }
      if (pos + 2 > payload.size) break
      val size = (payload[pos].toInt() and 0xFF) or ((payload[pos + 1].toInt() and 0xFF) shl 8)
      pos += 2
      if (size <= 0 || pos + size > payload.size) break

      when (fragmentation) {
        0 -> { // FASTPATH_FRAGMENT_SINGLE
          if (dispatchFastPathUpdate(updateCode, payload, pos, size)) frameUpdated = true
        }
        2 -> { // FASTPATH_FRAGMENT_FIRST
          fpFragmentBuffer.reset()
          fpFragmentCode = updateCode
          fpFragmentBuffer.write(payload, pos, size)
        }
        3 -> { // FASTPATH_FRAGMENT_NEXT
          if (fpFragmentCode >= 0) fpFragmentBuffer.write(payload, pos, size)
        }
        1 -> { // FASTPATH_FRAGMENT_LAST
          if (fpFragmentCode >= 0) {
            fpFragmentBuffer.write(payload, pos, size)
            val assembled = fpFragmentBuffer.toByteArray()
            val code = fpFragmentCode
            fpFragmentBuffer.reset()
            fpFragmentCode = -1
            if (dispatchFastPathUpdate(code, assembled, 0, assembled.size)) frameUpdated = true
          }
        }
      }
      pos += size
    }
    if (frameUpdated) publishFrame("${profile.host}:${profile.port} (RDP)")
  }

  private fun dispatchFastPathUpdate(updateCode: Int, data: ByteArray, offset: Int, size: Int): Boolean {
    return when (updateCode) {
      0x01 -> parseBitmapUpdate(data, offset, size, publishImmediately = false) // FASTPATH_UPDATETYPE_BITMAP
      0x04 -> parseSurfaceCommands(data, offset, size) // FASTPATH_UPDATETYPE_SURFCMDS
      else -> false
    }
  }

  private fun parseSurfaceCommands(buf: ByteArray, offsetStart: Int, length: Int): Boolean {
    val end = offsetStart + length
    var pos = offsetStart
    var updated = false
    val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
    while (pos + 2 <= end) {
      val cmdType = bb.getShort(pos).toInt() and 0xFFFF
      pos += 2
      if (cmdType == 0x0001 || cmdType == 0x0006) { // CMDTYPE_SET_SURFACE_BITS / STREAM_SURFACE_BITS
        if (pos + 20 > end) break
        val destLeft = bb.getShort(pos).toInt() and 0xFFFF
        val destTop = bb.getShort(pos + 2).toInt() and 0xFFFF
        val bpp = buf[pos + 8].toInt() and 0xFF
        val codecId = bb.getShort(pos + 10).toInt() and 0xFFFF
        val bw = bb.getShort(pos + 12).toInt() and 0xFFFF
        val bh = bb.getShort(pos + 14).toInt() and 0xFFFF
        val dataLen = bb.getInt(pos + 16)
        pos += 20
        if (dataLen < 0 || pos + dataLen > end) break
        if (codecId == 0 && bw > 0 && bh > 0) { // Uncompressed raw surface
          val data = buf.copyOfRange(pos, pos + dataLen)
          blitRawTile(destLeft, destTop, bw, bh, bpp.coerceAtLeast(16), data, bottomUp = false)
          updated = true
        }
        pos += dataLen
      } else if (cmdType == 0x0004) { // CMDTYPE_FRAME_MARKER
        pos += 6
      } else {
        break
      }
    }
    return updated
  }

  private fun parseBitmapUpdate(
    buf: ByteArray,
    offsetStart: Int,
    maxLength: Int = buf.size - offsetStart,
    publishImmediately: Boolean = true,
  ): Boolean {
    if (offsetStart + 4 > buf.size || maxLength < 4) return false
    val bb = ByteBuffer.wrap(buf, offsetStart, minOf(maxLength, buf.size - offsetStart)).order(ByteOrder.LITTLE_ENDIAN)
    val updateType = bb.short.toInt() and 0xFFFF
    if (updateType != 0x0001) return false // UPDATETYPE_BITMAP
    val rectCount = bb.short.toInt() and 0xFFFF
    var updated = false
    for (i in 0 until rectCount) {
      if (bb.remaining() < 18) break
      val destLeft = bb.short.toInt() and 0xFFFF
      val destTop = bb.short.toInt() and 0xFFFF
      bb.short // destRight
      bb.short // destBottom
      val bw = bb.short.toInt() and 0xFFFF
      val bh = bb.short.toInt() and 0xFFFF
      val bpp = bb.short.toInt() and 0xFFFF
      val flags = bb.short.toInt() and 0xFFFF
      val bitmapLength = bb.short.toInt() and 0xFFFF
      if (bitmapLength > bb.remaining()) break
      val data = ByteArray(bitmapLength)
      bb.get(data)
      if (bw <= 0 || bh <= 0) continue

      val compressed = (flags and 0x0001) != 0
      val noCompHdr = (flags and 0x0400) != 0
      if (!compressed) {
        blitRawTile(destLeft, destTop, bw, bh, bpp, data, bottomUp = true)
        updated = true
      } else {
        val rawStart = if (!noCompHdr && data.size >= 8) 8 else 0
        val decoded = decompressRdpRle(data, rawStart, bw, bh, bpp)
        if (decoded != null) {
          blitRawTile(destLeft, destTop, bw, bh, bpp, decoded, bottomUp = true)
          updated = true
        }
      }
    }
    if (updated && publishImmediately) publishFrame("${profile.host}:${profile.port} (RDP)")
    return updated
  }

  /**
   * Interleaved RLE Bitmap Decompressor (MS-RDPBCGR §2.2.9.1.1.3.1.2.4) for 16bpp, 24bpp, and 32bpp tiles.
   */
  private fun decompressRdpRle(src: ByteArray, startOffset: Int, bw: Int, bh: Int, bpp: Int): ByteArray? {
    val bytesPerPixel = (bpp / 8).coerceIn(2, 4)
    val rowBytes = bw * bytesPerPixel
    val totalPixels = bw * bh
    val dst = ByteArray(totalPixels * bytesPerPixel)

    var s = startOffset
    var outPix = 0
    var fgPel = 0xFFFFFF
    var insertFg = false
    var mixMask = 0

    fun writePixel(pixelIndex: Int, value: Int) {
      if (pixelIndex < 0 || pixelIndex >= totalPixels) return
      val o = pixelIndex * bytesPerPixel
      dst[o] = (value and 0xFF).toByte()
      dst[o + 1] = ((value shr 8) and 0xFF).toByte()
      if (bytesPerPixel >= 3) dst[o + 2] = ((value shr 16) and 0xFF).toByte()
      if (bytesPerPixel == 4) dst[o + 3] = 0xFF.toByte()
    }

    fun readPixelFromDst(pixelIndex: Int): Int {
      if (pixelIndex < 0 || pixelIndex >= totalPixels) return 0
      val o = pixelIndex * bytesPerPixel
      var v = (dst[o].toInt() and 0xFF) or ((dst[o + 1].toInt() and 0xFF) shl 8)
      if (bytesPerPixel >= 3) v = v or ((dst[o + 2].toInt() and 0xFF) shl 16)
      return v
    }

    fun readPixelFromSrc(): Int {
      if (s + bytesPerPixel > src.size) return 0
      var v = (src[s].toInt() and 0xFF) or ((src[s + 1].toInt() and 0xFF) shl 8)
      if (bytesPerPixel >= 3) v = v or ((src[s + 2].toInt() and 0xFF) shl 16)
      s += bytesPerPixel
      return v
    }

    try {
      while (s < src.size && outPix < totalPixels) {
        val hdr = src[s++].toInt() and 0xFF
        val codeHi = hdr ushr 5
        val code4 = hdr ushr 4

        when {
          codeHi == 0 -> { // REGULAR_BG_RUN
            var run = hdr and 0x1F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 32
            val isFirstLine = outPix < bw
            if (insertFg) {
              val prev = if (isFirstLine) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
              run--
            }
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev)
            }
            insertFg = true
          }
          codeHi == 1 -> { // REGULAR_FG_RUN
            var run = hdr and 0x1F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 32
            insertFg = false
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
            }
          }
          codeHi == 2 -> { // REGULAR_FGBG_IMAGE
            var run = (hdr and 0x1F) * 8
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 1
            insertFg = false
            var bitsLeft = run
            while (bitsLeft > 0 && s < src.size && outPix < totalPixels) {
              mixMask = src[s++].toInt() and 0xFF
              val count = minOf(8, bitsLeft, totalPixels - outPix)
              for (b in 0 until count) {
                val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
                writePixel(outPix++, if (((mixMask shr b) and 1) != 0) prev xor fgPel else prev)
              }
              bitsLeft -= count
            }
          }
          codeHi == 3 -> { // REGULAR_COLOR_RUN
            var run = hdr and 0x1F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 32
            insertFg = false
            val color = readPixelFromSrc()
            repeat(run.coerceAtMost(totalPixels - outPix)) { writePixel(outPix++, color) }
          }
          codeHi == 4 -> { // REGULAR_COLOR_IMAGE
            var run = hdr and 0x1F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 32
            insertFg = false
            repeat(run.coerceAtMost(totalPixels - outPix)) { writePixel(outPix++, readPixelFromSrc()) }
          }
          code4 == 0x0C -> { // LITE_SET_FG_FG_RUN
            var run = hdr and 0x0F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 16
            insertFg = false
            fgPel = readPixelFromSrc()
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
            }
          }
          code4 == 0x0D -> { // LITE_SET_FG_FGBG_IMAGE
            var run = (hdr and 0x0F) * 8
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 1
            insertFg = false
            fgPel = readPixelFromSrc()
            var bitsLeft = run
            while (bitsLeft > 0 && s < src.size && outPix < totalPixels) {
              mixMask = src[s++].toInt() and 0xFF
              val count = minOf(8, bitsLeft, totalPixels - outPix)
              for (b in 0 until count) {
                val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
                writePixel(outPix++, if (((mixMask shr b) and 1) != 0) prev xor fgPel else prev)
              }
              bitsLeft -= count
            }
          }
          code4 == 0x0E -> { // LITE_DITHERED_RUN
            var run = hdr and 0x0F
            if (run == 0) run = (src[s++].toInt() and 0xFF) + 16
            insertFg = false
            val c1 = readPixelFromSrc()
            val c2 = readPixelFromSrc()
            repeat(run) {
              if (outPix < totalPixels) writePixel(outPix++, c1)
              if (outPix < totalPixels) writePixel(outPix++, c2)
            }
          }
          hdr == 0xF0 -> { // MEGA_MEGA_BG_RUN
            var run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            if (insertFg && outPix < totalPixels) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
              run--
            }
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev)
            }
            insertFg = true
          }
          hdr == 0xF1 -> { // MEGA_MEGA_FG_RUN
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
            }
          }
          hdr == 0xF2 -> { // MEGA_MEGA_FGBG_IMAGE
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            var bitsLeft = run
            while (bitsLeft > 0 && s < src.size && outPix < totalPixels) {
              mixMask = src[s++].toInt() and 0xFF
              val count = minOf(8, bitsLeft, totalPixels - outPix)
              for (b in 0 until count) {
                val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
                writePixel(outPix++, if (((mixMask shr b) and 1) != 0) prev xor fgPel else prev)
              }
              bitsLeft -= count
            }
          }
          hdr == 0xF3 -> { // MEGA_MEGA_COLOR_RUN
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            val c = readPixelFromSrc()
            repeat(run.coerceAtMost(totalPixels - outPix)) { writePixel(outPix++, c) }
          }
          hdr == 0xF4 -> { // MEGA_MEGA_COLOR_IMAGE
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            repeat(run.coerceAtMost(totalPixels - outPix)) { writePixel(outPix++, readPixelFromSrc()) }
          }
          hdr == 0xF6 -> { // MEGA_MEGA_SET_FG_RUN
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            fgPel = readPixelFromSrc()
            repeat(run.coerceAtMost(totalPixels - outPix)) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, prev xor fgPel)
            }
          }
          hdr == 0xF7 -> { // MEGA_MEGA_SET_FGBG_IMAGE
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            fgPel = readPixelFromSrc()
            var bitsLeft = run
            while (bitsLeft > 0 && s < src.size && outPix < totalPixels) {
              mixMask = src[s++].toInt() and 0xFF
              val count = minOf(8, bitsLeft, totalPixels - outPix)
              for (b in 0 until count) {
                val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
                writePixel(outPix++, if (((mixMask shr b) and 1) != 0) prev xor fgPel else prev)
              }
              bitsLeft -= count
            }
          }
          hdr == 0xF8 -> { // MEGA_MEGA_DITHERED_RUN
            val run = (src[s++].toInt() and 0xFF) or ((src[s++].toInt() and 0xFF) shl 8)
            insertFg = false
            val c1 = readPixelFromSrc()
            val c2 = readPixelFromSrc()
            repeat(run) {
              if (outPix < totalPixels) writePixel(outPix++, c1)
              if (outPix < totalPixels) writePixel(outPix++, c2)
            }
          }
          hdr == 0xF9 || hdr == 0xFA -> { // SPECIAL_FGBG_1 (0x03) / SPECIAL_FGBG_2 (0x05)
            insertFg = false
            val mask = if (hdr == 0xF9) 0x03 else 0x05
            val count = minOf(8, totalPixels - outPix)
            for (b in 0 until count) {
              val prev = if (outPix < bw) 0 else readPixelFromDst(outPix - bw)
              writePixel(outPix++, if (((mask shr b) and 1) != 0) prev xor fgPel else prev)
            }
          }
          hdr == 0xFD -> { // SPECIAL_WHITE
            insertFg = false
            writePixel(outPix++, 0xFFFFFF)
          }
          hdr == 0xFE -> { // SPECIAL_BLACK
            insertFg = false
            writePixel(outPix++, 0x000000)
          }
          else -> return null
        }
      }
      return if (dst.size == bh * rowBytes) dst else null
    } catch (_: Exception) {
      return null
    }
  }

  private fun blitRawTile(left: Int, top: Int, bw: Int, bh: Int, bpp: Int, data: ByteArray, bottomUp: Boolean) {
    val bytesPerPixel = (bpp / 8).coerceIn(2, 4)
    val stride = bw * bytesPerPixel
    for (row in 0 until bh) {
      val dstY = if (bottomUp) top + (bh - 1 - row) else top + row
      if (dstY !in 0 until height) continue
      val srcRow = row * stride
      for (col in 0 until bw) {
        val dstX = left + col
        if (dstX !in 0 until width) continue
        val idx = srcRow + col * bytesPerPixel
        if (idx + bytesPerPixel > data.size) continue
        val argb = when (bytesPerPixel) {
          4, 3 -> {
            val b = data[idx].toInt() and 0xFF
            val g = data[idx + 1].toInt() and 0xFF
            val r = data[idx + 2].toInt() and 0xFF
            (0xFF shl 24) or (r shl 16) or (g shl 8) or b
          }
          else -> { // 16-bit RGB565
            val v = (data[idx].toInt() and 0xFF) or ((data[idx + 1].toInt() and 0xFF) shl 8)
            val r = ((v shr 11) and 0x1F) * 255 / 31
            val g = ((v shr 5) and 0x3F) * 255 / 63
            val b = (v and 0x1F) * 255 / 31
            (0xFF shl 24) or (r shl 16) or (g shl 8) or b
          }
        }
        pixels[dstY * width + dstX] = argb
      }
    }
  }

  private fun publishFrame(name: String) {
    val bmp = Bitmap.createBitmap(pixels, width, height, Bitmap.Config.ARGB_8888)
    version++
    _frameState.value = DesktopFrameState(
      image = bmp.asImageBitmap(),
      width = width,
      height = height,
      desktopName = name,
      frameVersion = version,
    )
  }

  // --- Low-Level TPKT / X.224 / MCS Builders ---

  private fun sendX224ConnectionRequest(out: DataOutputStream, requestedProtocols: Int) {
    val cookie = "Cookie: mstshash=${profile.username.ifBlank { "user" }.take(9)}\r\n"
      .toByteArray(StandardCharsets.US_ASCII)
    val negReq = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .put(0x01) // TYPE_RDP_NEG_REQ
      .put(0x00) // flags
      .putShort(8)
      .putInt(requestedProtocols)
      .array()
    val x224Len = 6 + cookie.size + negReq.size
    val totalLen = 4 + 1 + x224Len
    out.writeByte(0x03); out.writeByte(0x00); out.writeShort(totalLen)
    out.writeByte(x224Len)
    out.writeByte(0xE0)
    out.writeShort(0); out.writeShort(0); out.writeByte(0)
    out.write(cookie)
    out.write(negReq)
    out.flush()
  }

  private fun parseX224ConfirmProtocol(pkt: ByteArray): Int {
    if (pkt.size >= 15) {
      val negType = pkt[7].toInt() and 0xFF
      if (negType == 0x03) { // TYPE_RDP_NEG_FAILURE
        val code = ByteBuffer.wrap(pkt, 11, 4).order(ByteOrder.LITTLE_ENDIAN).int
        val detail = when (code) {
          0x01 -> "Server requires TLS security"
          0x02 -> "Server does not allow TLS security"
          0x03 -> "Server has no valid TLS certificate"
          0x05 -> "Server requires CredSSP / Network Level Authentication"
          0x06 -> "Server requires CredSSP with Early User Authorization Result"
          else -> "RDP Negotiation failure code 0x${code.toString(16)}"
        }
        throw SecurityException(detail)
      }
      if (negType == 0x02) {
        return ByteBuffer.wrap(pkt, 11, 4).order(ByteOrder.LITTLE_ENDIAN).int
      }
    }
    return PROTOCOL_RDP
  }

  private fun sendMcsConnectInitial(out: DataOutputStream, w: Int, h: Int, selectedProto: Int) {
    val csCore = ByteBuffer.allocate(216).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0xC001.toShort()); putShort(216)
      putInt(0x00080004) // RDP 5.0+
      putShort(w.toShort()); putShort(h.toShort())
      putShort(0xCA01.toShort()) // RNS_UD_COLOR_8BPP
      putShort(0xAA03.toShort()) // SASSequence
      putInt(0x00000409) // US English keyboard
      putInt(2600) // clientBuild
      val nameBytes = "BASTION-ANDROID".toByteArray(StandardCharsets.UTF_16LE)
      put(nameBytes.copyOf(32))
      putInt(4); putInt(0); putInt(12)
      position(position() + 64) // imeFileName
      putShort(0xCA01.toShort()) // postBeta2ColorDepth
      putShort(1) // clientProductId
      putInt(0) // serialNumber
      putShort(24) // highColorDepth (24-bit Interleaved RLE)
      putShort(0x0007) // supportedColorDepths (24bpp | 16bpp | 15bpp)
      putShort(0x0001) // earlyCapabilityFlags (ERRINFO only; avoid 32bpp Planar codec)
      position(position() + 64) // clientDigProductId
      put(0); put(0)
      putInt(selectedProto)
    }.array()

    val csSec = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(0xC002.toShort()).putShort(12).putInt(0).putInt(0).array()
    val csNet = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(0xC003.toShort()).putShort(8).putInt(0).array()

    val userData = csCore + csSec + csNet
    val gcc = byteArrayOf(
      0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01,
      ((0x80) or ((userData.size + 14) shr 8)).toByte(), ((userData.size + 14) and 0xFF).toByte(),
      0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xC0.toByte(), 0x00, 0x44, 0x75, 0x63, 0x61,
      ((0x80) or (userData.size shr 8)).toByte(), (userData.size and 0xFF).toByte(),
    ) + userData

    val mcsBody = ByteArrayOutputStream().apply {
      write(byteArrayOf(0x04, 0x01, 0x01, 0x04, 0x01, 0x01, 0x01, 0x01, 0xFF.toByte()))
      write(domainParams(34, 2, 0, 1, 0, 1, 0xFFFF, 2))
      write(domainParams(1, 1, 1, 1, 0, 1, 0x0420, 2))
      write(domainParams(0xFFFF, 0xFC17, 0xFFFF, 1, 0, 1, 0xFFFF, 2))
      write(0x04); write(0x82); write((gcc.size shr 8) and 0xFF); write(gcc.size and 0xFF)
      write(gcc)
    }.toByteArray()

    val ber = byteArrayOf(0x7F, 0x65, 0x82.toByte(), ((mcsBody.size shr 8) and 0xFF).toByte(), (mcsBody.size and 0xFF).toByte()) + mcsBody
    writeTpktX224Data(out, ber)
  }

  private fun domainParams(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int): ByteArray {
    val content = ByteArrayOutputStream()
    for (v in listOf(a, b, c, d, e, f, g, h)) {
      content.write(0x02)
      if (v < 0x80) {
        content.write(1); content.write(v)
      } else if (v < 0x8000) {
        content.write(2); content.write((v shr 8) and 0xFF); content.write(v and 0xFF)
      } else {
        content.write(3); content.write(0); content.write((v shr 8) and 0xFF); content.write(v and 0xFF)
      }
    }
    val bytes = content.toByteArray()
    return byteArrayOf(0x30, bytes.size.toByte()) + bytes
  }

  private fun sendMcsErectDomain(out: DataOutputStream) {
    writeTpktX224Data(out, byteArrayOf(0x04, 0x01, 0x00, 0x01, 0x00))
  }

  private fun sendMcsAttachUserRequest(out: DataOutputStream) {
    writeTpktX224Data(out, byteArrayOf(0x28))
  }

  private fun sendMcsChannelJoin(out: DataOutputStream, initiator: Int, channelId: Int) {
    val u = initiator - 1001
    writeTpktX224Data(
      out,
      byteArrayOf(
        0x38,
        ((u shr 8) and 0xFF).toByte(), (u and 0xFF).toByte(),
        ((channelId shr 8) and 0xFF).toByte(), (channelId and 0xFF).toByte(),
      ),
    )
  }

  private fun sendClientInfoPdu(out: DataOutputStream, isNla: Boolean) {
    val rawUser = profile.username.trim().ifBlank { "Administrator" }
    val explicitDom = profile.secrets.rdpDomain.trim()
    val (domainText, userText) = if (explicitDom.isEmpty() && rawUser.contains('\\')) {
      val idx = rawUser.indexOf('\\')
      rawUser.substring(0, idx) to rawUser.substring(idx + 1)
    } else {
      explicitDom to rawUser
    }
    val passText = if (isNla) "" else profile.secrets.password

    val domainBytes = (domainText + "\u0000").toByteArray(StandardCharsets.UTF_16LE)
    val userBytes = (userText + "\u0000").toByteArray(StandardCharsets.UTF_16LE)
    val passBytes = (passText + "\u0000").toByteArray(StandardCharsets.UTF_16LE)
    val emptyNull = "\u0000".toByteArray(StandardCharsets.UTF_16LE)

    val flags = 0x00000001 or // INFO_MOUSE
      0x00000002 or           // INFO_DISABLECTRLALTDEL
      0x00000010 or           // INFO_UNICODE
      0x00000020 or           // INFO_MAXIMIZESHELL
      if (!isNla && passText.isNotEmpty()) 0x00000008 else 0 // INFO_AUTOLOGON

    val info = ByteArrayOutputStream()
    val hdr = ByteBuffer.allocate(18).order(ByteOrder.LITTLE_ENDIAN).apply {
      putInt(0) // CodePage
      putInt(flags)
      putShort((domainBytes.size - 2).toShort())
      putShort((userBytes.size - 2).toShort())
      putShort((passBytes.size - 2).toShort())
      putShort(0) // cbAlternateShell
      putShort(0) // cbWorkingDir
    }.array()
    // Basic security header (SEC_INFO_PKT = 0x0040)
    info.write(byteArrayOf(0x40, 0x00, 0x00, 0x00))
    info.write(hdr)
    info.write(domainBytes)
    info.write(userBytes)
    info.write(passBytes)
    info.write(emptyNull)
    info.write(emptyNull)
    sendMcsSendDataRequest(out, ioChannelId, info.toByteArray())
  }

  private fun sendConfirmActiveAndFinalize(out: DataOutputStream) {
    val sourceDesc = "MSTSC\u0000".toByteArray(StandardCharsets.US_ASCII)

    // 1. General Capability Set (CAPSTYPE_GENERAL = 0x0001, 24 bytes)
    val capGeneral = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0x0001); putShort(24)
      putShort(1)      // osMajorType = Windows
      putShort(3)      // osMinorType = Windows NT
      putShort(0x0200) // protocolVersion
      putShort(0)      // pad2octetsA
      putShort(0)      // generalCompressionTypes
      putShort(0x0005) // extraFlags = FASTPATH_OUTPUT_SUPPORTED | LONG_CREDENTIALS_SUPPORTED
      putShort(0); putShort(0); putShort(0)
      put(0); put(0)   // refreshRectSupport, suppressOutputSupport
    }.array()

    // 2. Bitmap Capability Set (CAPSTYPE_BITMAP = 0x0002, 28 bytes)
    val capBitmap = ByteBuffer.allocate(28).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0x0002); putShort(28)
      putShort(24)     // preferredBitsPerPixel
      putShort(1); putShort(1); putShort(1)
      putShort(width.toShort()); putShort(height.toShort())
      putShort(0)      // pad2octets
      putShort(1)      // desktopResizeFlag
      putShort(1)      // bitmapCompressionFlag = 1 (we support Interleaved RLE + Raw)
      put(0); put(0)
      putShort(1)      // multipleRectangleSupport
      putShort(0)      // pad2octetsB
    }.array()

    // 3. Order Capability Set (CAPSTYPE_ORDER = 0x0003, 88 bytes — disable drawing orders so server sends Bitmap Updates)
    val capOrder = ByteBuffer.allocate(88).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0x0003); putShort(88)
      position(position() + 16) // terminalDescriptor
      putInt(0)                 // pad4octetsA
      putShort(1); putShort(20) // desktopSaveXGranularity, YGranularity
      putShort(0)               // pad2octetsA
      putShort(1)               // maximumOrderLevel
      putShort(0)               // numberFonts
      putShort(0x0022)          // orderFlags (NEGOTIATEORDERSUPPORT | ZEROBOUNDSDELTASSUPPORT)
      // 32-byte orderSupport (all 0 -> forces server to send raw/RLE bitmaps!)
      position(position() + 32)
      putShort(0); putShort(0)
      putInt(0); putInt(480 * 480)
      putShort(0); putShort(0); putShort(0); putShort(0)
    }.array()

    // 4. Input Capability Set (CAPSTYPE_INPUT = 0x000D, 88 bytes)
    val capInput = ByteBuffer.allocate(88).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0x000D); putShort(88)
      putShort(0x0011) // INPUT_FLAG_SCANCODES | INPUT_FLAG_UNICODE
      putShort(0)
      putInt(0x00000409) // keyboardLayout = US
      putInt(4); putInt(0); putInt(12)
      position(88)
    }.array()

    // 5. Share Capability Set (CAPSTYPE_SHARE = 0x0009, 8 bytes)
    val capShare = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(0x0009); putShort(8)
      putShort(0); putShort(0)
    }.array()

    val allCaps = capGeneral + capBitmap + capOrder + capInput + capShare
    val confirmBody = ByteArrayOutputStream().apply {
      val header = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort((16 + sourceDesc.size + 4 + allCaps.size).toShort())
        putShort(0x0013) // PDUTYPE_CONFIRMACTIVEPDU
        putShort(userChannelId.toShort())
        putInt(shareId)
        putShort(0x03EA) // originatorId
        putShort(sourceDesc.size.toShort())
        putShort((4 + allCaps.size).toShort())
      }.array()
      write(header)
      write(sourceDesc)
      write(byteArrayOf(0x05, 0x00, 0x00, 0x00)) // numCapabilities = 5
      write(allCaps)
    }.toByteArray()
    sendMcsSendDataRequest(out, ioChannelId, confirmBody)

    // Mandatory MS-RDPBCGR Connection Finalization Sequence so Windows starts streaming bitmaps!
    // A. Client Synchronize PDU (PDUTYPE2_SYNCHRONIZE = 0x1F)
    val syncPayload = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(1) // SYNCMSGTYPE_SYNC
      .putShort(1002)
      .array()
    sendShareDataPdu(out, pduType2 = 0x1F, payload = syncPayload)

    // B. Client Control PDU — Cooperate (PDUTYPE2_CONTROL = 0x14, action = 0x0004)
    val coopPayload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(0x0004).putShort(0).putInt(0).array()
    sendShareDataPdu(out, pduType2 = 0x14, payload = coopPayload)

    // C. Client Control PDU — Request Control (PDUTYPE2_CONTROL = 0x14, action = 0x0001)
    val reqCtrlPayload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(0x0001).putShort(0).putInt(0).array()
    sendShareDataPdu(out, pduType2 = 0x14, payload = reqCtrlPayload)

    // D. Client Font List PDU (PDUTYPE2_FONTLIST = 0x27)
    val fontListPayload = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
      .putShort(0).putShort(0).putShort(0x0003).putShort(0x0032).array()
    sendShareDataPdu(out, pduType2 = 0x27, payload = fontListPayload)
  }

  private fun sendShareDataPdu(out: DataOutputStream, pduType2: Int, payload: ByteArray) {
    val totalLen = 18 + payload.size
    val hdr = ByteBuffer.allocate(18).order(ByteOrder.LITTLE_ENDIAN).apply {
      putShort(totalLen.toShort())
      putShort(0x0017) // PDUTYPE_DATAPDU
      putShort(userChannelId.toShort())
      putInt(shareId)
      put(0) // pad1
      put(1) // streamId = STREAM_LOW
      putShort((payload.size + 4).toShort()) // uncompressedLength (pduType2 + compressedType + compressedLength + payload)
      put(pduType2.toByte())
      put(0) // compressedType
      putShort(0) // compressedLength
    }.array()
    sendMcsSendDataRequest(out, ioChannelId, hdr + payload)
  }

  private fun sendMcsSendDataRequest(out: DataOutputStream, channelId: Int, data: ByteArray) {
    val u = userChannelId - 1001
    val mcs = ByteArrayOutputStream().apply {
      write(0x64)
      write((u shr 8) and 0xFF); write(u and 0xFF)
      write((channelId shr 8) and 0xFF); write(channelId and 0xFF)
      write(0x70)
      if (data.size >= 0x80) {
        write(0x80 or ((data.size shr 8) and 0x7F))
        write(data.size and 0xFF)
      } else {
        write(data.size)
      }
      write(data)
    }.toByteArray()
    writeTpktX224Data(out, mcs)
  }

  private fun writeTpktX224Data(out: DataOutputStream, payload: ByteArray) {
    val totalLen = 7 + payload.size
    out.writeByte(0x03); out.writeByte(0x00); out.writeShort(totalLen)
    out.writeByte(0x02); out.writeByte(0xF0); out.writeByte(0x80)
    out.write(payload)
    out.flush()
  }

  private fun readTpktPacket(input: DataInputStream): ByteArray {
    val versionByte = input.readUnsignedByte()
    if (versionByte != 0x03) throw IllegalStateException("Unexpected TPKT version byte: 0x${versionByte.toString(16)}")
    return readTpktRemainder(input)
  }

  private fun readTpktRemainder(input: DataInputStream): ByteArray {
    input.readUnsignedByte() // reserved
    val totalLen = input.readUnsignedShort()
    val bodyLen = (totalLen - 4).coerceAtLeast(0)
    return ByteArray(bodyLen).also { input.readFully(it) }
  }

  private fun createRdpTlsContext(): SSLContext {
    val trustAll = arrayOf<TrustManager>(
      object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
      }
    )
    return SSLContext.getInstance("TLS").apply {
      init(null, trustAll, SecureRandom())
    }
  }

  private fun cleanup() {
    try { outStream?.close() } catch (_: Exception) {}
    outStream = null
    try { rawSocket?.close() } catch (_: Exception) {}
    rawSocket = null
  }

  companion object {
    private const val PROTOCOL_RDP = 0x00000000
    private const val PROTOCOL_SSL = 0x00000001
    private const val PROTOCOL_HYBRID = 0x00000002
  }
}
