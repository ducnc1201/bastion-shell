package com.example.protocol

import android.graphics.Bitmap
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import com.example.data.model.SessionProfile
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.DESKeySpec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class DesktopFrameState(
  val image: ImageBitmap? = null,
  val width: Int = 0,
  val height: Int = 0,
  val desktopName: String = "",
  val frameVersion: Long = 0L,
)

interface RemoteDesktopSessionEngine {
  val status: StateFlow<ConnectionStatus>
  val errorMessage: StateFlow<String?>
  val frameState: StateFlow<DesktopFrameState>
  val diagnosticsLog: StateFlow<List<String>>
  val viewOnly: Boolean

  fun connect()
  fun disconnect()
  fun sendPointerEvent(x: Int, y: Int, buttonMask: Int)
  fun sendKeyText(text: String)
  fun sendSpecialKey(key: DesktopSpecialKey)
}

enum class DesktopSpecialKey(val label: String, val x11KeySym: Int, val rdpScanCode: Int) {
  ESCAPE("Esc", 0xFF1B, 0x01),
  TAB("Tab", 0xFF09, 0x0F),
  ENTER("Enter", 0xFF0D, 0x1C),
  BACKSPACE("Bksp", 0xFF08, 0x0E),
  CTRL_ALT_DEL("Ctrl+Alt+Del", 0xFFFF, 0x53),
  SUPER("Super", 0xFFEB, 0x5B),
  UP("↑", 0xFF52, 0x48),
  DOWN("↓", 0xFF50, 0x50),
  LEFT("←", 0xFF51, 0x4B),
  RIGHT("→", 0xFF53, 0x4D),
}

/**
 * Pure-Kotlin RFC 6143 VNC (RFB 3.3 / 3.8) client engine with:
 * - Security negotiation (None & DES-challenge VNC Authentication)
 * - 32-bit BGRA framebuffer streaming (Raw, CopyRect, DesktopSize pseudo-encoding)
 * - Live PointerEvent (mouse/right-click/scroll) and X11 KeySym Keyboard injection
 */
class VncSessionEngine(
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

  override val viewOnly: Boolean = profile.secrets.vncViewOnly

  private var socket: Socket? = null
  private var outStream: DataOutputStream? = null
  private var ioJob: Job? = null
  private val writeLock = Any()

  private var fbWidth = 0
  private var fbHeight = 0
  private var pixels = IntArray(0)
  private var version = 0L

  private fun log(msg: String) {
    _diagnosticsLog.value = (_diagnosticsLog.value + msg).takeLast(40)
  }

  override fun connect() {
    disconnect()
    _status.value = ConnectionStatus.CONNECTING
    _errorMessage.value = null
    log("Connecting VNC (RFB 3.8) to ${profile.host}:${profile.port}...")

    ioJob = scope.launch(Dispatchers.IO) {
      try {
        val sock = Socket()
        sock.tcpNoDelay = true
        sock.connect(InetSocketAddress(profile.host.trim(), profile.port), 15_000)
        sock.soTimeout = 30_000
        socket = sock

        val input = DataInputStream(BufferedInputStream(sock.getInputStream()))
        val output = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))
        outStream = output

        // 1. ProtocolVersion Handshake (12 bytes: "RFB 003.008\n")
        val verBytes = ByteArray(12)
        input.readFully(verBytes)
        val serverVer = String(verBytes, StandardCharsets.US_ASCII).trim()
        log("Server version: $serverVer")
        val minor = serverVer.takeLast(3).toIntOrNull() ?: 8
        val negotiated = if (minor >= 8) "RFB 003.008\n" else "RFB 003.003\n"
        output.write(negotiated.toByteArray(StandardCharsets.US_ASCII))
        output.flush()

        // 2. Security Negotiation
        val selectedSecType: Int
        if (minor >= 7) {
          val count = input.readUnsignedByte()
          if (count == 0) {
            val reasonLen = input.readInt()
            val reason = ByteArray(reasonLen.coerceIn(0, 1024)).also { input.readFully(it) }
            throw IllegalStateException("VNC refused: ${String(reason, StandardCharsets.UTF_8)}")
          }
          val types = ByteArray(count).also { input.readFully(it) }.map { it.toInt() and 0xFF }
          selectedSecType = when {
            types.contains(1) && profile.secrets.password.isEmpty() -> 1 // None
            types.contains(2) -> 2 // VNC Authentication
            types.contains(1) -> 1
            else -> throw IllegalStateException("Unsupported VNC security types: $types")
          }
          output.writeByte(selectedSecType)
          output.flush()
        } else {
          selectedSecType = input.readInt()
          if (selectedSecType == 0) throw IllegalStateException("VNC 3.3 connection refused by server")
        }

        if (selectedSecType == 2) {
          log("Authenticating with VNC DES challenge...")
          val challenge = ByteArray(16).also { input.readFully(it) }
          val response = encryptVncChallenge(challenge, profile.secrets.password)
          output.write(response)
          output.flush()
        }

        if (minor >= 8 || selectedSecType == 2) {
          val secResult = input.readInt()
          if (secResult != 0) {
            val reason = if (minor >= 8 && input.available() >= 4) {
              val len = input.readInt().coerceIn(0, 512)
              String(ByteArray(len).also { input.readFully(it) }, StandardCharsets.UTF_8)
            } else "Authentication failed"
            throw SecurityException("VNC auth rejected: $reason")
          }
        }

        // 3. ClientInit (shared = 1)
        output.writeByte(1)
        output.flush()

        // 4. ServerInit
        fbWidth = input.readUnsignedShort()
        fbHeight = input.readUnsignedShort()
        val serverPixelFormat = ByteArray(16).also { input.readFully(it) }
        val nameLen = input.readInt().coerceIn(0, 512)
        val desktopName = String(ByteArray(nameLen).also { input.readFully(it) }, StandardCharsets.UTF_8)
        log("Desktop '$desktopName' (${fbWidth}x$fbHeight), server bpp=${serverPixelFormat[0].toInt() and 0xFF}")
        allocateFramebuffer(fbWidth, fbHeight)

        // 5. SetPixelFormat -> 32-bit BGRA little-endian
        writeSetPixelFormat32(output)

        // 6. SetEncodings -> Raw (0), CopyRect (1), DesktopSize (-223)
        output.writeByte(2)
        output.writeByte(0)
        output.writeShort(3)
        output.writeInt(0) // Raw
        output.writeInt(1) // CopyRect
        output.writeInt(-223) // DesktopSize pseudo-encoding
        output.flush()

        _status.value = ConnectionStatus.CONNECTED
        publishFrame(desktopName)

        // Request initial full framebuffer
        requestFramebufferUpdate(output, incremental = false)

        // 7. Server-to-Client event loop
        sock.soTimeout = 0
        while (isActive && !sock.isClosed) {
          val msgType = input.readUnsignedByte()
          when (msgType) {
            0 -> { // FramebufferUpdate
              input.readUnsignedByte() // padding
              val rectCount = input.readUnsignedShort()
              for (r in 0 until rectCount) {
                val rx = input.readUnsignedShort()
                val ry = input.readUnsignedShort()
                val rw = input.readUnsignedShort()
                val rh = input.readUnsignedShort()
                val encoding = input.readInt()
                when (encoding) {
                  0 -> readRawRect(input, rx, ry, rw, rh)
                  1 -> {
                    val srcX = input.readUnsignedShort()
                    val srcY = input.readUnsignedShort()
                    applyCopyRect(srcX, srcY, rx, ry, rw, rh)
                  }
                  -223 -> {
                    allocateFramebuffer(rw, rh)
                    log("Remote desktop resized to ${rw}x$rh")
                  }
                  else -> {
                    log("Unsupported VNC encoding $encoding; disconnecting")
                    throw IllegalStateException("Unsupported VNC encoding: $encoding")
                  }
                }
              }
              publishFrame(desktopName)
              requestFramebufferUpdate(output, incremental = true)
            }
            1 -> { // SetColourMapEntries
              input.readUnsignedByte()
              input.readUnsignedShort()
              val nColors = input.readUnsignedShort()
              input.skipBytes(nColors * 6)
            }
            2 -> {} // Bell
            3 -> { // ServerCutText
              input.skipBytes(3)
              val len = input.readInt().coerceIn(0, 1_048_576)
              input.skipBytes(len)
            }
            else -> log("Ignored VNC message type $msgType")
          }
        }
        if (_status.value == ConnectionStatus.CONNECTED) {
          _status.value = ConnectionStatus.DISCONNECTED
          log("VNC session closed.")
        }
      } catch (e: Exception) {
        val msg = e.localizedMessage ?: e.javaClass.simpleName
        _errorMessage.value = msg
        _status.value = ConnectionStatus.ERROR
        log("VNC error: $msg")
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
    if (viewOnly || _status.value != ConnectionStatus.CONNECTED) return
    val clampedX = x.coerceIn(0, (fbWidth - 1).coerceAtLeast(0))
    val clampedY = y.coerceIn(0, (fbHeight - 1).coerceAtLeast(0))
    scope.launch(Dispatchers.IO) {
      synchronized(writeLock) {
        try {
          outStream?.let { out ->
            out.writeByte(5) // PointerEvent
            out.writeByte(buttonMask and 0xFF)
            out.writeShort(clampedX)
            out.writeShort(clampedY)
            out.flush()
          }
        } catch (_: Exception) {
        }
      }
    }
  }

  override fun sendKeyText(text: String) {
    if (viewOnly || _status.value != ConnectionStatus.CONNECTED) return
    scope.launch(Dispatchers.IO) {
      synchronized(writeLock) {
        try {
          val out = outStream ?: return@launch
          for (ch in text) {
            val sym = when (ch) {
              '\n', '\r' -> 0xFF0D
              '\t' -> 0xFF09
              '\b' -> 0xFF08
              else -> ch.code
            }
            writeKeyEvent(out, true, sym)
            writeKeyEvent(out, false, sym)
          }
          out.flush()
        } catch (_: Exception) {
        }
      }
    }
  }

  override fun sendSpecialKey(key: DesktopSpecialKey) {
    if (viewOnly || _status.value != ConnectionStatus.CONNECTED) return
    scope.launch(Dispatchers.IO) {
      synchronized(writeLock) {
        try {
          val out = outStream ?: return@launch
          if (key == DesktopSpecialKey.CTRL_ALT_DEL) {
            writeKeyEvent(out, true, 0xFFE3) // Ctrl_L
            writeKeyEvent(out, true, 0xFFE9) // Alt_L
            writeKeyEvent(out, true, 0xFFFF) // Delete
            writeKeyEvent(out, false, 0xFFFF)
            writeKeyEvent(out, false, 0xFFE9)
            writeKeyEvent(out, false, 0xFFE3)
          } else {
            writeKeyEvent(out, true, key.x11KeySym)
            writeKeyEvent(out, false, key.x11KeySym)
          }
          out.flush()
        } catch (_: Exception) {
        }
      }
    }
  }

  private fun writeKeyEvent(out: DataOutputStream, down: Boolean, keySym: Int) {
    out.writeByte(4)
    out.writeByte(if (down) 1 else 0)
    out.writeShort(0)
    out.writeInt(keySym)
  }

  private fun writeSetPixelFormat32(out: DataOutputStream) {
    out.writeByte(0) // SetPixelFormat
    out.writeByte(0); out.writeByte(0); out.writeByte(0)
    out.writeByte(32) // bpp
    out.writeByte(24) // depth
    out.writeByte(0)  // big-endian = false (little-endian)
    out.writeByte(1)  // true-color = true
    out.writeShort(255) // red-max
    out.writeShort(255) // green-max
    out.writeShort(255) // blue-max
    out.writeByte(16) // red-shift
    out.writeByte(8)  // green-shift
    out.writeByte(0)  // blue-shift
    out.writeByte(0); out.writeByte(0); out.writeByte(0)
    out.flush()
  }

  private fun requestFramebufferUpdate(out: DataOutputStream, incremental: Boolean) {
    synchronized(writeLock) {
      out.writeByte(3) // FramebufferUpdateRequest
      out.writeByte(if (incremental) 1 else 0)
      out.writeShort(0)
      out.writeShort(0)
      out.writeShort(fbWidth)
      out.writeShort(fbHeight)
      out.flush()
    }
  }

  private fun allocateFramebuffer(w: Int, h: Int) {
    fbWidth = w.coerceIn(1, 4096)
    fbHeight = h.coerceIn(1, 4096)
    pixels = IntArray(fbWidth * fbHeight) { 0xFF0D1217.toInt() }
  }

  private fun readRawRect(input: DataInputStream, rx: Int, ry: Int, rw: Int, rh: Int) {
    val rowBuf = ByteArray(rw * 4)
    for (row in 0 until rh) {
      input.readFully(rowBuf)
      val dstY = ry + row
      if (dstY !in 0 until fbHeight) continue
      val dstRowOff = dstY * fbWidth
      for (col in 0 until rw) {
        val dstX = rx + col
        if (dstX !in 0 until fbWidth) continue
        val off = col * 4
        val b = rowBuf[off].toInt() and 0xFF
        val g = rowBuf[off + 1].toInt() and 0xFF
        val r = rowBuf[off + 2].toInt() and 0xFF
        pixels[dstRowOff + dstX] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
      }
    }
  }

  private fun applyCopyRect(srcX: Int, srcY: Int, dstX: Int, dstY: Int, rw: Int, rh: Int) {
    val copy = IntArray(rw * rh)
    for (row in 0 until rh) {
      val sy = srcY + row
      if (sy !in 0 until fbHeight) continue
      for (col in 0 until rw) {
        val sx = srcX + col
        if (sx in 0 until fbWidth) copy[row * rw + col] = pixels[sy * fbWidth + sx]
      }
    }
    for (row in 0 until rh) {
      val dy = dstY + row
      if (dy !in 0 until fbHeight) continue
      for (col in 0 until rw) {
        val dx = dstX + col
        if (dx in 0 until fbWidth) pixels[dy * fbWidth + dx] = copy[row * rw + col]
      }
    }
  }

  private fun publishFrame(desktopName: String) {
    if (fbWidth <= 0 || fbHeight <= 0) return
    val bmp = Bitmap.createBitmap(pixels, fbWidth, fbHeight, Bitmap.Config.ARGB_8888)
    version++
    _frameState.value = DesktopFrameState(
      image = bmp.asImageBitmap(),
      width = fbWidth,
      height = fbHeight,
      desktopName = desktopName,
      frameVersion = version,
    )
  }

  /**
   * RFC 6143 §7.2.2: VNC reverses bit order in every byte of the 8-byte DES password key.
   */
  private fun encryptVncChallenge(challenge: ByteArray, password: String): ByteArray {
    val rawKey = ByteArray(8)
    val pwBytes = password.toByteArray(StandardCharsets.ISO_8859_1)
    for (i in 0 until minOf(8, pwBytes.size)) {
      rawKey[i] = reverseBits(pwBytes[i])
    }
    val keySpec = DESKeySpec(rawKey)
    val secretKey = SecretKeyFactory.getInstance("DES").generateSecret(keySpec)
    val cipher = Cipher.getInstance("DES/ECB/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, secretKey)
    return cipher.doFinal(challenge)
  }

  private fun reverseBits(b: Byte): Byte {
    var v = b.toInt() and 0xFF
    var r = 0
    repeat(8) {
      r = (r shl 1) or (v and 1)
      v = v ushr 1
    }
    return r.toByte()
  }

  private fun cleanup() {
    try { outStream?.close() } catch (_: Exception) {}
    outStream = null
    try { socket?.close() } catch (_: Exception) {}
    socket = null
  }
}
