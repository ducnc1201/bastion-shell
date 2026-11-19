package com.example.protocol

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import com.example.ui.theme.TerminalColorScheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class TerminalCell(
  val ch: Char = ' ',
  val fgIdx: Int = -1, // -1 default, 0..255 indexed, or 0x1000000 | rgb
  val bgIdx: Int = -1,
  val bold: Boolean = false,
  val italic: Boolean = false,
  val underline: Boolean = false,
  val inverse: Boolean = false,
)

data class TerminalSnapshot(
  val lines: List<List<TerminalCell>>,
  val cursorRow: Int,
  val cursorCol: Int,
  val cols: Int,
  val rows: Int,
  val title: String,
  val version: Long,
)

/**
 * VT100 / xterm-256color ANSI terminal state machine with scrollback buffer,
 * SGR 16/256/truecolor styling, CSI cursor & erase commands, and OSC title parsing.
 */
class TerminalEmulator(
  initialCols: Int = 80,
  initialRows: Int = 24,
  private val maxScrollback: Int = 1500,
) {
  private val lock = Any()
  private var cols = initialCols.coerceIn(20, 240)
  private var rows = initialRows.coerceIn(8, 120)

  private val scrollback = ArrayDeque<Array<TerminalCell>>()
  private var screen = Array(rows) { Array(cols) { TerminalCell() } }
  private var cursorRow = 0
  private var cursorCol = 0
  private var savedRow = 0
  private var savedCol = 0
  private var title = ""

  // Current SGR attributes
  private var curFg = -1
  private var curBg = -1
  private var curBold = false
  private var curItalic = false
  private var curUnderline = false
  private var curInverse = false

  // Escape parser state
  private enum class ParseState { NORMAL, ESC, CSI, OSC, OSC_ESC }
  private var state = ParseState.NORMAL
  private val csiBuf = StringBuilder()
  private val oscBuf = StringBuilder()
  private var version = 0L

  private val _snapshot = MutableStateFlow(buildSnapshotLocked())
  val snapshot: StateFlow<TerminalSnapshot> = _snapshot.asStateFlow()

  fun resize(newCols: Int, newRows: Int) = synchronized(lock) {
    val c = newCols.coerceIn(24, 240)
    val r = newRows.coerceIn(10, 120)
    if (c == cols && r == rows) return
    val newScreen = Array(r) { rowIdx ->
      Array(c) { colIdx ->
        if (rowIdx < rows && colIdx < cols) screen[rowIdx][colIdx] else TerminalCell()
      }
    }
    cols = c
    rows = r
    screen = newScreen
    cursorRow = cursorRow.coerceIn(0, rows - 1)
    cursorCol = cursorCol.coerceIn(0, cols - 1)
    publishLocked()
  }

  fun appendSystemNotice(text: String) {
    feed("\r\n\u001B[36m$text\u001B[0m\r\n")
  }

  fun clearAll() = synchronized(lock) {
    scrollback.clear()
    for (r in 0 until rows) {
      for (c in 0 until cols) screen[r][c] = TerminalCell()
    }
    cursorRow = 0
    cursorCol = 0
    publishLocked()
  }

  fun getPlainText(): String = synchronized(lock) {
    val sb = StringBuilder()
    for (line in scrollback) {
      sb.append(line.joinToString("") { it.ch.toString() }.trimEnd()).append('\n')
    }
    for (line in screen) {
      sb.append(line.joinToString("") { it.ch.toString() }.trimEnd()).append('\n')
    }
    sb.toString().trimEnd()
  }

  fun feed(text: String) = synchronized(lock) {
    for (ch in text) {
      processCharLocked(ch)
    }
    publishLocked()
  }

  private fun processCharLocked(ch: Char) {
    when (state) {
      ParseState.NORMAL -> when (ch) {
        '\u001B' -> state = ParseState.ESC
        '\r' -> cursorCol = 0
        '\n' -> lineFeedLocked()
        '\b' -> if (cursorCol > 0) cursorCol--
        '\t' -> {
          val nextTab = ((cursorCol / 8) + 1) * 8
          cursorCol = minOf(nextTab, cols - 1)
        }
        '\u0007' -> {} // BEL
        else -> if (ch.code >= 0x20) putCharLocked(ch)
      }
      ParseState.ESC -> when (ch) {
        '[' -> {
          csiBuf.setLength(0)
          state = ParseState.CSI
        }
        ']' -> {
          oscBuf.setLength(0)
          state = ParseState.OSC
        }
        '7' -> {
          savedRow = cursorRow
          savedCol = cursorCol
          state = ParseState.NORMAL
        }
        '8' -> {
          cursorRow = savedRow.coerceIn(0, rows - 1)
          cursorCol = savedCol.coerceIn(0, cols - 1)
          state = ParseState.NORMAL
        }
        'c' -> {
          resetSgrLocked()
          clearScreenLocked(2)
          cursorRow = 0
          cursorCol = 0
          state = ParseState.NORMAL
        }
        '(', ')' -> state = ParseState.NORMAL // Charset designation simplified
        else -> state = ParseState.NORMAL
      }
      ParseState.CSI -> {
        if (ch.code in 0x40..0x7E) {
          handleCsiLocked(csiBuf.toString(), ch)
          state = ParseState.NORMAL
        } else {
          csiBuf.append(ch)
        }
      }
      ParseState.OSC -> when (ch) {
        '\u0007' -> {
          handleOscLocked(oscBuf.toString())
          state = ParseState.NORMAL
        }
        '\u001B' -> state = ParseState.OSC_ESC
        else -> if (oscBuf.length < 256) oscBuf.append(ch)
      }
      ParseState.OSC_ESC -> {
        if (ch == '\\') handleOscLocked(oscBuf.toString())
        state = ParseState.NORMAL
      }
    }
  }

  private fun putCharLocked(ch: Char) {
    if (cursorCol >= cols) {
      cursorCol = 0
      lineFeedLocked()
    }
    screen[cursorRow][cursorCol] = TerminalCell(
      ch = ch,
      fgIdx = curFg,
      bgIdx = curBg,
      bold = curBold,
      italic = curItalic,
      underline = curUnderline,
      inverse = curInverse,
    )
    cursorCol++
  }

  private fun lineFeedLocked() {
    if (cursorRow < rows - 1) {
      cursorRow++
    } else {
      scrollUpLocked()
    }
  }

  private fun scrollUpLocked() {
    scrollback.addLast(screen[0].copyOf())
    while (scrollback.size > maxScrollback) scrollback.removeFirst()
    for (r in 0 until rows - 1) {
      screen[r] = screen[r + 1]
    }
    screen[rows - 1] = Array(cols) { TerminalCell() }
  }

  private fun handleOscLocked(osc: String) {
    val sep = osc.indexOf(';')
    if (sep > 0) {
      val code = osc.substring(0, sep)
      if (code == "0" || code == "2") {
        title = osc.substring(sep + 1).trim()
      }
    }
  }

  private fun handleCsiLocked(rawParams: String, cmd: Char) {
    val isPrivate = rawParams.startsWith("?")
    val cleaned = if (isPrivate) rawParams.drop(1) else rawParams
    val params = if (cleaned.isEmpty()) emptyList() else cleaned.split(';').map { it.toIntOrNull() ?: 0 }
    fun p(idx: Int, default: Int) = params.getOrNull(idx)?.takeIf { it > 0 } ?: default

    when (cmd) {
      'A' -> cursorRow = (cursorRow - p(0, 1)).coerceAtLeast(0)
      'B' -> cursorRow = (cursorRow + p(0, 1)).coerceAtMost(rows - 1)
      'C' -> cursorCol = (cursorCol + p(0, 1)).coerceAtMost(cols - 1)
      'D' -> cursorCol = (cursorCol - p(0, 1)).coerceAtLeast(0)
      'H', 'f' -> {
        cursorRow = (p(0, 1) - 1).coerceIn(0, rows - 1)
        cursorCol = (p(1, 1) - 1).coerceIn(0, cols - 1)
      }
      'G' -> cursorCol = (p(0, 1) - 1).coerceIn(0, cols - 1)
      'd' -> cursorRow = (p(0, 1) - 1).coerceIn(0, rows - 1)
      'J' -> clearScreenLocked(params.firstOrNull() ?: 0)
      'K' -> clearLineLocked(params.firstOrNull() ?: 0)
      'm' -> handleSgrLocked(if (params.isEmpty()) listOf(0) else params)
      's' -> {
        savedRow = cursorRow
        savedCol = cursorCol
      }
      'u' -> {
        cursorRow = savedRow.coerceIn(0, rows - 1)
        cursorCol = savedCol.coerceIn(0, cols - 1)
      }
      'P' -> {
        val count = p(0, 1)
        val line = screen[cursorRow]
        for (c in cursorCol until cols) {
          line[c] = if (c + count < cols) line[c + count] else TerminalCell()
        }
      }
      '@' -> {
        val count = p(0, 1)
        val line = screen[cursorRow]
        for (c in cols - 1 downTo cursorCol) {
          line[c] = if (c - count >= cursorCol) line[c - count] else TerminalCell()
        }
      }
      'X' -> {
        val count = p(0, 1)
        val line = screen[cursorRow]
        for (c in cursorCol until minOf(cols, cursorCol + count)) {
          line[c] = TerminalCell()
        }
      }
      else -> {} // Ignore unsupported private modes gracefully
    }
  }

  private fun clearScreenLocked(mode: Int) {
    when (mode) {
      0 -> {
        clearLineLocked(0)
        for (r in cursorRow + 1 until rows) {
          screen[r] = Array(cols) { TerminalCell() }
        }
      }
      1 -> {
        clearLineLocked(1)
        for (r in 0 until cursorRow) {
          screen[r] = Array(cols) { TerminalCell() }
        }
      }
      2, 3 -> {
        for (r in 0 until rows) screen[r] = Array(cols) { TerminalCell() }
        if (mode == 3) scrollback.clear()
      }
    }
  }

  private fun clearLineLocked(mode: Int) {
    val line = screen[cursorRow]
    when (mode) {
      0 -> for (c in cursorCol until cols) line[c] = TerminalCell()
      1 -> for (c in 0..cursorCol.coerceAtMost(cols - 1)) line[c] = TerminalCell()
      2 -> for (c in 0 until cols) line[c] = TerminalCell()
    }
  }

  private fun resetSgrLocked() {
    curFg = -1
    curBg = -1
    curBold = false
    curItalic = false
    curUnderline = false
    curInverse = false
  }

  private fun handleSgrLocked(params: List<Int>) {
    var i = 0
    while (i < params.size) {
      when (val code = params[i]) {
        0 -> resetSgrLocked()
        1 -> curBold = true
        3 -> curItalic = true
        4 -> curUnderline = true
        7 -> curInverse = true
        22 -> curBold = false
        23 -> curItalic = false
        24 -> curUnderline = false
        27 -> curInverse = false
        in 30..37 -> curFg = code - 30
        39 -> curFg = -1
        in 40..47 -> curBg = code - 40
        49 -> curBg = -1
        in 90..97 -> curFg = code - 90 + 8
        in 100..107 -> curBg = code - 100 + 8
        38, 48 -> {
          val isFg = code == 38
          val mode = params.getOrNull(i + 1)
          if (mode == 5 && i + 2 < params.size) {
            val idx = params[i + 2].coerceIn(0, 255)
            if (isFg) curFg = idx else curBg = idx
            i += 2
          } else if (mode == 2 && i + 4 < params.size) {
            val r = params[i + 2].coerceIn(0, 255)
            val g = params[i + 3].coerceIn(0, 255)
            val b = params[i + 4].coerceIn(0, 255)
            val rgb = 0x1000000 or (r shl 16) or (g shl 8) or b
            if (isFg) curFg = rgb else curBg = rgb
            i += 4
          }
        }
      }
      i++
    }
  }

  private fun buildSnapshotLocked(): TerminalSnapshot {
    val allLines = ArrayList<List<TerminalCell>>(scrollback.size + rows)
    for (line in scrollback) allLines.add(line.toList())
    for (line in screen) allLines.add(line.toList())
    return TerminalSnapshot(
      lines = allLines,
      cursorRow = scrollback.size + cursorRow,
      cursorCol = cursorCol,
      cols = cols,
      rows = rows,
      title = title,
      version = version,
    )
  }

  private fun publishLocked() {
    version++
    _snapshot.value = buildSnapshotLocked()
  }

  companion object {
    fun renderLine(
      cells: List<TerminalCell>,
      cursorCol: Int?,
      scheme: TerminalColorScheme,
    ): AnnotatedString {
      // Trim trailing blank cells past cursor for crisp scrolling performance
      var end = cells.size
      val minEnd = (cursorCol ?: -1) + 1
      while (end > minEnd && end > 0 && isDefaultBlank(cells[end - 1])) {
        end--
      }
      if (end == 0) return AnnotatedString(" ")

      return buildAnnotatedString {
        for (idx in 0 until end) {
          val cell = cells[idx]
          val isCursor = cursorCol != null && idx == cursorCol
          val baseFg = resolveColor(cell.fgIdx, scheme.foreground, scheme)
          val baseBg = resolveColor(cell.bgIdx, Color.Transparent, scheme)

          val fg = when {
            isCursor -> scheme.background
            cell.inverse -> if (cell.bgIdx == -1) scheme.background else baseBg
            else -> baseFg
          }
          val bg = when {
            isCursor -> scheme.cursor
            cell.inverse -> baseFg
            else -> baseBg
          }

          val startPos = length
          append(cell.ch)
          addStyle(
            SpanStyle(
              color = fg,
              background = bg,
              fontWeight = if (cell.bold) FontWeight.Bold else FontWeight.Normal,
              fontStyle = if (cell.italic) FontStyle.Italic else FontStyle.Normal,
              textDecoration = if (cell.underline) TextDecoration.Underline else TextDecoration.None,
            ),
            start = startPos,
            end = startPos + 1,
          )
        }
      }
    }

    private fun isDefaultBlank(cell: TerminalCell): Boolean =
      cell.ch == ' ' && cell.bgIdx == -1 && !cell.inverse && !cell.underline

    private fun resolveColor(idx: Int, default: Color, scheme: TerminalColorScheme): Color {
      if (idx == -1) return default
      if ((idx and 0x1000000) != 0) {
        val r = (idx shr 16) and 0xFF
        val g = (idx shr 8) and 0xFF
        val b = idx and 0xFF
        return Color(r, g, b)
      }
      if (idx in 0..15) return scheme.ansiPalette[idx]
      if (idx in 16..231) {
        val c = idx - 16
        val r = (c / 36) * 51
        val g = ((c / 6) % 6) * 51
        val b = (c % 6) * 51
        return Color(r, g, b)
      }
      val gray = ((idx - 232).coerceIn(0, 23) * 10 + 8)
      return Color(gray, gray, gray)
    }
  }
}
