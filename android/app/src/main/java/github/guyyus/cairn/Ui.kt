// SPDX-License-Identifier: GPL-3.0-only
package github.guyyus.cairn

import android.content.ContentValues
import android.content.Context
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.view.Gravity
import android.view.View
import android.widget.LinearLayout
import android.widget.TextView
import java.io.File
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun Context.dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

/** Colours and view builders, taken from the qWDTT screen. */
object Ui {
    val BG = android.graphics.Color.parseColor("#121218")
    val CARD = android.graphics.Color.parseColor("#1C1C25")
    val LINE = android.graphics.Color.parseColor("#2A2A36")
    val INPUT = android.graphics.Color.parseColor("#22222C")
    val INPUT_LINE = android.graphics.Color.parseColor("#3A3A48")
    val SEG = android.graphics.Color.parseColor("#2B2B36")
    val SEG_ON = android.graphics.Color.parseColor("#3E3A6B")
    val SEG_ON_LINE = android.graphics.Color.parseColor("#7A70C0")
    val BTN = android.graphics.Color.parseColor("#2B2B36")
    val BTN_LINE = android.graphics.Color.parseColor("#4A4A5A")
    val TEXT = android.graphics.Color.parseColor("#ECEAF5")
    val MUTED = android.graphics.Color.parseColor("#9A98AE")
    val ACCENT = android.graphics.Color.parseColor("#C5B8FF")
    val START = android.graphics.Color.parseColor("#C9BEFF")
    val START_TEXT = android.graphics.Color.parseColor("#1E1A3D")
    val STOP = android.graphics.Color.parseColor("#F5B9B9")
    val STOP_TEXT = android.graphics.Color.parseColor("#2B2350")
    val BAD = android.graphics.Color.parseColor("#FF8A8A")
    val GOOD = android.graphics.Color.parseColor("#A7D98A")

    class Segment(val view: View, private val paint: (String) -> Unit) {
        fun select(key: String) = paint(key)
    }

    fun box(fill: Int, radius: Float, stroke: Int = 0, strokeWidth: Int = 0): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = radius
            if (stroke != 0 && strokeWidth > 0) setStroke(strokeWidth, stroke)
        }

    fun text(ctx: Context, s: String, sp: Float, color: Int, bold: Boolean = false): TextView =
        TextView(ctx).apply {
            text = s
            textSize = sp
            setTextColor(color)
            if (bold) setTypeface(typeface, Typeface.BOLD)
        }

    /** Native Holo button. The colour arguments are kept for call-site compatibility and ignored. */
    fun button(ctx: Context, label: String, fill: Int, fg: Int, line: Int = 0, onClick: () -> Unit): android.widget.Button =
        android.widget.Button(ctx).apply {
            text = label
            setOnClickListener { onClick() }
        }

    /** Native Holo ToggleButtons in a row; exactly one is checked. */
    fun segment(ctx: Context, options: List<Pair<String, String>>, initial: String, onPick: (String) -> Unit): Segment {
        val holder = LinearLayout(ctx).apply { orientation = LinearLayout.HORIZONTAL }
        val views = HashMap<String, android.widget.ToggleButton>()
        fun paint(key: String) {
            for ((k, tb) in views) {
                tb.isChecked = k == key
                tb.typeface = if (k == key) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
        }
        for ((key, label) in options) {
            val tb = android.widget.ToggleButton(ctx).apply {
                textOn = label
                textOff = label
                text = label
                setOnClickListener {
                    paint(key)
                    onPick(key)
                }
            }
            views[key] = tb
            holder.addView(tb, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        }
        paint(initial)
        return Segment(holder) { key -> paint(key) }
    }

    /** Plain padded group; no custom background, so the Holo theme shows through. */
    fun card(ctx: Context): LinearLayout = LinearLayout(ctx).apply {
        orientation = LinearLayout.VERTICAL
        setPadding(ctx.dp(8), ctx.dp(8), ctx.dp(8), ctx.dp(8))
    }

    /** Full-width block with optional top and bottom margin in dp. */
    fun lp(ctx: Context, topDp: Int = 0, bottomDp: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            setMargins(0, ctx.dp(topDp), 0, ctx.dp(bottomDp))
        }

    /** Wrapped-size item in a horizontal row, with a right margin in dp. */
    fun wrap(ctx: Context, endDp: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT).apply {
            setMargins(0, 0, ctx.dp(endDp), 0)
        }

    /** Equal-or-weighted item in a horizontal row, with a right margin in dp. */
    fun weight(ctx: Context, w: Float, endDp: Int = 0): LinearLayout.LayoutParams =
        LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, w).apply {
            setMargins(0, 0, ctx.dp(endDp), 0)
        }
}

/** Writes the log text to Downloads. Returns where it went. Throws on failure. */
fun saveLogFile(ctx: Context, text: String): String {
    val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
    val name = "cairn-log-$stamp.txt"
    val bytes = text.toByteArray(Charsets.UTF_8)
    if (Build.VERSION.SDK_INT >= 29) {
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, "text/plain")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val resolver = ctx.contentResolver
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw IOException("MediaStore insert failed")
        resolver.openOutputStream(uri)?.use { it.write(bytes) } ?: throw IOException("no output stream")
        val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
        resolver.update(uri, done, null, null)
        return "Download/$name"
    }
    val dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS)
    dir.mkdirs()
    val file = File(dir, name)
    file.writeBytes(bytes)
    return file.absolutePath
}
