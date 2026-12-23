package dev.selinuxswitcher

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.graphics.Color
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class MainActivity : Activity() {
    private val worker = Executors.newSingleThreadExecutor()
    @Volatile private var working = false
    private var selectedSu: String? = null
    private lateinit var status: TextView
    private lateinit var details: TextView
    private lateinit var log: TextView
    private lateinit var permissive: Button
    private lateinit var enforcing: Button

    private val suCandidates = listOf(
        "su",
        "/data/adb/df/sbin/su",
        "/data/adb/magisk/su",
        "/system/xbin/su",
        "/system/bin/su"
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(16, 19, 24)
        window.navigationBarColor = Color.rgb(16, 19, 24)
        buildUi()
        refresh()
    }

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(20))
            setBackgroundColor(Color.rgb(16, 19, 24))
        }
        val scroll = ScrollView(this)
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        scroll.addView(content)

        content.addView(text("SELinux Switcher", 26, Color.WHITE, true))
        content.addView(text("Inspect SELinux and use a compatible installed root provider.", 14, 0xFFB8C0CC.toInt()))
        content.addView(space(18))

        status = text("Checking SELinux…", 22, 0xFF80CBC4.toInt(), true)
        content.addView(status)
        content.addView(space(14))

        content.addView(text("DEVICE & KERNEL", 12, 0xFF80CBC4.toInt(), true))
        details = text("Loading device information…", 14, Color.WHITE)
        details.setPadding(0, dp(8), 0, dp(16))
        content.addView(details)

        content.addView(text("MODE CONTROL", 12, 0xFF80CBC4.toInt(), true))
        permissive = button("Switch to Permissive") { changeMode(false) }
        enforcing = button("Restore Enforcing") { changeMode(true) }
        content.addView(permissive)
        content.addView(enforcing)
        content.addView(button("Refresh status") { refresh() })

        content.addView(space(18))
        content.addView(text("DIAGNOSTICS", 12, 0xFF80CBC4.toInt(), true))
        log = text("No operations yet.", 13, 0xFFD0D7DE.toInt())
        log.setPadding(0, dp(8), 0, 0)
        content.addView(log)
        content.addView(space(18))
        content.addView(text("Root access is not created by this app. It checks standard su locations and the AnonySHU/DFRoot su path, if installed and permitted. The AnonySHU kernel module found in the supplied APK targets a different kernel generation and is not bundled or loaded. Permissive SELinux weakens Android security.", 12, 0xFFFFCC80.toInt()))

        root.addView(scroll, LinearLayout.LayoutParams(-1, 0, 1f))
        setContentView(root)
    }

    private fun refresh() {
        setBusy(true)
        worker.execute {
            selectedSu = null
            var rootResult = ShellResult(127, "No supported su executable found")
            for (candidate in suCandidates) {
                val test = runSu(candidate, "id")
                if (test.exitCode == 0 && test.output.contains("uid=0")) {
                    selectedSu = candidate
                    rootResult = test
                    break
                }
                if (candidate == "su" || File(candidate).exists()) rootResult = test
            }
            val state = readMode()
            val kernel = System.getProperty("os.version") ?: "unknown"
            val abi = Build.SUPPORTED_ABIS.joinToString()
            val family = kernel.substringBefore('-').split('.').take(2).joinToString(".")
            val gki = if (kernel.contains("android", true) || kernel.contains("gki", true)) "GKI-like marker detected (heuristic)" else "No GKI marker; likely vendor/non-GKI (heuristic)"
            val report = """
Device: ${Build.MANUFACTURER} ${Build.MODEL}
Android: ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})
Build: ${Build.DISPLAY}
Kernel: $kernel
Kernel family: $family (diagnostic only)
ABI: $abi
Kernel type: $gki
Root interface: ${selectedSu ?: "No usable su access detected"}
""".trimIndent()
            runOnUiThread {
                status.text = "SELinux: ${state ?: "UNKNOWN"}"
                details.text = report
                log.text = if (selectedSu != null) "Root check succeeded using $selectedSu\n${rootResult.output}" else "Root check failed. Last result: ${rootResult.output.ifBlank { "su unavailable or permission denied" }}"
                setBusy(false)
            }
        }
    }

    private fun changeMode(enforcingMode: Boolean) {
        setBusy(true)
        worker.execute {
            val su = selectedSu
            val result = if (su == null) ShellResult(127, "No root provider passed the uid=0 check. Install/configure a compatible root provider first.") else runSu(su, "setenforce ${if (enforcingMode) "1" else "0"}")
            val state = readMode()
            runOnUiThread {
                status.text = "SELinux: ${state ?: "UNKNOWN"}"
                val desired = if (enforcingMode) "1" else "0"
                val expected = if (enforcingMode) "ENFORCING" else "PERMISSIVE"
                log.text = buildString {
                    append("Root provider: ${su ?: "none"}\n")
                    append("Command: setenforce $desired\n")
                    append("su exit code: ${result.exitCode}\n")
                    append("Output: ${result.output.ifBlank { "(no output)" }}\n")
                    append("Verified state: ${state ?: "unavailable"}\n")
                    append(if (state == expected) "SUCCESS: requested state verified." else "NOT VERIFIED: provider unavailable, permission denied, or kernel policy prevents the change.")
                }
                setBusy(false)
            }
        }
    }

    private fun readMode(): String? {
        val su = selectedSu
        if (su != null) {
            val result = runSu(su, "getenforce")
            if (result.exitCode == 0) {
                val value = result.output.trim().lineSequence().lastOrNull()?.uppercase()
                if (value == "ENFORCING" || value == "PERMISSIVE" || value == "DISABLED") return value
            }
        }
        return try {
            when (File("/sys/fs/selinux/enforce").readText().trim()) {
                "1" -> "ENFORCING"
                "0" -> "PERMISSIVE"
                else -> null
            }
        } catch (_: Exception) { null }
    }

    private data class ShellResult(val exitCode: Int, val output: String)

    private fun runSu(executable: String, command: String): ShellResult {
        return try {
            val process = ProcessBuilder(executable, "-c", command).redirectErrorStream(true).start()
            val completed = process.waitFor(8, TimeUnit.SECONDS)
            if (!completed) {
                process.destroyForcibly()
                process.waitFor(1, TimeUnit.SECONDS)
                ShellResult(124, "su command timed out")
            } else {
                val output = process.inputStream.bufferedReader().use { it.readText() }
                ShellResult(process.exitValue(), output.trim())
            }
        } catch (e: Exception) {
            ShellResult(127, e.javaClass.simpleName + ": " + (e.message ?: "su unavailable"))
        }
    }

    private fun setBusy(busy: Boolean) {
        working = busy
        permissive.isEnabled = !busy
        enforcing.isEnabled = !busy
    }

    private fun button(label: String, action: () -> Unit) = Button(this).apply {
        text = label
        isAllCaps = false
        setOnClickListener { if (!working) action() }
    }

    private fun text(value: String, size: Int, color: Int, bold: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(color)
        if (bold) setTypeface(typeface, android.graphics.Typeface.BOLD)
        setPadding(0, dp(4), 0, dp(4))
    }

    private fun space(height: Int) = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(height))
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }
}
