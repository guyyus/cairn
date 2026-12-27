package github.guyyus.cairn.m3

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.SystemClock
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import github.guyyus.cairn.CairnLib
import github.guyyus.cairn.CairnService
import github.guyyus.cairn.Launch
import github.guyyus.cairn.Locales
import github.guyyus.cairn.MainActivity
import github.guyyus.cairn.Profile
import github.guyyus.cairn.R
import github.guyyus.cairn.SoarRunner
import github.guyyus.cairn.Store
import github.guyyus.cairn.providerOf
import kotlinx.coroutines.delay

/** Modern Cairn: Material 3 UI. Same core, store and service as the classic app. */
class M3Activity : ComponentActivity() {

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(Locales.wrap(base))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            CairnM3Theme {
                CairnApp(store = Store(this))
            }
        }
    }
}

@Composable
fun CairnM3Theme(content: @Composable () -> Unit) {
    val ctx = LocalContext.current
    val dark = androidx.compose.foundation.isSystemInDarkTheme()
    val scheme: ColorScheme = when {
        android.os.Build.VERSION.SDK_INT >= 31 && dark -> dynamicDarkColorScheme(ctx)
        android.os.Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(ctx)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

private enum class Screen { MAIN, SETTINGS }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CairnApp(store: Store) {
    val ctx = LocalContext.current
    var screen by remember { mutableStateOf(Screen.MAIN) }
    var running by remember { mutableStateOf(false) }
    var statusLine by remember { mutableStateOf("") }
    var provider by remember { mutableStateOf(store.turnProvider) }
    var pending by remember { mutableStateOf<Profile?>(null) }
    var tunOn by remember { mutableStateOf(true) }
    var refresh by remember { mutableStateOf(0) }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val p = pending
        pending = null
        if (res.resultCode == android.app.Activity.RESULT_OK && p != null) {
            launchProfile(ctx, store, p)
        } else {
            Toast.makeText(ctx, ctx.getString(R.string.no_vpn_permission), Toast.LENGTH_SHORT).show()
        }
    }

    // Poll the core status once a second, like the classic screen.
    LaunchedEffect(refresh) {
        while (true) {
            running = CairnService.running || SoarRunner.isRunning()
            val st = CairnService.status()
            statusLine = when {
                CairnLib.error != null -> ctx.getString(R.string.core_not_loaded)
                SoarRunner.isRunning() -> ctx.getString(R.string.soar_running)
                running && st?.optString("state", "") == "connected" -> {
                    val since = if (CairnService.connectedAt == 0L) 0L
                        else SystemClock.elapsedRealtime() - CairnService.connectedAt
                    ctx.getString(R.string.connected_prefix) + CairnService.fmtElapsed(since)
                }
                running -> ctx.getString(R.string.connecting_fallback)
                else -> CairnService.lastError.ifEmpty { ctx.getString(R.string.state_off) }
            }
            delay(1000)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.app_name), fontWeight = FontWeight.SemiBold) },
                actions = {
                    TextButton(onClick = { screen = if (screen == Screen.MAIN) Screen.SETTINGS else Screen.MAIN }) {
                        Text(if (screen == Screen.MAIN) stringResource(R.string.settings_title) else stringResource(R.string.btn_back))
                    }
                }
            )
        }
    ) { pad ->
        if (screen == Screen.SETTINGS) {
            SettingsPane(store, Modifier.padding(pad)) { provider = store.turnProvider }
            return@Scaffold
        }

        val list = remember(provider, refresh) { store.profiles().filter { providerOf(it) == provider } }

        Column(
            modifier = Modifier.fillMaxSize().padding(pad).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth(), colors = CardDefaults.cardColors()) {
                Column(Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(statusLine, style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(12.dp))
                    Button(
                        modifier = Modifier.fillMaxWidth().height(56.dp),
                        onClick = {
                            if (running) {
                                stopAll(ctx)
                            } else {
                                val first = list.firstOrNull()
                                if (first == null) {
                                    Toast.makeText(
                                        ctx,
                                        ctx.getString(if (provider == "wrtc") R.string.need_wrtc_profile else R.string.need_profile),
                                        Toast.LENGTH_SHORT
                                    ).show()
                                } else {
                                    startProfile(ctx, store, first, tunOn, { p, intent -> pending = p; vpnLauncher.launch(intent) })
                                }
                            }
                            refresh++
                        }
                    ) {
                        Text(stringResource(if (running) R.string.btn_stop else R.string.btn_start))
                    }
                }
            }

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                listOf("vk" to "VK", "wrtc" to "wRTC").forEachIndexed { i, (key, label) ->
                    SegmentedButton(
                        selected = provider == key,
                        onClick = {
                            store.turnProvider = key
                            provider = key
                        },
                        shape = SegmentedButtonDefaults.itemShape(index = i, count = 2)
                    ) { Text(label) }
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("TUN (VPN)", Modifier.weight(1f), style = MaterialTheme.typography.bodyLarge)
                Switch(checked = tunOn, onCheckedChange = { tunOn = it })
            }

            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (list.isEmpty()) {
                    item {
                        Text(
                            stringResource(if (provider == "wrtc") R.string.need_wrtc_profile else R.string.need_profile),
                            style = MaterialTheme.typography.bodyMedium
                        )
                    }
                }
                items(list) { p ->
                    Card(
                        modifier = Modifier.fillMaxWidth().clickable(enabled = !running) {
                            startProfile(ctx, store, p, tunOn, { p, intent -> pending = p; vpnLauncher.launch(intent) })
                            refresh++
                        }
                    ) {
                        Column(Modifier.padding(16.dp)) {
                            Text(p.name, style = MaterialTheme.typography.titleSmall)
                            Text(p.mode, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsPane(store: Store, modifier: Modifier, onProvider: () -> Unit) {
    val ctx = LocalContext.current
    var lang by remember { mutableStateOf(store.lang) }
    var showAbout by remember { mutableStateOf(false) }

    Column(modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.lang_title), style = MaterialTheme.typography.titleSmall)
                val opts = listOf("auto" to stringResource(R.string.lang_auto), "ru" to "Русский", "en" to "English")
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    opts.forEachIndexed { i, (key, label) ->
                        SegmentedButton(
                            selected = lang == key,
                            onClick = {
                                if (lang != key) {
                                    lang = key
                                    store.lang = key
                                    (ctx as? ComponentActivity)?.recreate()
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(index = i, count = opts.size)
                        ) { Text(label) }
                    }
                }
            }
        }
        FilledTonalButton(onClick = { showAbout = true }, modifier = Modifier.fillMaxWidth()) {
            Text(stringResource(R.string.about_title))
        }
        FilledTonalButton(
            onClick = { ctx.startActivity(Intent(ctx, MainActivity::class.java)) },
            modifier = Modifier.fillMaxWidth()
        ) { Text(stringResource(R.string.classic_ui)) }
    }

    if (showAbout) {
        AlertDialog(
            onDismissRequest = { showAbout = false },
            confirmButton = { TextButton(onClick = { showAbout = false }) { Text(stringResource(R.string.btn_ok)) } },
            title = { Text(stringResource(R.string.app_name)) },
            text = { Text(stringResource(R.string.about_credits)) }
        )
    }
}

private fun startProfile(ctx: Context, store: Store, p: Profile, tunOn: Boolean, askVpn: (Profile, Intent) -> Unit) {
    if (p.target.isBlank()) {
        Toast.makeText(ctx, ctx.getString(R.string.profile_no_address), Toast.LENGTH_SHORT).show()
        return
    }
    if (p.mode == "soar") {
        SoarRunner.start(ctx, p.target, store.listenAddr)?.let { Toast.makeText(ctx, it, Toast.LENGTH_SHORT).show() }
        return
    }
    val run = Profile(p.name, p.target.trim(), if (p.mode == "wrtc") "wrtc" else if (tunOn) store.mode else "proxy")
    if (tunOn && run.mode != "proxy") {
        val prep = VpnService.prepare(ctx)
        if (prep != null) {
            askVpn(run, prep)
            return
        }
    }
    launchProfile(ctx, store, run)
}

private fun launchProfile(ctx: Context, store: Store, p: Profile) {
    CairnService.lastError = ""
    ctx.startService(Launch.startIntent(ctx, store, p))
}

private fun stopAll(ctx: Context) {
    if (SoarRunner.isRunning()) {
        SoarRunner.stop()
        return
    }
    ctx.startService(Intent(ctx, CairnService::class.java).setAction(CairnService.ACTION_STOP))
}
