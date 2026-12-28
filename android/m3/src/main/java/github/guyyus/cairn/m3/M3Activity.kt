package github.guyyus.cairn.m3

import android.app.Activity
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
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.Surface
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.derivedStateOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import github.guyyus.cairn.CairnLib
import github.guyyus.cairn.CairnService
import github.guyyus.cairn.Launch
import github.guyyus.cairn.Locales
import github.guyyus.cairn.Profile
import github.guyyus.cairn.R
import github.guyyus.cairn.SoarRunner
import github.guyyus.cairn.Store
import github.guyyus.cairn.providerOf
import kotlinx.coroutines.delay

/** Modern Cairn: Material 3 UI on the same core, store and service. */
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
    val dark = isSystemInDarkTheme()
    val scheme: ColorScheme = when {
        android.os.Build.VERSION.SDK_INT >= 31 && dark -> dynamicDarkColorScheme(ctx)
        android.os.Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(ctx)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CairnApp(store: Store) {
    val ctx = LocalContext.current
    var showSettings by remember { mutableStateOf(false) }
    var running by remember { mutableStateOf(false) }
    var statusLine by remember { mutableStateOf("") }
    var connected by remember { mutableStateOf(false) }
    var provider by remember { mutableStateOf(store.turnProvider) }
    var tunOn by remember { mutableStateOf(true) }
    var pending by remember { mutableStateOf<Profile?>(null) }
    var tick by remember { mutableIntStateOf(0) }

    val vpnLauncher = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        val p = pending
        pending = null
        if (res.resultCode == Activity.RESULT_OK && p != null) {
            launchProfile(ctx, store, p)
        } else {
            Toast.makeText(ctx, ctx.getString(R.string.no_vpn_permission), Toast.LENGTH_SHORT).show()
        }
    }

    val askVpn: (Profile, Intent) -> Unit = { p, intent ->
        pending = p
        vpnLauncher.launch(intent)
    }

    LaunchedEffect(tick) {
        while (true) {
            running = CairnService.running || SoarRunner.isRunning()
            val st = CairnService.status()
            connected = running && st?.optString("state", "") == "connected"
            statusLine = when {
                CairnLib.error != null -> ctx.getString(R.string.core_not_loaded)
                SoarRunner.isRunning() -> ctx.getString(R.string.soar_running)
                connected -> {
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
                    TextButton(onClick = { showSettings = !showSettings }) {
                        Text(stringResource(if (showSettings) R.string.btn_back else R.string.tab_settings))
                    }
                }
            )
        }
    ) { pad ->
        if (showSettings) {
            SettingsPane(modifier = Modifier.fillMaxSize().padding(pad), store = store)
        } else {
            ListPane(
                modifier = Modifier.fillMaxSize().padding(pad),
                store = store,
                statusLine = statusLine,
                connected = connected,
                running = running,
                provider = provider,
                tunOn = tunOn,
                onTun = { tunOn = it },
                onProvider = { key ->
                    store.turnProvider = key
                    provider = key
                },
                onStop = {
                    stopAll(ctx)
                    tick++
                },
                onPick = { p ->
                    startProfile(ctx, store, p, tunOn, askVpn)
                    tick++
                }
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ListPane(
    modifier: Modifier,
    store: Store,
    statusLine: String,
    connected: Boolean,
    running: Boolean,
    provider: String,
    tunOn: Boolean,
    onTun: (Boolean) -> Unit,
    onProvider: (String) -> Unit,
    onStop: () -> Unit,
    onPick: (Profile) -> Unit
) {
    val scheme = MaterialTheme.colorScheme
    val list = remember(provider, running) { store.profiles().filter { providerOf(it) == provider } }

    Column(modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = if (connected) scheme.primaryContainer else scheme.surfaceVariant)
        ) {
            Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    statusLine,
                    Modifier.weight(1f),
                    style = MaterialTheme.typography.titleMedium,
                    color = if (connected) scheme.onPrimaryContainer else scheme.onSurfaceVariant
                )
                if (running) {
                    TextButton(onClick = onStop) { Text(stringResource(R.string.btn_stop)) }
                }
            }
        }

        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            listOf("vk" to "VK", "wrtc" to "wRTC").forEachIndexed { i, (key, label) ->
                SegmentedButton(
                    selected = provider == key,
                    onClick = { onProvider(key) },
                    shape = SegmentedButtonDefaults.itemShape(index = i, count = 2)
                ) { Text(label) }
            }
        }

        Row(Modifier.fillMaxWidth().heightIn(min = 56.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("TUN (VPN)", style = MaterialTheme.typography.bodyLarge)
                Text(
                    if (tunOn) stringResource(R.string.tun_on_hint) else stringResource(R.string.tun_off_hint),
                    style = MaterialTheme.typography.bodySmall,
                    color = scheme.onSurfaceVariant
                )
            }
            Switch(checked = tunOn, onCheckedChange = onTun, enabled = !running)
        }

        if (list.isEmpty()) {
            Text(
                stringResource(if (provider == "wrtc") R.string.need_wrtc_profile else R.string.need_profile),
                style = MaterialTheme.typography.bodyMedium,
                color = scheme.onSurfaceVariant
            )
        }

        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
            items(list) { p ->
                Row(
                    Modifier.fillMaxWidth()
                        .heightIn(min = 64.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(scheme.surfaceVariant)
                        .clickable(enabled = !running) { onPick(p) }
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(p.name, style = MaterialTheme.typography.titleMedium)
                        Text(modeLabel(p.mode), style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}

private fun modeLabel(mode: String): String = when (mode) {
    "raw" -> "Raw TUN"
    "proxy" -> "Proxy"
    "soar" -> "Soar"
    "wrtc" -> "wRTC"
    else -> "WireGuard"
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsPane(modifier: Modifier, store: Store) {
    val ctx = LocalContext.current
    val scheme = MaterialTheme.colorScheme
    var lang by remember { mutableStateOf(store.lang) }
    var showAbout by remember { mutableStateOf(false) }

    Column(modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(stringResource(R.string.tab_settings), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
        Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), colors = CardDefaults.cardColors(containerColor = scheme.surfaceVariant)) {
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
                        ) { Text(label, fontSize = 13.sp) }
                    }
                }
            }
        }
        Card(
            Modifier.fillMaxWidth().clickable { showAbout = true },
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = scheme.surfaceVariant)
        ) {
            Column(Modifier.padding(16.dp)) {
                Text(stringResource(R.string.about_title), style = MaterialTheme.typography.titleSmall)
                Text("Cairn 0.2.0 · core 0.4.0", style = MaterialTheme.typography.bodySmall, color = scheme.onSurfaceVariant)
            }
        }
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
