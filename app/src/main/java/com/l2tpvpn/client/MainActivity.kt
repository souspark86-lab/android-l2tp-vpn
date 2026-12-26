package com.l2tpvpn.client

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.l2tpvpn.client.data.ProfileStorage
import com.l2tpvpn.client.protocol.VpnConnectionState
import com.l2tpvpn.client.protocol.VpnProfile
import com.l2tpvpn.client.ui.HomeScreen
import com.l2tpvpn.client.ui.LogsScreen
import com.l2tpvpn.client.ui.ProfileEditorScreen
import com.l2tpvpn.client.ui.theme.L2tpVpnTheme
import com.l2tpvpn.client.vpn.L2tpVpnService
import com.l2tpvpn.client.vpn.VpnStateHolder

class MainActivity : ComponentActivity() {

    private lateinit var storage: ProfileStorage
    private var profilesState by mutableStateOf<List<VpnProfile>>(emptyList())
    private var selectedProfileIdState by mutableStateOf<String?>(null)
    private var editingProfileState by mutableStateOf<VpnProfile?>(null)
    private var showEditorState by mutableStateOf(false)

    private var pendingConnectProfileId: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val targetId = pendingConnectProfileId
        pendingConnectProfileId = null
        if (result.resultCode == Activity.RESULT_OK && targetId != null) {
            L2tpVpnService.startConnect(this, targetId)
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission on Android 13+ */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        storage = ProfileStorage(this)
        reloadProfiles()
        requestNotificationPermissionIfNeeded()

        setContent {
            L2tpVpnTheme {
                AppRoot()
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun AppRoot() {
        val status by VpnStateHolder.status.collectAsStateWithLifecycle()
        val logs by VpnStateHolder.logs.collectAsStateWithLifecycle()
        var currentTab by rememberSaveable { mutableIntStateOf(0) }

        if (showEditorState) {
            ProfileEditorScreen(
                initialProfile = editingProfileState,
                onSave = { saved ->
                    saveProfile(saved)
                    showEditorState = false
                    editingProfileState = null
                },
                onCancel = {
                    showEditorState = false
                    editingProfileState = null
                }
            )
            return
        }

        Scaffold(
            topBar = {
                TopAppBar(
                    title = { Text("L2TP/IPsec VPN") }
                )
            },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(
                        selected = currentTab == 0,
                        onClick = { currentTab = 0 },
                        icon = { Icon(Icons.Default.Shield, contentDescription = "VPN") },
                        label = { Text("VPN") }
                    )
                    NavigationBarItem(
                        selected = currentTab == 1,
                        onClick = { currentTab = 1 },
                        icon = { Icon(Icons.Default.Terminal, contentDescription = "Логи") },
                        label = { Text("Логи") }
                    )
                }
            }
        ) { innerPadding ->
            when (currentTab) {
                0 -> HomeScreen(
                    status = status,
                    profiles = profilesState,
                    selectedProfileId = selectedProfileIdState,
                    onSelectProfile = { id ->
                        selectedProfileIdState = id
                        storage.setSelectedProfileId(id)
                    },
                    onToggleConnect = { toggleVpnConnection(status.state) },
                    onAddProfile = {
                        editingProfileState = null
                        showEditorState = true
                    },
                    onEditProfile = { profile ->
                        editingProfileState = profile
                        showEditorState = true
                    },
                    onDeleteProfile = { profile -> deleteProfile(profile) },
                    onOpenLogs = { currentTab = 1 },
                    modifier = Modifier.padding(innerPadding)
                )
                1 -> LogsScreen(
                    logs = logs,
                    onClear = { VpnStateHolder.clearLogs() },
                    modifier = Modifier.padding(innerPadding)
                )
            }
        }
    }

    private fun toggleVpnConnection(currentState: VpnConnectionState) {
        val isActive = currentState == VpnConnectionState.CONNECTED ||
            currentState == VpnConnectionState.CONNECTING_IKE ||
            currentState == VpnConnectionState.CONNECTING_L2TP ||
            currentState == VpnConnectionState.CONNECTING_PPP
        if (isActive) {
            L2tpVpnService.startDisconnect(this)
            return
        }
        val targetId = selectedProfileIdState ?: profilesState.firstOrNull()?.id ?: return
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingConnectProfileId = targetId
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            L2tpVpnService.startConnect(this, targetId)
        }
    }

    private fun reloadProfiles() {
        val list = storage.loadProfiles()
        profilesState = list
        val savedSelected = storage.getSelectedProfileId()
        selectedProfileIdState = if (list.any { it.id == savedSelected }) {
            savedSelected
        } else {
            list.firstOrNull()?.id
        }
    }

    private fun saveProfile(profile: VpnProfile) {
        val updated = profilesState.toMutableList()
        val idx = updated.indexOfFirst { it.id == profile.id }
        if (idx >= 0) {
            updated[idx] = profile
        } else {
            updated.add(profile)
        }
        storage.saveProfiles(updated)
        storage.setSelectedProfileId(profile.id)
        profilesState = updated
        selectedProfileIdState = profile.id
    }

    private fun deleteProfile(profile: VpnProfile) {
        val updated = profilesState.filterNot { it.id == profile.id }
        storage.saveProfiles(updated)
        profilesState = updated
        if (selectedProfileIdState == profile.id) {
            val next = updated.firstOrNull()?.id
            selectedProfileIdState = next
            storage.setSelectedProfileId(next)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
