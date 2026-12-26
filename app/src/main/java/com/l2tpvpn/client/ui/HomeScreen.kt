package com.l2tpvpn.client.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.l2tpvpn.client.protocol.VpnConnectionState
import com.l2tpvpn.client.protocol.VpnProfile
import com.l2tpvpn.client.protocol.VpnStatus
import com.l2tpvpn.client.ui.theme.Blue500
import com.l2tpvpn.client.ui.theme.Emerald500
import com.l2tpvpn.client.ui.theme.Red500
import kotlinx.coroutines.delay

@Composable
fun HomeScreen(
    status: VpnStatus,
    profiles: List<VpnProfile>,
    selectedProfileId: String?,
    onSelectProfile: (String) -> Unit,
    onToggleConnect: () -> Unit,
    onAddProfile: () -> Unit,
    onEditProfile: (VpnProfile) -> Unit,
    onDeleteProfile: (VpnProfile) -> Unit,
    onOpenLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val selectedProfile = profiles.firstOrNull { it.id == selectedProfileId } ?: profiles.firstOrNull()
    var profileToDelete by remember { mutableStateOf<VpnProfile?>(null) }

    val isConnecting = status.state == VpnConnectionState.CONNECTING_IKE ||
        status.state == VpnConnectionState.CONNECTING_L2TP ||
        status.state == VpnConnectionState.CONNECTING_PPP ||
        status.state == VpnConnectionState.DISCONNECTING
    val isConnected = status.state == VpnConnectionState.CONNECTED

    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    LaunchedEffect(isConnected) {
        while (isConnected) {
            nowMs = System.currentTimeMillis()
            delay(1000L)
        }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Big connection button & status header
        item {
            ConnectionHeroCard(
                status = status,
                selectedProfile = selectedProfile,
                isConnecting = isConnecting,
                isConnected = isConnected,
                elapsedMs = if (isConnected && status.stats.connectedSinceMs > 0L) nowMs - status.stats.connectedSinceMs else 0L,
                onToggleConnect = onToggleConnect,
                onAddProfile = onAddProfile
            )
        }

        // Error banner with quick jump to logs
        if (status.state == VpnConnectionState.ERROR && !status.errorMessage.isNullOrBlank()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = Red500.copy(alpha = 0.14f)),
                    border = BorderStroke(1.dp, Red500.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Icon(Icons.Default.ErrorOutline, contentDescription = null, tint = Red500)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Ошибка подключения",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = Red500
                            )
                            Text(
                                text = status.errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                        TextButton(onClick = onOpenLogs) {
                            Text("Логи")
                        }
                    }
                }
            }
        }

        // Active tunnel stats
        if (isConnected) {
            item {
                TrafficStatsCard(status = status)
            }
        }

        // Profiles header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Серверы L2TP/IPsec",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold
                )
                FilledTonalButton(onClick = onAddProfile) {
                    Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Добавить")
                }
            }
        }

        if (profiles.isEmpty()) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(24.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            Icons.Default.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(36.dp)
                        )
                        Text(
                            text = "Нет сохранённых серверов",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = "Нажмите «Добавить», чтобы ввести адрес сервера, ключ PSK, логин и пароль.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        } else {
            items(profiles, key = { it.id }) { profile ->
                val isSelected = profile.id == selectedProfile?.id
                val isActiveProfile = isSelected && (isConnected || isConnecting)
                ProfileItemCard(
                    profile = profile,
                    isSelected = isSelected,
                    isLocked = isActiveProfile,
                    onClick = { if (!isConnected && !isConnecting) onSelectProfile(profile.id) },
                    onEdit = { onEditProfile(profile) },
                    onDelete = { profileToDelete = profile }
                )
            }
        }
    }

    profileToDelete?.let { target ->
        AlertDialog(
            onDismissRequest = { profileToDelete = null },
            title = { Text("Удалить профиль?") },
            text = { Text("Профиль «${target.name}» (${target.serverAddress}) будет удалён с устройства.") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteProfile(target)
                        profileToDelete = null
                    }
                ) {
                    Text("Удалить", color = Red500)
                }
            },
            dismissButton = {
                TextButton(onClick = { profileToDelete = null }) {
                    Text("Отмена")
                }
            }
        )
    }
}

@Composable
private fun ConnectionHeroCard(
    status: VpnStatus,
    selectedProfile: VpnProfile?,
    isConnecting: Boolean,
    isConnected: Boolean,
    elapsedMs: Long,
    onToggleConnect: () -> Unit,
    onAddProfile: () -> Unit
) {
    val accentColor by animateColorAsState(
        targetValue = when {
            isConnected -> Emerald500
            isConnecting -> Blue500
            status.state == VpnConnectionState.ERROR -> Red500
            else -> MaterialTheme.colorScheme.primary
        },
        label = "accentColor"
    )

    val pulseTransition = rememberInfiniteTransition(label = "pulse")
    val pulseScale by pulseTransition.animateFloat(
        initialValue = 1f,
        targetValue = if (isConnecting) 1.15f else 1.04f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = if (isConnecting) 800 else 1800, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "pulseScale"
    )

    val statusTitle = when (status.state) {
        VpnConnectionState.DISCONNECTED -> "Отключено"
        VpnConnectionState.CONNECTING_IKE -> "IPsec (IKEv1)..."
        VpnConnectionState.CONNECTING_L2TP -> "L2TP-туннель..."
        VpnConnectionState.CONNECTING_PPP -> "PPP-авторизация..."
        VpnConnectionState.CONNECTED -> "Защищено"
        VpnConnectionState.DISCONNECTING -> "Отключение..."
        VpnConnectionState.ERROR -> "Ошибка"
    }

    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 28.dp, horizontal = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (isConnecting || isConnected) {
                    Box(
                        modifier = Modifier
                            .size(144.dp)
                            .scale(pulseScale)
                            .clip(CircleShape)
                            .background(accentColor.copy(alpha = 0.16f))
                    )
                }
                Surface(
                    shape = CircleShape,
                    color = if (isConnected || isConnecting) accentColor else MaterialTheme.colorScheme.surfaceVariant,
                    border = BorderStroke(3.dp, accentColor),
                    shadowElevation = if (isConnected) 8.dp else 2.dp,
                    modifier = Modifier
                        .size(124.dp)
                        .clip(CircleShape)
                        .clickable {
                            if (selectedProfile == null) onAddProfile() else onToggleConnect()
                        }
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Default.PowerSettingsNew,
                            contentDescription = "Подключить или отключить VPN",
                            tint = if (isConnected || isConnecting) Color.White else accentColor,
                            modifier = Modifier.size(54.dp)
                        )
                    }
                }
            }

            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(
                    text = statusTitle,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                    color = accentColor
                )
                Spacer(modifier = Modifier.height(4.dp))
                val subtitle = when {
                    isConnected -> "${status.activeProfileName ?: selectedProfile?.name} • ${Formatters.formatDuration(elapsedMs)}"
                    selectedProfile != null -> "${selectedProfile.name} (${selectedProfile.serverAddress})"
                    else -> "Добавьте сервер L2TP/IPsec для подключения"
                }
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun TrafficStatsCard(status: VpnStatus) {
    val stats = status.stats
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(Icons.Default.ArrowDownward, contentDescription = null, tint = Emerald500, modifier = Modifier.size(16.dp))
                        Text("Получено", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(Formatters.formatBytes(stats.bytesRx), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(Icons.Default.ArrowUpward, contentDescription = null, tint = Blue500, modifier = Modifier.size(16.dp))
                        Text("Отправлено", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Text(Formatters.formatBytes(stats.bytesTx), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                }
            }

            if (stats.assignedIp.isNotEmpty()) {
                StatLine(label = "Ваш VPN IP", value = stats.assignedIp)
            }
            if (stats.dnsServers.isNotEmpty()) {
                StatLine(label = "DNS", value = stats.dnsServers.joinToString(", "))
            }
            if (stats.cipherSuite.isNotEmpty()) {
                StatLine(label = "Шифрование", value = stats.cipherSuite)
            }
        }
    }
}

@Composable
private fun StatLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodySmall,
            fontWeight = FontWeight.Medium,
            fontSize = 12.sp
        )
    }
}

@Composable
private fun ProfileItemCard(
    profile: VpnProfile,
    isSelected: Boolean,
    isLocked: Boolean,
    onClick: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (isSelected) {
                MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.4f)
            } else {
                MaterialTheme.colorScheme.surface
            }
        ),
        border = if (isSelected) BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary) else null,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = if (isSelected) Icons.Default.CheckCircle else Icons.Default.Shield,
                contentDescription = null,
                tint = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(24.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = profile.name,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${profile.serverAddress} • ${profile.username}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            IconButton(onClick = onEdit, enabled = !isLocked) {
                Icon(Icons.Default.Edit, contentDescription = "Редактировать", modifier = Modifier.size(20.dp))
            }
            IconButton(onClick = onDelete, enabled = !isLocked) {
                Icon(Icons.Default.Delete, contentDescription = "Удалить", modifier = Modifier.size(20.dp))
            }
        }
    }
}
