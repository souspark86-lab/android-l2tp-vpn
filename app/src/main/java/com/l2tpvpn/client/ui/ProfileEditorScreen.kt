package com.l2tpvpn.client.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.l2tpvpn.client.protocol.VpnProfile

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfileEditorScreen(
    initialProfile: VpnProfile?,
    onSave: (VpnProfile) -> Unit,
    onCancel: () -> Unit
) {
    var name by remember { mutableStateOf(initialProfile?.name ?: "") }
    var serverAddress by remember { mutableStateOf(initialProfile?.serverAddress ?: "") }
    var psk by remember { mutableStateOf(initialProfile?.psk ?: "") }
    var username by remember { mutableStateOf(initialProfile?.username ?: "") }
    var password by remember { mutableStateOf(initialProfile?.password ?: "") }
    var dnsText by remember { mutableStateOf(initialProfile?.dnsServers?.joinToString(", ") ?: "") }
    var mtuText by remember { mutableStateOf((initialProfile?.mtu ?: VpnProfile.DEFAULT_MTU).toString()) }
    var debugLogging by remember { mutableStateOf(initialProfile?.debugLogging ?: false) }

    var showPsk by remember { mutableStateOf(false) }
    var showPassword by remember { mutableStateOf(false) }
    var showAdvanced by remember { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(if (initialProfile == null) "Новый профиль L2TP/IPsec" else "Редактировать профиль")
                },
                navigationIcon = {
                    IconButton(onClick = onCancel) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Назад")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Spacer(modifier = Modifier.height(4.dp))

            OutlinedTextField(
                value = name,
                onValueChange = { name = it; validationError = null },
                label = { Text("Название профиля") },
                placeholder = { Text("Например: Домашний сервер") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = serverAddress,
                onValueChange = { serverAddress = it; validationError = null },
                label = { Text("Адрес сервера (IP или домен)") },
                placeholder = { Text("vpn.example.com или 203.0.113.10") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = psk,
                onValueChange = { psk = it; validationError = null },
                label = { Text("Общий ключ IPsec (Pre-Shared Key)") },
                singleLine = true,
                visualTransformation = if (showPsk) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showPsk = !showPsk }) {
                        Icon(
                            if (showPsk) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = "Показать ключ"
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = username,
                onValueChange = { username = it; validationError = null },
                label = { Text("Имя пользователя (L2TP/PPP)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = password,
                onValueChange = { password = it; validationError = null },
                label = { Text("Пароль") },
                singleLine = true,
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                trailingIcon = {
                    IconButton(onClick = { showPassword = !showPassword }) {
                        Icon(
                            if (showPassword) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                            contentDescription = "Показать пароль"
                        )
                    }
                },
                modifier = Modifier.fillMaxWidth()
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 4.dp))

            TextButton(
                onClick = { showAdvanced = !showAdvanced },
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Дополнительные настройки (DNS, MTU, отладка)")
                    Icon(
                        if (showAdvanced) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = null
                    )
                }
            }

            if (showAdvanced) {
                OutlinedTextField(
                    value = dnsText,
                    onValueChange = { dnsText = it },
                    label = { Text("Свои DNS-серверы (необязательно)") },
                    placeholder = { Text("1.1.1.1, 8.8.8.8") },
                    supportingText = { Text("Если оставить пустым, используются DNS от VPN-сервера") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = mtuText,
                    onValueChange = { mtuText = it.filter { ch -> ch.isDigit() } },
                    label = { Text("MTU (1200–1460)") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth()
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Подробные логи (Debug)", style = MaterialTheme.typography.bodyLarge)
                        Text(
                            "Записывать детали IKE/L2TP/PPP для диагностики",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = debugLogging, onCheckedChange = { debugLogging = it })
                }
            }

            validationError?.let { err ->
                Text(
                    text = err,
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium
                )
            }

            Spacer(modifier = Modifier.height(8.dp))

            Button(
                onClick = {
                    val trimmedServer = serverAddress.trim()
                    val trimmedPsk = psk.trim()
                    val trimmedUser = username.trim()
                    when {
                        trimmedServer.isEmpty() -> validationError = "Укажите адрес сервера"
                        trimmedPsk.isEmpty() -> validationError = "Укажите общий ключ IPsec (PSK)"
                        trimmedUser.isEmpty() -> validationError = "Укажите имя пользователя"
                        else -> {
                            val parsedMtu = mtuText.toIntOrNull()?.coerceIn(VpnProfile.MIN_MTU, VpnProfile.MAX_MTU)
                                ?: VpnProfile.DEFAULT_MTU
                            val parsedDns = dnsText
                                .split(",", " ", ";")
                                .map { it.trim() }
                                .filter { it.isNotEmpty() }
                            val finalName = name.trim().ifEmpty { trimmedServer }
                            onSave(
                                VpnProfile(
                                    id = initialProfile?.id ?: java.util.UUID.randomUUID().toString(),
                                    name = finalName,
                                    serverAddress = trimmedServer,
                                    psk = trimmedPsk,
                                    username = trimmedUser,
                                    password = password,
                                    dnsServers = parsedDns,
                                    mtu = parsedMtu,
                                    debugLogging = debugLogging
                                )
                            )
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp)
            ) {
                Text("Сохранить профиль")
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
    }
}
