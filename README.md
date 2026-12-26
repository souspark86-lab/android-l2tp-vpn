# Android L2TP/IPsec PSK VPN Client

> **📥 [Скачать готовый APK (l2tp-vpn.apk)](https://github.com/souspark86-lab/android-l2tp-vpn/releases/latest/download/l2tp-vpn.apk)** — прямая ссылка для установки на Android (или откройте раздел **[Releases](https://github.com/souspark86-lab/android-l2tp-vpn/releases)**).

Автономный Android VPN-клиент для протокола **L2TP/IPsec с общим ключом (PSK)** — работает на **Android 8–16** (включая Android 12+, где Google удалил встроенный L2TP/IPsec из системных настроек). Не требует root-прав.

## Возможности
- **Полный userspace-стек протоколов** поверх Android `VpnService`:
  - **IKEv1 Main Mode (PSK) + Quick Mode** (RFC 2409)
  - **NAT-T (UDP 4500)** (RFC 3947 и `draft-ietf-ipsec-nat-t-ike-02`) — принудительная инкапсуляция ESP в UDP 4500 для работы без root
  - **IPsec ESP** (RFC 4303 / RFC 3948): `AES-256-CBC`, `AES-128-CBC`, `3DES-CBC` + `HMAC-SHA256-128`, `HMAC-SHA1-96`, защита от повторов (anti-replay), Transport и Tunnel режимы
  - **Diffie-Hellman**: группы MODP 14 (2048), 5 (1536), 2 (1024), 15 (3072)
  - **Dead Peer Detection (DPD)** (RFC 3706)
  - **L2TPv2** (RFC 2661) + **PPP** (LCP, **MS-CHAPv2** RFC 2759, **CHAP-MD5**, **PAP**, **IPCP** с получением IP и DNS)
- **Безопасное хранение профилей:** PSK и пароли шифруются через **Android Keystore (AES-256-GCM)**.
- **Интерфейс на Jetpack Compose (Material 3):**
  - Список профилей серверов с переключением в один тап
  - Отображение этапа подключения, выданного IP, DNS, шифра, времени сессии и счётчиков трафика (RX/TX)
  - Вкладка **«Логи»** с копированием для быстрой диагностики
  - Плитка быстрых настроек (**Quick Settings Tile**) в шторке Android

## Совместимость с серверами
Подходит для стандартных серверов **L2TP/IPsec PSK** (с поддержкой NAT-T на портах `UDP 500` и `UDP 4500`):
- Linux (`strongSwan` / `Libreswan` + `xl2tpd`)
- MikroTik RouterOS
- Keenetic
- SoftEther VPN
- Synology / TP-Link / UniFi / Windows Server RRAS

## Сборка из исходников
Требуется JDK 17+ и Android SDK (API 35).

```bash
# Запуск модульных и интеграционных тестов протокола
./gradlew testDebugUnitTest

# Сборка debug APK
./gradlew assembleDebug
```

Готовый APK создаётся в `app/build/outputs/apk/debug/app-debug.apk`.
