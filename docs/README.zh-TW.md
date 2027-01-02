# Krypt04Mcg

**適用於 Minecraft Java 版的實驗性後量子加密聊天模組。**

[English](../README.md) · [简体中文](README.zh-CN.md) · **繁體中文** · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md) · [Русский](README.ru.md)

> [!WARNING]
> Krypt04Mcg v2（v1.0.0）**尚未完成**。

> [!WARNING]
> 本專案的程式碼庫由 **AI 協助產生**。在實際環境中使用前，請仔細審查其實作，尤其是密碼學、金鑰儲存、網路行為及相依套件設定。
>
> 如有可能，請在虛擬機器等**隔離環境**中執行本軟體，**以降低建置產物帶來的安全風險，包括維護者電腦上的惡意軟體可能污染建置產物的風險。**
>
> 若發現程式碼安全問題、著作權或授權方面的疑慮，請透過專案的 [Issues](https://github.com/jinnang233/Krypt04Mcg/issues) 回報。感謝您的理解。

> [!WARNING]
> Krypt04Mcg 是**實驗性**軟體，尚未經過獨立安全稽核。其協定、實作及密碼學設計**可能存在漏洞或設計缺陷**。請勿仰賴此模組保護高度敏感、重要或正式營運關鍵資料。如需成熟且經過實務驗證的端對端加密通訊，請考慮 Signal 或 SimpleX 等成熟工具。

Krypt04Mcg v2 是用戶端模組，透過 Minecraft 玩家聊天傳輸已簽章的 OpenPGP 訊息及 Messaging Layer Security（MLS）群組訊息。支援 Fabric 以及可用版本的 NeoForge，通訊雙方均須使用相容的 v2 用戶端。

## 相容性

| 項目 | 需求 |
| --- | --- |
| Minecraft | 1.19.1–26.4（29 個支援版本） |
| Fabric | 1.19.1–26.4 |
| NeoForge | 自 1.20.1 起的支援目標 |
| Java | Minecraft 1.x 使用 Java 21；26.x 使用 Java 25 |
| 伺服器 | 不改寫或丟棄一般玩家聊天訊息；相容中繼為選用 |
| 設定 | Cloth Config（選用） |

[發行版本](https://github.com/jinnang233/Krypt04Mcg/releases) · [已驗證的建置目標與開發進度](../HANDOFF.md)

## 功能

- **私訊：** OpenPGP v6 憑證、可選後量子或混合簽章及混合 KEM，使用 AES-256-OCB。
- **群組聊天：** MLS，使用 Bouncy Castle 1.87 的後量子及混合密碼套件草案。互通需使用相同套件，目前 ID 為私用預留值。
- **傳輸：** 原版聊天分片，符合條件的內建訊息支援定向 Custom Payload 中繼。
- **Provider API：** 外部整合可透過一般玩家聊天傳輸不透明的協定資料。
- **設定：** 可選 OpenPGP 設定檔、MLS 套件、混淆金鑰及介面選項。

### 密碼學設定

| 用途 | 可用演算法 |
| --- | --- |
| OpenPGP 簽章 | `ML-DSA-65 + Ed25519` (預設), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| OpenPGP KEM | `ML-KEM-768 + X25519` (預設), `ML-KEM-1024 + X448` |
| MLS 套件 | `0xF009` (預設: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## 快速開始

1. 通訊雙方安裝符合 Minecraft 版本及載入器的 v2 JAR。
2. 選擇自己的 OpenPGP 設定檔。如果雙方用戶端均支援跨設定檔互通，便可使用不同設定檔。使用 `/k04m key export` 匯出憑證，或在相容的中繼伺服器內分享憑證。
3. 透過獨立可信管道核對完整憑證指紋，並相互釘選憑證。
4. 使用 `/k04m msg <MinecraftName> <message>` 傳送私訊，或按 **K** 開啟聊天面板。
5. MLS 群組可透過相容中繼於遊戲內邀請成員，也可手動交換成員資格檔案。

憑證、群組、設定及 Provider API 的詳細操作請參閱[使用者與開發者指南（英文）](USER_GUIDE.md)。

## 重要限制

- OpenPGP 私訊**不具備前向保密性**；長期私密金鑰外洩可能使先前記錄的訊息被解密。
- 伺服器與玩家可能觀察到密文分片、遊戲內傳送者、大小及時序。預設混淆金鑰是公開的，隱藏分片不等於驗證身分。
- 提交至中繼不代表已送達。MLS 群組狀態是暫時的，斷線或重新啟動時會清除。手動群組最多支援八個 MLS 葉節點。
- 內建聊天指令最多接受 4,096 位元組 UTF-8 資料；本機簽章與收件人的 KEM 可能減少私訊的可用空間。傳輸上限為 12 KiB（含外層封裝）。
- v2 與 0.x 用戶端不相容；升級時請建立新身分並重新驗證聯絡人。

## 從原始碼建置

使用 JDK 25 執行 Gradle 9.8.0。Minecraft 1.x 的建置使用 JDK 21 工具鏈。

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## 文件

- [使用者與開發者指南（英文）](USER_GUIDE.md) — 詳細安裝設定、指令、傳輸、Provider API、遷移及建置說明。
- [架構與安全審查範圍（英文）](architecture.md)
- [建置驗證與交接紀錄（英文）](../HANDOFF.md)
