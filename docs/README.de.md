# Krypt04Mcg

**Experimenteller quantenresistenter verschlüsselter Chat für Minecraft Java Edition.**

[English](../README.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · **Deutsch** · [Français](README.fr.md) · [Español](README.es.md) · [Русский](README.ru.md)

> [!WARNING]
> Krypt04Mcg v2 (v1.0.0) ist **noch nicht fertiggestellt**.

> [!WARNING]
> Diese Codebasis wurde **mit KI-Unterstützung generiert**. Prüfe die Implementierung sorgfältig, insbesondere Kryptografie, Schlüsselspeicherung, Netzwerkverhalten und Abhängigkeitskonfiguration, bevor du sie in einer realen Umgebung verwendest.
>
> Führe die Software nach Möglichkeit in einer **ISOLIERTEN** Umgebung wie einer virtuellen Maschine aus, **um Sicherheitsrisiken durch Build-Artefakte zu verringern, einschließlich der Möglichkeit, dass diese durch Schadsoftware auf dem Computer des Maintainers kompromittiert wurden.**
>
> Sicherheitsprobleme im Code sowie Bedenken hinsichtlich Urheberrecht oder Lizenzierung melde bitte über die [Issues](https://github.com/jinnang233/Krypt04Mcg/issues) des Projekts. Vielen Dank für dein Verständnis.

> [!WARNING]
> Krypt04Mcg ist **EXPERIMENTELLE** Software und wurde keiner unabhängigen Sicherheitsprüfung unterzogen. Protokoll, Implementierung und kryptografischer Entwurf **können Schwachstellen oder Entwurfsfehler enthalten**. Verlasse dich nicht auf diese Mod, um hochsensible, wichtige oder produktionskritische Daten zu schützen. Wenn du ausgereifte, in der Praxis bewährte Ende-zu-Ende-verschlüsselte Kommunikation benötigst, erwäge etablierte Werkzeuge wie Signal oder SimpleX.

Krypt04Mcg v2 ist eine clientseitige Mod, die signierte OpenPGP-Nachrichten und Gruppennachrichten mittels Messaging Layer Security (MLS) über den Minecraft-Spielerchat überträgt. Sie unterstützt Fabric und, wo verfügbar, NeoForge. Beide Teilnehmer benötigen kompatible v2-Clients.

## Kompatibilität

| | Anforderungen |
| --- | --- |
| Minecraft | 1.19.1–26.4 (29 unterstützte Versionen) |
| Fabric | 1.19.1–26.4 |
| NeoForge | Unterstützte Ziele ab 1.20.1 |
| Java | Java 21 für Minecraft 1.x; Java 25 für 26.x |
| Server | Normaler Spielerchat ohne Umschreiben oder Verwerfen von Nachrichten; kompatibles Relay optional |
| Konfiguration | Cloth Config (optional) |

[Releases](https://github.com/jinnang233/Krypt04Mcg/releases) · [Validierte Build-Ziele und Entwicklungsstand (Englisch)](../HANDOFF.md)

## Funktionen

- **Direktchat:** OpenPGP-v6-Zertifikate, auswählbare Post-Quanten- oder Hybridsignaturen und hybride KEMs; AES-256-OCB.
- **Gruppenchat:** MLS mit Post-Quanten- und hybriden Cipher-Suites im Entwurfsstadium aus Bouncy Castle 1.87. Für Interoperabilität müssen die Suites übereinstimmen; die aktuellen IDs sind Platzhalter für den privaten Gebrauch.
- **Transport:** Fragmentierung über den Vanilla-Chat und gerichtetes Custom-Payload-Relay für geeignete integrierte Nachrichten.
- **Provider API:** Externe Integrationen können undurchsichtige Protokollbytes über normalen Spielerchat übertragen.
- **Konfiguration:** Auswahl von OpenPGP-Profilen, MLS-Suites, Obfuskationsschlüssel und UI-Optionen.

### Kryptografische Profile

| Verwendung | Verfügbare Algorithmen |
| --- | --- |
| OpenPGP-Signaturen | `ML-DSA-65 + Ed25519` (Standard), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| OpenPGP-KEMs | `ML-KEM-768 + X25519` (Standard), `ML-KEM-1024 + X448` |
| MLS-Suites | `0xF009` (Standard: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## Erste Schritte

1. Installiere auf beiden Clients eine v2-JAR passend zu Minecraft-Version und Mod-Loader.
2. Wähle dein lokales OpenPGP-Profil. Beide Clients dürfen unterschiedliche Profile verwenden, wenn sie die profilübergreifende Interoperabilität unterstützen. Exportiere Zertifikate mit `/k04m key export` oder teile sie auf einem kompatiblen Relay-Server im Spiel.
3. Überprüfe die vollständigen Zertifikatsfingerabdrücke über einen unabhängig vertrauenswürdigen Kanal und hinterlege gegenseitig die Zertifikate als vertrauenswürdig (Pinning).
4. Sende Direktnachrichten mit `/k04m msg <MinecraftName> <message>` oder öffne das Chatfenster mit **K**.
5. Nutze für MLS-Gruppen Einladungen im Spiel über ein kompatibles Relay oder tausche Mitgliedschaftsdateien manuell aus.

Die genauen Schritte für Zertifikate, Gruppen, Konfiguration und Provider API stehen im [Benutzer- und Entwicklerhandbuch (Englisch)](USER_GUIDE.md).

## Wichtige Einschränkungen

- Der OpenPGP-Direktchat bietet **keine Forward Secrecy**. Die Kompromittierung eines langfristigen privaten Schlüssels kann zuvor aufgezeichnete Nachrichten offenlegen.
- Server und Spieler können möglicherweise Chiffretextfragmente, Absender im Spiel, Größen und Zeitpunkte beobachten. Der standardmäßige Obfuskationsschlüssel ist öffentlich; das Ausblenden eines Fragments ist keine Authentifizierung.
- Die Übergabe an das Relay ist kein Zustellnachweis. Der MLS-Gruppenzustand ist flüchtig und wird bei Trennung oder Neustart gelöscht. Manuelle Gruppen unterstützen bis zu acht MLS-Blätter.
- Integrierte Chatbefehle akzeptieren bis zu 4.096 UTF-8-Bytes; die lokale Signatur und der KEM des Empfängers können den verfügbaren Platz für Direktnachrichten verringern. Das Transportlimit beträgt 12 KiB einschließlich der äußeren Hülle.
- v2 ist inkompatibel mit 0.x-Clients. Erstelle beim Upgrade eine neue Identität und verifiziere deine Kontakte erneut.

## Aus Quellcode bauen

Verwende JDK 25 für Gradle 9.8.0. Builds für Minecraft 1.x nutzen eine JDK-21-Toolchain.

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## Dokumentation

- [Benutzer- und Entwicklerhandbuch (Englisch)](USER_GUIDE.md) — Einrichtung, Befehle, Transport, Provider API, Migration und Build-Anleitung.
- [Architektur und Umfang der Sicherheitsprüfung (Englisch)](architecture.md)
- [Build-Validierung und Übergabenotizen (Englisch)](../HANDOFF.md)
