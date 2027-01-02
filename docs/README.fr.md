# Krypt04Mcg

**Chat expérimental chiffré à cryptographie post-quantique pour Minecraft Java Edition.**

[English](../README.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · **Français** · [Español](README.es.md) · [Русский](README.ru.md)

> [!WARNING]
> Krypt04Mcg v2 (v1.0.0) **n'est pas encore terminé**.

> [!WARNING]
> Ce code a été **généré avec l'aide de l'IA**. Avant de l'utiliser dans un environnement réel, examinez attentivement son implémentation, notamment la cryptographie, le stockage des clés, le comportement réseau et la configuration des dépendances.
>
> Dans la mesure du possible, exécutez ce logiciel dans un environnement **ISOLÉ**, par exemple une machine virtuelle, **afin de réduire les risques de sécurité liés aux artefacts de compilation, notamment la possibilité qu'ils aient été compromis par un logiciel malveillant présent sur l'ordinateur du mainteneur.**
>
> Si vous découvrez des problèmes de sécurité du code, de droits d'auteur ou de licence, signalez-les dans les [Issues](https://github.com/jinnang233/Krypt04Mcg/issues) du projet. Merci de votre compréhension.

> [!WARNING]
> Krypt04Mcg est un logiciel **EXPÉRIMENTAL** qui n'a fait l'objet d'aucun audit de sécurité indépendant. Son protocole, son implémentation et sa conception cryptographique **peuvent comporter des vulnérabilités ou des défauts de conception**. Ne comptez pas sur ce mod pour protéger des données très sensibles, importantes ou critiques en production. Si vous avez besoin d'une communication chiffrée de bout en bout mature et éprouvée, envisagez des outils établis tels que Signal ou SimpleX.

Krypt04Mcg v2 est un mod côté client qui transporte des messages OpenPGP signés et des messages de groupe Messaging Layer Security (MLS) via le chat des joueurs de Minecraft. Il prend en charge Fabric et, lorsque disponible, NeoForge. Les deux participants ont besoin de clients v2 compatibles.

## Compatibilité

| | Configuration requise |
| --- | --- |
| Minecraft | 1.19.1–26.4 (29 versions prises en charge) |
| Fabric | 1.19.1–26.4 |
| NeoForge | Cibles prises en charge à partir de 1.20.1 |
| Java | Java 21 pour Minecraft 1.x ; Java 25 pour 26.x |
| Serveur | Chat ordinaire sans réécriture ni suppression des messages ; relais compatible facultatif |
| Configuration | Cloth Config (facultatif) |

[Versions publiées](https://github.com/jinnang233/Krypt04Mcg/releases) · [Cibles de compilation validées et travaux en cours (anglais)](../HANDOFF.md)

## Fonctionnalités

- **Chat direct :** certificats OpenPGP v6, signatures post-quantiques ou hybrides sélectionnables et KEM hybrides ; AES-256-OCB.
- **Chat de groupe :** MLS avec les suites cryptographiques post-quantiques et hybrides à l'état de projet de Bouncy Castle 1.87. L'interopérabilité exige des suites identiques ; leurs identifiants actuels sont provisoires et réservés à un usage privé.
- **Transport :** fragmentation via le chat vanilla, avec relais Custom Payload dirigé pour les messages intégrés admissibles.
- **Provider API :** les intégrations externes peuvent transmettre des octets de protocole opaques via le chat ordinaire.
- **Configuration :** sélection des profils OpenPGP, suites MLS, clé d'obfuscation et options d'interface.

### Profils cryptographiques

| Usage | Algorithmes disponibles |
| --- | --- |
| Signatures OpenPGP | `ML-DSA-65 + Ed25519` (par défaut), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| KEM OpenPGP | `ML-KEM-768 + X25519` (par défaut), `ML-KEM-1024 + X448` |
| Suites MLS | `0xF009` (par défaut: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## Prise en main

1. Installez sur les deux clients un JAR v2 adapté à la version de Minecraft et au chargeur de mods.
2. Sélectionnez votre profil OpenPGP local. Les deux clients peuvent utiliser des profils différents s'ils prennent en charge l'interopérabilité entre profils. Exportez les certificats avec `/k04m key export` ou partagez-les en jeu sur un serveur doté d'un relais compatible.
3. Vérifiez les empreintes complètes via un canal indépendant de confiance et épinglez mutuellement vos certificats.
4. Envoyez des messages directs avec `/k04m msg <MinecraftName> <message>` ou ouvrez le panneau de chat avec **K**.
5. Pour les groupes MLS, utilisez les invitations en jeu avec un relais compatible ou échangez manuellement les fichiers d'adhésion.

Consultez le [guide utilisateur et développeur (anglais)](USER_GUIDE.md) pour les procédures exactes concernant les certificats, les groupes, la configuration et la Provider API.

## Limites importantes

- Le chat direct OpenPGP n'offre **pas de confidentialité persistante (forward secrecy)**. La compromission d'une clé privée à long terme peut exposer les messages précédemment enregistrés.
- Les serveurs et joueurs peuvent observer les fragments chiffrés, l'expéditeur en jeu, leurs tailles et leur chronologie. La clé d'obfuscation par défaut est publique ; masquer un fragment ne l'authentifie pas.
- La soumission au relais n'est pas une preuve de livraison. L'état de groupe MLS est temporaire et effacé à la déconnexion ou au redémarrage. Les groupes manuels acceptent jusqu'à huit feuilles MLS.
- Les commandes de chat intégrées acceptent jusqu'à 4 096 octets UTF-8 ; la signature locale et le KEM du destinataire peuvent réduire l'espace disponible pour les messages directs. La limite du transport est de 12 KiB, enveloppe externe comprise.
- v2 est incompatible avec les clients 0.x. Créez une nouvelle identité et vérifiez à nouveau vos contacts lors de la mise à niveau.

## Compiler depuis les sources

Utilisez le JDK 25 pour exécuter Gradle 9.8.0. Les builds Minecraft 1.x utilisent une chaîne d'outils JDK 21.

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## Documentation

- [Guide utilisateur et développeur (anglais)](USER_GUIDE.md) — configuration, commandes, transport, Provider API, migration et compilation.
- [Architecture et périmètre de la revue de sécurité (anglais)](architecture.md)
- [Validation des builds et notes de passation (anglais)](../HANDOFF.md)
