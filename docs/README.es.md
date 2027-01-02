# Krypt04Mcg

**Chat cifrado experimental con criptografía poscuántica para Minecraft Java Edition.**

[English](../README.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · **Español** · [Русский](README.ru.md)

> [!WARNING]
> Krypt04Mcg v2 (v1.0.0) **aún no está terminado**.

> [!WARNING]
> Este código se ha **generado con ayuda de IA**. Antes de utilizarlo en un entorno real, revisa detenidamente su implementación, especialmente la criptografía, el almacenamiento de claves, el comportamiento de red y la configuración de dependencias.
>
> Siempre que sea posible, ejecuta el software en un entorno **AISLADO**, como una máquina virtual, **para reducir los riesgos de seguridad asociados a los artefactos de compilación, incluida la posibilidad de que hayan sido comprometidos por malware en el ordenador del responsable del mantenimiento.**
>
> Si descubres problemas de seguridad en el código o dudas relativas a derechos de autor o licencias, comunícalos a través de las [Issues](https://github.com/jinnang233/Krypt04Mcg/issues) del proyecto. Gracias por tu comprensión.

> [!WARNING]
> Krypt04Mcg es software **EXPERIMENTAL** y no se ha sometido a una auditoría de seguridad independiente. Su protocolo, implementación y diseño criptográfico **pueden contener vulnerabilidades o defectos de diseño**. No dependas de este mod para proteger datos altamente sensibles, importantes o críticos en producción. Si necesitas comunicaciones cifradas de extremo a extremo maduras y probadas en la práctica, considera herramientas establecidas como Signal o SimpleX.

Krypt04Mcg v2 es un mod del lado del cliente que transporta mensajes OpenPGP firmados y mensajes grupales de Messaging Layer Security (MLS) a través del chat de jugadores de Minecraft. Es compatible con Fabric y, cuando está disponible, NeoForge. Ambos participantes necesitan clientes v2 compatibles.

## Compatibilidad

| | Requisitos |
| --- | --- |
| Minecraft | 1.19.1–26.4 (29 versiones compatibles) |
| Fabric | 1.19.1–26.4 |
| NeoForge | Objetivos compatibles a partir de 1.20.1 |
| Java | Java 21 para Minecraft 1.x; Java 25 para 26.x |
| Servidor | Chat normal sin modificar ni descartar mensajes; relay compatible opcional |
| Configuración | Cloth Config (opcional) |

[Versiones publicadas](https://github.com/jinnang233/Krypt04Mcg/releases) · [Objetivos de compilación validados y trabajo en curso (inglés)](../HANDOFF.md)

## Funciones

- **Chat directo:** certificados OpenPGP v6, firmas poscuánticas o híbridas seleccionables y KEM híbridos; AES-256-OCB.
- **Chat grupal:** MLS con suites criptográficas poscuánticas e híbridas en fase de borrador de Bouncy Castle 1.87. La interoperabilidad requiere suites idénticas; los ID actuales son valores provisionales para uso privado.
- **Transporte:** fragmentación mediante el chat vanilla y relay dirigido Custom Payload para mensajes integrados compatibles.
- **Provider API:** las integraciones externas pueden transportar bytes opacos de protocolo mediante el chat normal de jugadores.
- **Configuración:** selección de perfiles OpenPGP, suites MLS, clave de ofuscación y opciones de interfaz.

### Perfiles criptográficos

| Uso | Algoritmos disponibles |
| --- | --- |
| Firmas OpenPGP | `ML-DSA-65 + Ed25519` (predeterminado), `ML-DSA-87 + Ed448`, `SLH-DSA-SHAKE-128s` |
| KEM OpenPGP | `ML-KEM-768 + X25519` (predeterminado), `ML-KEM-1024 + X448` |
| Suites MLS | `0xF009` (predeterminado: X-Wing, ML-DSA-44), `0xF00A` (ML-KEM-768, ML-DSA-65), `0xF00B` (ML-KEM-1024, ML-DSA-87) |

## Primeros pasos

1. Instala en ambos clientes un JAR v2 adecuado para la versión de Minecraft y el cargador de mods.
2. Selecciona tu perfil OpenPGP local. Ambos clientes pueden usar perfiles diferentes si admiten la interoperabilidad entre perfiles. Exporta los certificados con `/k04m key export` o compártelos dentro del juego en un servidor con relay compatible.
3. Verifica las huellas completas de los certificados mediante un canal de confianza independiente y fija mutuamente los certificados (pinning).
4. Envía mensajes directos con `/k04m msg <MinecraftName> <message>` o abre el panel de chat con **K**.
5. Para grupos MLS, utiliza las invitaciones del juego con un relay compatible o intercambia manualmente los archivos de membresía.

Consulta la [guía de usuario y desarrollo (inglés)](USER_GUIDE.md) para conocer los procedimientos exactos de certificados, grupos, configuración y Provider API.

## Limitaciones importantes

- El chat directo OpenPGP **no ofrece secreto hacia adelante (forward secrecy)**. Si se compromete una clave privada de largo plazo, pueden quedar expuestos mensajes registrados anteriormente.
- Los servidores y jugadores pueden observar fragmentos cifrados, el remitente en el juego, sus tamaños y su temporización. La clave de ofuscación predeterminada es pública; ocultar un fragmento no equivale a autenticarlo.
- Enviar al relay no constituye una prueba de entrega. El estado de grupo MLS es temporal y se borra al desconectarse o reiniciar. Los grupos manuales admiten hasta ocho hojas MLS.
- Los comandos de chat integrados aceptan hasta 4096 bytes UTF-8; la firma local y el KEM del destinatario pueden reducir el espacio disponible para mensajes directos. El límite de transporte es de 12 KiB, incluida la envoltura externa.
- v2 no es compatible con clientes 0.x. Crea una identidad nueva y verifica de nuevo los contactos al actualizar.

## Compilar desde el código fuente

Utiliza JDK 25 para ejecutar Gradle 9.8.0. Las compilaciones para Minecraft 1.x usan la cadena de herramientas JDK 21.

```sh
./gradlew build
./gradlew :fabric-26.4:build :neoforge-26.4:build
```

## Documentación

- [Guía de usuario y desarrollo (inglés)](USER_GUIDE.md) — configuración, comandos, transporte, Provider API, migración y compilación.
- [Arquitectura y alcance de la revisión de seguridad (inglés)](architecture.md)
- [Validación de compilaciones y notas de traspaso (inglés)](../HANDOFF.md)
