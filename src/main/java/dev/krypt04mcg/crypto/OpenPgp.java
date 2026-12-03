package dev.krypt04mcg.crypto;

import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.api.MessageEncryptionMechanism;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPEncryptionNegotiator;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.EncryptedDataPacketType;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

/** Signed, encrypted OpenPGP messages and locally pinned OpenPGP certificates. */
public final class OpenPgp {
    private static final int SIGNING = PublicKeyAlgorithmTags.MLDSA65_Ed25519;
    private static final int ENCRYPTION = PublicKeyAlgorithmTags.MLKEM768_X25519;
    public static final int MAX_TEXT_BYTES = 4096;
    private static final int MAX_CERTIFICATE_BYTES = 64 * 1024;
    private static final int REPLAY_ENTRIES = 512;
    private static final Duration SIGNATURE_AGE = Duration.ofMinutes(5);
    private final BcOpenPGPApi pgp = new BcOpenPGPApi();
    private final Path root;
    private final Path contacts;
    private final SensitiveFileStore sensitive;
    private final String owner;
    private final Clock clock;
    private final LinkedHashMap<String, Boolean> seen = new LinkedHashMap<>();
    private OpenPGPKey local;

    public OpenPgp(Path root, String owner) throws IOException {
        this(root, owner, Clock.systemUTC());
    }

    OpenPgp(Path root, String owner, Clock clock) throws IOException {
        this.root = root;
        this.owner = owner;
        this.clock = clock;
        contacts = root.resolve("contacts");
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        sensitive = new SensitiveFileStore(root);
    }

    public String exportKey() throws Exception {
        var certificate = localKey(true).toCertificate();
        SecureFiles.atomicWrite(root.resolve("public.asc"),
                certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
        return fingerprint(certificate);
    }

    public void importContact(String player, String expectedFingerprint) throws Exception {
        var certificate = readCertificate(root.resolve("contact.asc"));
        if (!fingerprint(certificate).equalsIgnoreCase(expectedFingerprint)) {
            throw new IOException("OpenPGP certificate fingerprint does not match");
        }
        Path target = contactPath(player);
        SecureFiles.atomicWrite(target, certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
    }

    public List<String> contacts() throws IOException {
        try (var files = Files.list(contacts)) {
            return files.map(path -> path.getFileName().toString())
                    .filter(name -> name.matches("[a-z0-9_]{1,16}\\.asc"))
                    .map(name -> name.substring(0, name.length() - 4)).toList();
        }
    }

    public byte[] encrypt(String recipient, String text) throws Exception {
        OpenPGPCertificate certificate = readCertificate(contactPath(recipient));
        byte[] message = textBytes(text);
        var buffer = new ByteArrayOutputStream();
        var generator = pgp.signAndOrEncryptMessage()
                .setArmored(false)
                .setAllowPadding(false)
                .setPublicKeyBasedEncryptionNegotiator(new OpenPGPEncryptionNegotiator() {
                    @Override
                    public MessageEncryptionMechanism negotiateEncryption(OpenPGPMessageGenerator configuration) {
                        return MessageEncryptionMechanism.aead(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB);
                    }
                })
                .setEncryptionKeySelector((cert, policy) -> cert.getEncryptionKeys().stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == ENCRYPTION).toList())
                .addEncryptionCertificate(certificate)
                .setSigningKeySelector((cert, policy) -> cert.getSigningKeys().stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == SIGNING).toList())
                .setCompressionNegotiator((configuration, policy) -> CompressionAlgorithmTags.UNCOMPRESSED)
                .addSigningKey(localKey(true), SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                    packets.addIntendedRecipientFingerprint(false, certificate.getPGPPublicKeyRing().getPublicKey());
                    return packets;
                }));
        try (var output = generator.open(buffer)) {
            output.write(message);
        }
        return buffer.toByteArray();
    }

    public String decrypt(String sender, byte[] ciphertext) throws Exception {
        Path contact = contactPath(sender);
        if (!Files.isRegularFile(contact, LinkOption.NOFOLLOW_LINKS)) return null;
        var key = localKey(false);
        if (key == null) return null;

        var certificate = readCertificate(contact);
        var now = clock.instant();
        var input = pgp.decryptAndOrVerifyMessage()
                .addDecryptionKey(key)
                .addVerificationCertificate(certificate)
                .verifyNotBefore(Date.from(now.minus(SIGNATURE_AGE)))
                .verifyNotAfter(Date.from(now))
                .process(new ByteArrayInputStream(ciphertext));
        byte[] message = input.readNBytes(MAX_TEXT_BYTES + 1);
        if (message.length > MAX_TEXT_BYTES) return null;
        input.close(); // Finalize integrity and signature checks before releasing plaintext.
        var result = input.getResult();
        if (result.getDecryptionKey() == null || result.getDecryptionKey().getVersion() != 6
                || result.getDecryptionKey().getAlgorithm() != ENCRYPTION
                || result.getEncryptionMethod().getMode() != EncryptedDataPacketType.SEIPDv2) return null;
        byte[] recipient = key.getFingerprint();
        for (var signature : result.getSignatures()) {
            if (!signature.isTestedCorrect() || signature.getIssuer().getVersion() != 6
                    || signature.getSignature().getKeyAlgorithm() != SIGNING || !Arrays.equals(certificate.getFingerprint(),
                    signature.getIssuerCertificate().getFingerprint())
                    || !signature.isValidAt(Date.from(now))) continue;
            var hashed = signature.getSignature().getHashedSubPackets();
            if (hashed != null && Arrays.stream(hashed.getIntendedRecipientFingerprints())
                    .anyMatch(binding -> Arrays.equals(binding.getFingerprint(), recipient))) {
                String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(signature.getSignature().getSignature()));
                if (seen.containsKey(digest)) return null;
                String text = decodeText(message);
                if (seen.size() >= REPLAY_ENTRIES) seen.pollFirstEntry();
                seen.put(digest, Boolean.TRUE);
                return text;
            }
        }
        return null;
    }

    private OpenPGPKey localKey(boolean create) throws Exception {
        if (local != null) return local;
        Path secret = root.resolve("secret-pq.asc");
        if (Files.exists(secret, LinkOption.NOFOLLOW_LINKS)) {
            SecureFiles.rejectLinks(secret);
            var loaded = pgp.readKeyOrCertificate().parseKey(sensitive.readString(secret));
            requireHybrid(loaded);
            local = loaded;
        } else if (create) {
            OpenPGPKey generated = pgp.generateKey(6).mlDsa65Ed25519MlKem768X25519Key(owner).build();
            sensitive.writeDurableString(secret, generated.toAsciiArmoredString());
            local = generated;
        }
        return local;
    }

    private OpenPGPCertificate readCertificate(Path path) throws Exception {
        SecureFiles.rejectLinks(path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX_CERTIFICATE_BYTES + 1);
            if (bytes.length > MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
            var certificate = pgp.readKeyOrCertificate().parseCertificate(bytes);
            requireHybrid(certificate);
            return certificate;
        }
    }

    private static void requireHybrid(OpenPGPCertificate certificate) throws IOException {
        var primary = certificate.getPrimaryKey();
        if (primary.getVersion() != 6 || primary.getAlgorithm() != SIGNING
                || certificate.getSigningKeys().stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == SIGNING)
                || certificate.getEncryptionKeys().stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == ENCRYPTION)) {
            throw new IOException("Expected a v6 RFC 9980 hybrid certificate (ML-DSA-65 + Ed25519, ML-KEM-768 + X25519)");
        }
    }

    private Path contactPath(String player) {
        if (!player.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Expected a Minecraft player name");
        return contacts.resolve(player.toLowerCase(Locale.ROOT) + ".asc");
    }

    private static String fingerprint(OpenPGPCertificate certificate) {
        return HexFormat.of().withUpperCase().formatHex(certificate.getFingerprint());
    }

    static byte[] textBytes(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (!validText(text) || bytes.length > MAX_TEXT_BYTES) throw new IllegalArgumentException("Invalid chat text");
        return bytes;
    }

    static String decodeText(byte[] bytes) throws IOException {
        if (bytes.length == 0 || bytes.length > MAX_TEXT_BYTES) throw new IOException("Invalid chat text length");
        String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        if (!validText(text)) throw new IOException("Invalid chat text");
        return text;
    }

    private static boolean validText(String text) {
        return !text.isBlank() && text.codePoints().noneMatch(cp -> Character.isISOControl(cp)
                || cp == 0x2028 || cp == 0x2029);
    }
}
