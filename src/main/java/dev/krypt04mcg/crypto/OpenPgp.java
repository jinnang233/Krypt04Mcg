package dev.krypt04mcg.crypto;

import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyEncSessionPacket;
import org.bouncycastle.bcpg.SymmetricEncIntegrityPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.api.KeyPairGeneratorCallback;
import org.bouncycastle.openpgp.api.MessageEncryptionMechanism;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPEncryptionNegotiator;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.OpenPGPMessageInputStream;
import org.bouncycastle.openpgp.api.SignatureParameters;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.openpgp.operator.PGPKeyPairGenerator;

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
import java.util.Objects;
import java.util.function.Supplier;

/** Signed, encrypted OpenPGP messages and locally pinned OpenPGP certificates. */
public final class OpenPgp {
    /**
     * Selectable OpenPGP v6 algorithm profiles where both KEM and signature are post-quantum or post-quantum hybrid algorithms.
     */
    public enum Algorithm {
        MLDSA65_ED25519_MLKEM768_X25519(
                PublicKeyAlgorithmTags.MLDSA65_Ed25519,
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                "secret-pq.asc",
                "ML-DSA-65 + Ed25519, ML-KEM-768 + X25519",
                PGPKeyPairGenerator::generateMLDSA65Ed25519KeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair),
        MLDSA65_ED25519_MLKEM1024_X448(
                PublicKeyAlgorithmTags.MLDSA65_Ed25519,
                PublicKeyAlgorithmTags.MLKEM1024_X448,
                "secret-pq-mldsa65-ed25519-mlkem1024-x448.asc",
                "ML-DSA-65 + Ed25519, ML-KEM-1024 + X448",
                PGPKeyPairGenerator::generateMLDSA65Ed25519KeyPair,
                PGPKeyPairGenerator::generateMLKEM1024X448KeyPair),
        MLDSA87_ED448_MLKEM768_X25519(
                PublicKeyAlgorithmTags.MLDSA87_Ed448,
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                "secret-pq-mldsa87-ed448-mlkem768-x25519.asc",
                "ML-DSA-87 + Ed448, ML-KEM-768 + X25519",
                PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair),
        MLDSA87_ED448_MLKEM1024_X448(
                PublicKeyAlgorithmTags.MLDSA87_Ed448,
                PublicKeyAlgorithmTags.MLKEM1024_X448,
                "secret-pq-mldsa87-ed448-mlkem1024-x448.asc",
                "ML-DSA-87 + Ed448, ML-KEM-1024 + X448",
                PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair,
                PGPKeyPairGenerator::generateMLKEM1024X448KeyPair),
        SLHDSA_SHAKE_128S_MLKEM768_X25519(
                PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s,
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                "secret-pq-slhdsa-shake-128s-mlkem768-x25519.asc",
                "SLH-DSA-SHAKE-128s, ML-KEM-768 + X25519",
                PGPKeyPairGenerator::generateSLHDSAShake128sKeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair);

        public static final Algorithm DEFAULT = MLDSA65_ED25519_MLKEM768_X25519;

        private final int signingTag;
        private final int encryptionTag;
        private final String secretFileName;
        private final String displayName;
        private final KeyPairGeneratorCallback signingGenerator;
        private final KeyPairGeneratorCallback encryptionGenerator;

        Algorithm(int signingTag, int encryptionTag, String secretFileName, String displayName,
                  KeyPairGeneratorCallback signingGenerator, KeyPairGeneratorCallback encryptionGenerator) {
            this.signingTag = signingTag;
            this.encryptionTag = encryptionTag;
            this.secretFileName = secretFileName;
            this.displayName = displayName;
            this.signingGenerator = signingGenerator;
            this.encryptionGenerator = encryptionGenerator;
        }

        public int signingTag() {
            return signingTag;
        }

        public int encryptionTag() {
            return encryptionTag;
        }

        public String displayName() {
            return displayName;
        }

        String secretFileName() {
            return secretFileName;
        }

        OpenPGPKey generateKey(BcOpenPGPApi api, String owner) throws PGPException {
            var builder = api.generateKey(6)
                    .withPrimaryKey(signingGenerator)
                    .addSigningSubkey(signingGenerator)
                    .addEncryptionSubkey(encryptionGenerator);
            if (owner != null) {
                builder.addUserId(owner);
            }
            return builder.build();
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    private static final MessageEncryptionMechanism DATA_ENCRYPTION =
            MessageEncryptionMechanism.aead(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB);
    public static final int MAX_TEXT_BYTES = 4096;
    private static final int MAX_CERTIFICATE_BYTES = 64 * 1024;
    private static final int REPLAY_ENTRIES = 512;
    private static final Duration SIGNATURE_AGE = Duration.ofMinutes(5);
    private final BcOpenPGPApi pgp = new BcOpenPGPApi();
    private final Path root;
    private final Path contacts;
    private final SensitiveFileStore sensitive;
    private final String owner;
    private final Supplier<Algorithm> algorithm;
    private final Clock clock;
    private final LinkedHashMap<String, Boolean> seen = new LinkedHashMap<>();
    private OpenPGPKey local;
    private Algorithm localAlgorithm;

    public OpenPgp(Path root, String owner) throws IOException {
        this(root, owner, () -> Algorithm.DEFAULT, Clock.systemUTC());
    }

    public OpenPgp(Path root, String owner, Krypt04McgConfig config) throws IOException {
        this(root, owner, Objects.requireNonNull(config, "Missing config")::openPgpAlgorithm, Clock.systemUTC());
    }

    public OpenPgp(Path root, String owner, Algorithm algorithm) throws IOException {
        this(root, owner, () -> Objects.requireNonNull(algorithm, "Missing OpenPGP algorithm"), Clock.systemUTC());
    }

    OpenPgp(Path root, String owner, Clock clock) throws IOException {
        this(root, owner, () -> Algorithm.DEFAULT, clock);
    }

    OpenPgp(Path root, String owner, Krypt04McgConfig config, Clock clock) throws IOException {
        this(root, owner, Objects.requireNonNull(config, "Missing config")::openPgpAlgorithm, clock);
    }

    OpenPgp(Path root, String owner, Supplier<Algorithm> algorithm, Clock clock) throws IOException {
        this.root = root;
        this.owner = owner;
        this.algorithm = Objects.requireNonNull(algorithm, "Missing OpenPGP algorithm supplier");
        this.clock = clock;
        contacts = root.resolve("contacts");
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        sensitive = new SensitiveFileStore(root);
    }

    public String exportKey() throws Exception {
        Algorithm current = currentAlgorithm();
        var certificate = localKey(true, current).toCertificate();
        SecureFiles.atomicWrite(root.resolve("public.asc"),
                certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
        return fingerprint(certificate);
    }

    public void importContact(String player, String expectedFingerprint) throws Exception {
        Algorithm current = currentAlgorithm();
        var certificate = readCertificate(root.resolve("contact.asc"), current);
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
        Algorithm current = currentAlgorithm();
        OpenPGPCertificate certificate = readCertificate(contactPath(recipient), current);
        byte[] message = textBytes(text);
        var buffer = new ByteArrayOutputStream();
        var generator = pgp.signAndOrEncryptMessage()
                .setArmored(false)
                .setAllowPadding(false)
                .setPublicKeyBasedEncryptionNegotiator(new OpenPGPEncryptionNegotiator() {
                    @Override
                    public MessageEncryptionMechanism negotiateEncryption(OpenPGPMessageGenerator configuration) {
                        return DATA_ENCRYPTION;
                    }
                })
                .setEncryptionKeySelector((cert, policy) -> cert.getEncryptionKeys().stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag()).toList())
                .addEncryptionCertificate(certificate)
                .setSigningKeySelector((cert, policy) -> cert.getSigningKeys().stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag()).toList())
                .setCompressionNegotiator((configuration, policy) -> CompressionAlgorithmTags.UNCOMPRESSED)
                .addSigningKey(localKey(true, current), SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                    packets.addIntendedRecipientFingerprint(false, certificate.getPGPPublicKeyRing().getPublicKey());
                    return packets;
                }));
        try (var output = generator.open(buffer)) {
            output.write(message);
        }
        return buffer.toByteArray();
    }

    public String decrypt(String sender, byte[] ciphertext) throws Exception {
        Algorithm current = currentAlgorithm();
        Path contact = contactPath(sender);
        if (!Files.isRegularFile(contact, LinkOption.NOFOLLOW_LINKS)) return null;
        var key = localKey(false, current);
        if (key == null || !hasHybridEnvelope(ciphertext, current.encryptionTag())) return null;

        var certificate = readCertificate(contact, current);
        var now = clock.instant();
        var processor = pgp.decryptAndOrVerifyMessage()
                .addDecryptionKey(key)
                .addVerificationCertificate(certificate)
                .verifyNotBefore(Date.from(now.minus(SIGNATURE_AGE)))
                .verifyNotAfter(Date.from(now));
        OpenPGPMessageInputStream input;
        try {
            input = processor.process(new ByteArrayInputStream(ciphertext));
        } catch (AssertionError error) {
            // bcpg 1.87 wraps its packet nesting limit exception in an AssertionError.
            if (error.getCause() instanceof PGPException limit) throw limit;
            throw error;
        }
        byte[] message = input.readNBytes(MAX_TEXT_BYTES + 1);
        if (message.length > MAX_TEXT_BYTES) return null;
        input.close(); // Finalize integrity and signature checks before releasing plaintext.
        var result = input.getResult();
        if (result.getDecryptionKey() == null || result.getDecryptionKey().getVersion() != 6
                || result.getDecryptionKey().getAlgorithm() != current.encryptionTag()
                || !DATA_ENCRYPTION.equals(result.getEncryptionMethod())) return null;
        byte[] recipient = key.getFingerprint();
        for (var signature : result.getSignatures()) {
            if (!signature.isTestedCorrect() || signature.getIssuer().getVersion() != 6
                    || signature.getIssuer().getAlgorithm() != current.signingTag()
                    || signature.getSignature().getVersion() != 6
                    || signature.getSignature().getKeyAlgorithm() != current.signingTag()
                    || !Arrays.equals(certificate.getFingerprint(), signature.getIssuerCertificate().getFingerprint())
                    || !signature.isValidAt(Date.from(now))) continue;
            var hashed = signature.getSignature().getHashedSubPackets();
            if (hashed != null && Arrays.stream(hashed.getIntendedRecipientFingerprints())
                    .anyMatch(binding -> binding.getKeyVersion() == 6 && Arrays.equals(binding.getFingerprint(), recipient))) {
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

    // The high-level decryption result identifies only the recipient key used locally.
    // A second, classical or passphrase recipient would expose the same session key.
    private static boolean hasHybridEnvelope(byte[] ciphertext, int encryptionTag) throws IOException {
        var packets = BCPGInputStream.wrap(new ByteArrayInputStream(ciphertext));
        if (packets.nextPacketTag() != PacketTags.PUBLIC_KEY_ENC_SESSION) return false;
        do {
            var recipient = (PublicKeyEncSessionPacket) packets.readPacket();
            if (recipient.getVersion() != PublicKeyEncSessionPacket.VERSION_6
                    || recipient.getAlgorithm() != encryptionTag) return false;
        } while (packets.nextPacketTag() == PacketTags.PUBLIC_KEY_ENC_SESSION);
        if (packets.nextPacketTag() != PacketTags.SYM_ENC_INTEGRITY_PRO) return false;
        var data = (SymmetricEncIntegrityPacket) packets.readPacket();
        return data.getVersion() == SymmetricEncIntegrityPacket.VERSION_2
                && data.getCipherAlgorithm() == DATA_ENCRYPTION.getSymmetricKeyAlgorithm()
                && data.getAeadAlgorithm() == DATA_ENCRYPTION.getAeadAlgorithm();
    }

    private OpenPGPKey localKey(boolean create, Algorithm current) throws Exception {
        if (local != null && localAlgorithm == current) return local;
        Path secret = root.resolve(current.secretFileName());
        if (Files.exists(secret, LinkOption.NOFOLLOW_LINKS)) {
            SecureFiles.rejectLinks(secret);
            var loaded = pgp.readKeyOrCertificate().parseKey(sensitive.readString(secret));
            requireHybrid(loaded, current);
            local = loaded;
            localAlgorithm = current;
            return loaded;
        }
        if (!create) return null;
        OpenPGPKey generated = current.generateKey(pgp, owner);
        sensitive.writeDurableString(secret, generated.toAsciiArmoredString());
        local = generated;
        localAlgorithm = current;
        return generated;
    }

    private OpenPGPCertificate readCertificate(Path path, Algorithm current) throws Exception {
        SecureFiles.rejectLinks(path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            byte[] bytes = input.readNBytes(MAX_CERTIFICATE_BYTES + 1);
            if (bytes.length > MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
            var certificate = pgp.readKeyOrCertificate().parseCertificate(bytes);
            requireHybrid(certificate, current);
            return certificate;
        }
    }

    private static void requireHybrid(OpenPGPCertificate certificate, Algorithm current) throws IOException {
        var primary = certificate.getPrimaryKey();
        if (primary.getVersion() != 6 || primary.getAlgorithm() != current.signingTag()
                || certificate.getSigningKeys().stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag())
                || certificate.getEncryptionKeys().stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag())) {
            throw new IOException("Expected a v6 RFC 9980 hybrid certificate (" + current + ")");
        }
    }

    private Algorithm currentAlgorithm() {
        Algorithm current = algorithm.get();
        if (current == null) throw new IllegalArgumentException("Missing OpenPGP algorithm");
        return current;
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
