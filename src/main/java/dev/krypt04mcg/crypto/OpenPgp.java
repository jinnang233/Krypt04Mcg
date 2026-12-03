package dev.krypt04mcg.crypto;

import dev.krypt04mcg.chat.ChatTransport;
import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.CompressionAlgorithmTags;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyEncSessionPacket;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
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
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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
                4096,
                PGPKeyPairGenerator::generateMLDSA65Ed25519KeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair),
        MLDSA65_ED25519_MLKEM1024_X448(
                PublicKeyAlgorithmTags.MLDSA65_Ed25519,
                PublicKeyAlgorithmTags.MLKEM1024_X448,
                "secret-pq-mldsa65-ed25519-mlkem1024-x448.asc",
                "ML-DSA-65 + Ed25519, ML-KEM-1024 + X448",
                4096,
                PGPKeyPairGenerator::generateMLDSA65Ed25519KeyPair,
                PGPKeyPairGenerator::generateMLKEM1024X448KeyPair),
        MLDSA87_ED448_MLKEM768_X25519(
                PublicKeyAlgorithmTags.MLDSA87_Ed448,
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                "secret-pq-mldsa87-ed448-mlkem768-x25519.asc",
                "ML-DSA-87 + Ed448, ML-KEM-768 + X25519",
                3831,
                PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair),
        MLDSA87_ED448_MLKEM1024_X448(
                PublicKeyAlgorithmTags.MLDSA87_Ed448,
                PublicKeyAlgorithmTags.MLKEM1024_X448,
                "secret-pq-mldsa87-ed448-mlkem1024-x448.asc",
                "ML-DSA-87 + Ed448, ML-KEM-1024 + X448",
                3433,
                PGPKeyPairGenerator::generateMLDSA87Ed448KeyPair,
                PGPKeyPairGenerator::generateMLKEM1024X448KeyPair),
        SLHDSA_SHAKE_128S_MLKEM768_X25519(
                PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s,
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                "secret-pq-slhdsa-shake-128s-mlkem768-x25519.asc",
                "SLH-DSA-SHAKE-128s, ML-KEM-768 + X25519",
                719,
                PGPKeyPairGenerator::generateSLHDSAShake128sKeyPair,
                PGPKeyPairGenerator::generateMLKEM768X25519KeyPair);

        public static final Algorithm DEFAULT = MLDSA65_ED25519_MLKEM768_X25519;

        private final int signingTag;
        private final int encryptionTag;
        private final String secretFileName;
        private final String displayName;
        private final int maxTextBytes;
        private final KeyPairGeneratorCallback signingGenerator;
        private final KeyPairGeneratorCallback encryptionGenerator;

        Algorithm(int signingTag, int encryptionTag, String secretFileName, String displayName, int maxTextBytes,
                  KeyPairGeneratorCallback signingGenerator, KeyPairGeneratorCallback encryptionGenerator) {
            this.signingTag = signingTag;
            this.encryptionTag = encryptionTag;
            this.secretFileName = secretFileName;
            this.displayName = displayName;
            this.maxTextBytes = maxTextBytes;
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

        public int maxTextBytes() {
            return maxTextBytes;
        }

        String secretFileName() {
            return secretFileName;
        }

        OpenPGPKey generateKey(BcOpenPGPApi api, String owner, Date creationTime) throws PGPException {
            var builder = api.generateKey(6, creationTime)
                    .withPrimaryKey(signingGenerator, SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                        packets.removePacketsOfType(SignatureSubpacketTags.KEY_EXPIRE_TIME);
                        return packets;
                    }))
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
    private static final int MAX_CERTIFICATE_BYTES = 128 * 1024;
    private static final int REPLAY_ENTRIES = 512;
    private static final Duration SIGNATURE_AGE = Duration.ofMinutes(5);
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);
    private static final Duration REPLAY_TTL = SIGNATURE_AGE.plus(CLOCK_SKEW);
    private final BcOpenPGPApi pgp = new BcOpenPGPApi();
    private final Path root;
    private final Path contacts;
    private final Path replayCache;
    private final SensitiveFileStore sensitive;
    private final String owner;
    private final Supplier<Algorithm> algorithm;
    private final Clock clock;
    private final LinkedHashMap<String, Instant> seen = new LinkedHashMap<>();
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
        replayCache = root.resolve("replay-cache.txt");
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        sensitive = new SensitiveFileStore(root);
        loadReplayCache();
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
        Path target = contactPath(player, current);
        SecureFiles.atomicWrite(target, certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
    }

    public boolean hasContact(String player) {
        return Files.isRegularFile(contactPath(player, currentAlgorithm()), LinkOption.NOFOLLOW_LINKS);
    }

    public List<String> contacts() throws IOException {
        Path dir = contactsDir(currentAlgorithm());
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return List.of();
        try (var files = Files.list(dir)) {
            return files.map(path -> path.getFileName().toString())
                    .filter(name -> name.matches("[a-z0-9_]{1,16}\\.asc"))
                    .map(name -> name.substring(0, name.length() - 4)).toList();
        }
    }

    public byte[] encrypt(String recipient, String text) throws Exception {
        Algorithm current = currentAlgorithm();
        return encryptMessage(recipient, textBytes(text, current.maxTextBytes()), current, ChatTransport.MAX_MESSAGE_BYTES);
    }

    public byte[] encryptControl(String recipient, byte[] payload) throws Exception {
        if (payload.length == 0 || payload.length >= ChatTransport.MAX_RELAY_MESSAGE_BYTES) {
            throw new IOException("MLS control message exceeds transport limit");
        }
        // NUL cannot occur in accepted chat text. The signed payload is bound to the control path.
        byte[] message = new byte[payload.length + 1];
        System.arraycopy(payload, 0, message, 1, payload.length);
        return encryptMessage(recipient, message, currentAlgorithm(), ChatTransport.MAX_RELAY_MESSAGE_BYTES);
    }

    private byte[] encryptMessage(String recipient, byte[] message, Algorithm current, int limit) throws Exception {
        OpenPGPCertificate certificate = readCertificate(contactPath(recipient, current), current);
        Date validAt = keyValidityTime();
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
                .setEncryptionKeySelector((cert, policy) -> cert.getEncryptionKeys(validAt).stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag()).toList())
                .addEncryptionCertificate(certificate)
                .setSigningKeySelector((cert, policy) -> cert.getSigningKeys(validAt).stream()
                        .filter(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag()).toList())
                .setCompressionNegotiator((configuration, policy) -> CompressionAlgorithmTags.UNCOMPRESSED)
                .addSigningKey(localKey(true, current), SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                    packets.addIntendedRecipientFingerprint(false, certificate.getPGPPublicKeyRing().getPublicKey());
                    return packets;
                }));
        try (var output = generator.open(buffer)) {
            output.write(message);
        }
        byte[] ciphertext = buffer.toByteArray();
        if (ciphertext.length > limit) {
            throw new IllegalArgumentException("Encrypted message exceeds transport limit");
        }
        return ciphertext;
    }

    public String decrypt(String sender, byte[] ciphertext) throws Exception {
        return decryptMessage(sender, ciphertext, MAX_TEXT_BYTES, OpenPgp::decodeText);
    }

    public byte[] decryptControl(String sender, byte[] ciphertext) throws Exception {
        return decryptMessage(sender, ciphertext, ChatTransport.MAX_RELAY_MESSAGE_BYTES, message -> {
            if (message.length < 2 || message[0] != 0) return null;
            return Arrays.copyOfRange(message, 1, message.length);
        });
    }

    private <T> T decryptMessage(String sender, byte[] ciphertext, int limit, Plaintext<T> decode) throws Exception {
        Algorithm current = currentAlgorithm();
        Path contact = contactPath(sender, current);
        if (!Files.isRegularFile(contact, LinkOption.NOFOLLOW_LINKS)) return null;
        var key = localKey(false, current);
        if (key == null || !hasHybridEnvelope(ciphertext, current.encryptionTag())) return null;

        var certificate = readCertificate(contact, current);
        var now = clock.instant();
        var notBefore = now.minus(SIGNATURE_AGE);
        var notAfter = now.plus(CLOCK_SKEW);
        var processor = pgp.decryptAndOrVerifyMessage()
                .addDecryptionKey(key)
                .addVerificationCertificate(certificate)
                .verifyNotBefore(Date.from(notBefore))
                .verifyNotAfter(Date.from(notAfter));
        OpenPGPMessageInputStream input;
        try {
            input = processor.process(new ByteArrayInputStream(ciphertext));
        } catch (AssertionError error) {
            // bcpg 1.87 wraps its packet nesting limit exception in an AssertionError.
            if (error.getCause() instanceof PGPException nestingFailure) throw nestingFailure;
            throw error;
        }
        byte[] message = input.readNBytes(limit + 1);
        if (message.length > limit) return null;
        input.close(); // Finalize integrity and signature checks before releasing plaintext.
        var result = input.getResult();
        if (result.getDecryptionKey() == null || result.getDecryptionKey().getVersion() != 6
                || result.getDecryptionKey().getAlgorithm() != current.encryptionTag()
                || !DATA_ENCRYPTION.equals(result.getEncryptionMethod())) return null;
        byte[] recipient = key.getFingerprint();
        for (var signature : result.getSignatures()) {
            Date creationTime = signature.getSignature().getCreationTime();
            if (!signature.isTestedCorrect() || signature.getIssuer().getVersion() != 6
                    || signature.getIssuer().getAlgorithm() != current.signingTag()
                    || signature.getSignature().getVersion() != 6
                    || signature.getSignature().getKeyAlgorithm() != current.signingTag()
                    || !Arrays.equals(certificate.getFingerprint(), signature.getIssuerCertificate().getFingerprint())
                    || creationTime == null
                    || creationTime.toInstant().isBefore(notBefore)
                    || creationTime.toInstant().isAfter(notAfter)
                    || !signature.isValidAt(creationTime)) continue;
            var hashed = signature.getSignature().getHashedSubPackets();
            if (hashed != null && Arrays.stream(hashed.getIntendedRecipientFingerprints())
                    .anyMatch(binding -> binding.getKeyVersion() == 6 && Arrays.equals(binding.getFingerprint(), recipient))) {
                pruneReplayCache(now);
                String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                        .digest(signature.getSignature().getSignature()));
                if (seen.containsKey(digest)) return null;
                T text = decode.read(message);
                if (text == null) return null;
                if (seen.size() >= REPLAY_ENTRIES) seen.pollFirstEntry();
                seen.put(digest, now.plus(REPLAY_TTL));
                saveReplayCache();
                return text;
            }
        }
        return null;
    }

    @FunctionalInterface
    private interface Plaintext<T> {
        T read(byte[] message) throws IOException;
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
            requireHybrid(loaded, current, keyValidityTime());
            local = loaded;
            localAlgorithm = current;
            return loaded;
        }
        if (!create) return null;
        OpenPGPKey generated = current.generateKey(pgp, owner, Date.from(clock.instant()));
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
            requireHybrid(certificate, current, keyValidityTime());
            return certificate;
        }
    }

    private Date keyValidityTime() {
        return Date.from(clock.instant().plus(CLOCK_SKEW));
    }

    private static void requireHybrid(OpenPGPCertificate certificate, Algorithm current, Date now) throws IOException {
        var primary = certificate.getPrimaryKey();
        if (primary.getVersion() != 6 || primary.getAlgorithm() != current.signingTag()
                || certificate.getSigningKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag())
                || certificate.getEncryptionKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag())) {
            throw new IOException("Expected a v6 RFC 9980 hybrid certificate (" + current + ")");
        }
    }

    private void loadReplayCache() throws IOException {
        if (!Files.isRegularFile(replayCache, LinkOption.NOFOLLOW_LINKS)) return;
        SecureFiles.rejectLinks(replayCache);
        Instant now = clock.instant();
        for (String line : Files.readAllLines(replayCache, StandardCharsets.US_ASCII)) {
            int sep = line.indexOf(' ');
            if (sep <= 0 || sep >= line.length() - 1) continue;
            try {
                Instant expiresAt = Instant.ofEpochMilli(Long.parseLong(line.substring(sep + 1)));
                if (expiresAt.isAfter(now)) {
                    if (seen.size() >= REPLAY_ENTRIES) seen.pollFirstEntry();
                    seen.put(line.substring(0, sep), expiresAt);
                }
            } catch (NumberFormatException ignored) {
                // Ignore corrupt cache entries.
            }
        }
    }

    private void pruneReplayCache(Instant now) {
        seen.values().removeIf(expiresAt -> !expiresAt.isAfter(now));
    }

    private void saveReplayCache() throws IOException {
        var out = new StringBuilder(seen.size() * 80);
        for (var entry : seen.entrySet()) {
            out.append(entry.getKey()).append(' ').append(entry.getValue().toEpochMilli()).append('\n');
        }
        SecureFiles.atomicWrite(replayCache, out.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private Algorithm currentAlgorithm() {
        Algorithm current = algorithm.get();
        if (current == null) throw new IllegalArgumentException("Missing OpenPGP algorithm");
        return current;
    }

    private Path contactsDir(Algorithm current) {
        return current == Algorithm.DEFAULT ? contacts : contacts.resolve(current.name().toLowerCase(Locale.ROOT));
    }

    private Path contactPath(String player, Algorithm current) {
        if (!player.matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Expected a Minecraft player name");
        return contactsDir(current).resolve(player.toLowerCase(Locale.ROOT) + ".asc");
    }

    private static String fingerprint(OpenPGPCertificate certificate) {
        return HexFormat.of().withUpperCase().formatHex(certificate.getFingerprint());
    }

    static byte[] textBytes(String text) {
        return textBytes(text, MAX_TEXT_BYTES);
    }

    static byte[] textBytes(String text, int maxBytes) {
        if (!validText(text)) throw new IllegalArgumentException("Invalid chat text");
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            if (encoded.remaining() > maxBytes) {
                throw new IllegalArgumentException("Chat text exceeds maximum length (" + maxBytes + " bytes)");
            }
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException error) {
            throw new IllegalArgumentException("Invalid chat text", error);
        }
    }

    static String decodeText(byte[] bytes) throws IOException {
        if (bytes.length == 0 || bytes.length > MAX_TEXT_BYTES) throw new IOException("Invalid chat text length");
        String text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString();
        if (!validText(text)) throw new IOException("Invalid chat text");
        return text;
    }

    private static boolean validText(String text) {
        return !text.isBlank() && text.codePoints().noneMatch(cp -> Character.isISOControl(cp)
                || cp == '\u00A7'
                || Character.getType(cp) == Character.FORMAT
                || cp == 0x2028 || cp == 0x2029);
    }
}

