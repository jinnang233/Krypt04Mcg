package dev.krypt04mcg.crypto;

import dev.krypt04mcg.config.Krypt04McgConfig;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.mls.KeyScheduleEpoch;
import org.bouncycastle.mls.TreeKEM.LeafIndex;
import org.bouncycastle.mls.TreeKEM.LeafNode;
import org.bouncycastle.mls.TreeKEM.LifeTime;
import org.bouncycastle.mls.codec.Capabilities;
import org.bouncycastle.mls.codec.ContentType;
import org.bouncycastle.mls.codec.Credential;
import org.bouncycastle.mls.codec.CredentialType;
import org.bouncycastle.mls.codec.KeyPackage;
import org.bouncycastle.mls.codec.MLSInputStream;
import org.bouncycastle.mls.codec.MLSMessage;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.codec.PrivateMessage;
import org.bouncycastle.mls.codec.Proposal;
import org.bouncycastle.mls.codec.ProtocolVersion;
import org.bouncycastle.mls.codec.WireFormat;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/** One live MLS group. The operator confirms enrollment and commits outside Minecraft. */
public final class MlsChat {
    /**
     * Selectable MLS cipher suites where both KEM and signature are post-quantum or post-quantum hybrid algorithms.
     */
    public enum Algorithm {
        MLKEM768_X25519_CHACHA20POLY1305_SHA384_MLDSA44(
                MlsCipherSuite.BCMLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
                "ML-KEM-768 + X25519, ChaCha20-Poly1305, SHA-384, ML-DSA-44"),
        MLKEM768_AES256GCM_SHA384_MLDSA65(
                MlsCipherSuite.BCMLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
                "ML-KEM-768, AES-256-GCM, SHA-384, ML-DSA-65"),
        MLKEM1024_AES256GCM_SHA384_MLDSA87(
                MlsCipherSuite.BCMLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
                "ML-KEM-1024, AES-256-GCM, SHA-384, ML-DSA-87");

        public static final Algorithm DEFAULT = MLKEM768_X25519_CHACHA20POLY1305_SHA384_MLDSA44;

        private final MlsCipherSuite cipherSuite;
        private final String displayName;

        Algorithm(MlsCipherSuite cipherSuite, String displayName) {
            this.cipherSuite = cipherSuite;
            this.displayName = displayName;
        }

        public MlsCipherSuite cipherSuite() {
            return cipherSuite;
        }

        public short suiteId() {
            return cipherSuite.getSuiteID();
        }

        public String displayName() {
            return displayName;
        }

        @Override
        public String toString() {
            return displayName;
        }
    }

    private static final Duration ENROLLMENT_LIFETIME = Duration.ofDays(7);
    private static final int MAX_LEAVES = 8;
    public static final int MAX_CONTROL_BYTES = 128 * 1024;
    private final SecureRandom random = new SecureRandom();
    private final Supplier<Algorithm> algorithm;
    private Group group;
    private Pending pending;

    public MlsChat() {
        this(() -> Algorithm.DEFAULT);
    }

    public MlsChat(Krypt04McgConfig config) {
        this(Objects.requireNonNull(config, "Missing config")::mlsAlgorithm);
    }

    public MlsChat(Algorithm algorithm) {
        this(() -> Objects.requireNonNull(algorithm, "Missing MLS algorithm"));
    }

    MlsChat(Supplier<Algorithm> algorithm) {
        this.algorithm = Objects.requireNonNull(algorithm, "Missing MLS algorithm supplier");
    }

    public void create() throws Exception {
        create(null);
    }

    public void create(String player) throws Exception {
        requireInactive();
        MlsCipherSuite suite = currentSuite();
        Identity local = identity(suite, player);
        group = new Group(random.generateSeed(32), suite, local.encryption(), local.signing(), local.leaf(), List.of());
        discardPending();
    }

    public byte[] keyPackage() throws Exception {
        return keyPackage(null);
    }

    public byte[] keyPackage(String player) throws Exception {
        requireInactive();
        MlsCipherSuite suite = currentSuite();
        Identity local = identity(suite, player);
        var init = suite.getHPKE().generatePrivateKey();
        var keyPackage = new KeyPackage(suite, suite.getHPKE().serializePublicKey(init.getPublic()),
                local.leaf(), List.of(), local.signing());
        byte[] bytes = MLSOutputStream.encode(MLSMessage.keyPackage(keyPackage));
        discardPending();
        pending = new Pending(suite.getHPKE().serializePrivateKey(init.getPrivate()), local, keyPackage);
        return bytes;
    }

    public void join(byte[] welcome, String expectedHash) throws Exception {
        checkHash(welcome, expectedHash);
        join(welcome);
    }

    public void join(byte[] welcome) throws Exception {
        requireInactive();
        if (pending == null) throw new IllegalStateException("Generate a KeyPackage first");
        if (!pending.keyPackage().getLeafNode().verifyLifetime()) {
            discardPending();
            throw new IOException("Expired MLS KeyPackage; generate a new one");
        }
        MlsCipherSuite suite = currentSuite();
        if (pending.keyPackage().getSuite().getSuiteID() != suite.getSuiteID()) {
            discardPending();
            throw new IllegalStateException("Configured MLS cipher suite changed; generate a new KeyPackage");
        }
        var message = decode(welcome, WireFormat.mls_welcome);
        if (message.welcome.getSuite().getSuiteID() != suite.getSuiteID()) {
            throw new IOException("Unsupported MLS cipher suite");
        }
        var local = pending.identity();
        Group joined = new Group(pending.initKey(), local.encryption(), local.signing(),
                pending.keyPackage(), message.welcome, null, Map.of(), Map.of());
        checkSize(joined);
        group = joined;
        discardPending();
    }

    public Change add(byte[] keyPackage, String expectedHash) throws Exception {
        checkHash(keyPackage, expectedHash);
        return add(keyPackage);
    }

    public Change add(byte[] keyPackage) throws Exception {
        return addInvited(keyPackage, null);
    }

    /** Bind the MLS credential to the independently authenticated invitation sender. */
    public Change addInvited(byte[] keyPackage, String player) throws Exception {
        Group current = requireGroup();
        MlsCipherSuite suite = requireMatchingSuite(current);
        var key = decode(keyPackage, WireFormat.mls_key_package).keyPackage;
        if (key.getSuite().getSuiteID() != suite.getSuiteID() || !key.verify() || !key.getLeafNode().verifyLifetime()
                || Arrays.equals(key.getLeafNode().getEncryptionKey(), key.getInitKey())) {
            throw new IOException("Invalid MLS KeyPackage");
        }
        if (player != null && !player.equalsIgnoreCase(playerName(key.getLeafNode()))) {
            throw new IOException("MLS credential does not match the verified contact");
        }
        return commit(Proposal.add(key));
    }

    public Change remove(int leaf) throws Exception {
        Group current = requireGroup();
        requireMatchingSuite(current);
        if (!canRemove(leaf)) {
            throw new IllegalArgumentException("Expected another member's occupied leaf index");
        }
        return commit(Proposal.remove(new LeafIndex(leaf)));
    }

    public boolean canRemove(int leaf) {
        return group != null && leaf >= 0 && leaf < group.getTree().getSize().leafCount()
                && leaf != group.getIndex().value() && group.getTree().getLeafNode(new LeafIndex(leaf)) != null;
    }

    private Change commit(Proposal proposal) throws Exception {
        Group current = requireGroup();
        MlsCipherSuite suite = requireMatchingSuite(current);
        var next = current.commit(new Secret(random.generateSeed(suite.getKDF().getHashLength())),
                new Group.CommitOptions(List.of(proposal), true, true, new Group.LeafNodeOptions()),
                new Group.MessageOptions(true, new byte[0], 0),
                new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        checkSize(next.group);
        byte[] commit = MLSOutputStream.encode(next.message);
        byte[] welcome = next.message.welcome == null ? null : encodeWelcome(next.message);
        int addedLeaf = proposal.getAdd() == null ? -1 : next.group.getTree().find(proposal.getAdd().keyPackage.getLeafNode());
        return new Change(commit, welcome, addedLeaf, () -> {
            if (group != current) throw new IllegalStateException("MLS group changed");
            group = next.group;
        });
    }

    private static byte[] encodeWelcome(MLSMessage commitWithWelcome) throws IOException {
        var message = new MLSMessage(WireFormat.mls_welcome);
        message.welcome = commitWithWelcome.welcome;
        return MLSOutputStream.encode(message);
    }

    public void apply(byte[] commit, String expectedHash) throws Exception {
        checkHash(commit, expectedHash);
        apply(commit);
    }

    public void apply(byte[] commit) throws Exception {
        var current = requireGroup();
        requireMatchingSuite(current);
        var message = decode(commit, WireFormat.mls_private_message);
        if (message.getContentType() != ContentType.COMMIT || message.getEpoch() != current.getEpoch()) {
            throw new IOException("Commit is not for the current MLS epoch");
        }
        try {
            Group next = current.handle(commit, null, new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
            checkSize(next);
            group = next;
        } catch (Exception rejected) {
            // A confirmed commit may have removed this member. Do not keep sending on the old epoch.
            group = null;
            throw rejected;
        }
    }

    public byte[] encrypt(String text) throws Exception {
        Group current = requireGroup();
        requireMatchingSuite(current);
        return MLSOutputStream.encode(current.protect(new byte[0], OpenPgp.textBytes(text), 0));
    }

    public String decrypt(byte[] ciphertext) throws Exception {
        var received = decryptMessage(ciphertext);
        return received == null ? null : received.text();
    }

    public ReceivedMessage decryptMessage(byte[] ciphertext) throws Exception {
        Group current = group;
        if (current == null || current.getSuite().getSuiteID() != currentSuite().getSuiteID()) return null;
        var message = decode(ciphertext, WireFormat.mls_private_message);
        if (message.getContentType() != ContentType.APPLICATION
                || message.getEpoch() != current.getEpoch()) return null;

        String text = OpenPgp.decodeText(current.unprotect(message)[1]);
        var sender = readVerifiedSender(current, message.privateMessage);
        var leaf = current.getTree().getLeafNode(sender);
        if (leaf == null) throw new IOException("Missing verified MLS member");
        return new ReceivedMessage(sender.value(), playerName(leaf), text);
    }

    // Group.unprotect validates the sender signature but does not return its leaf.
    // RFC 9420 SenderData gives that same leaf without opening the body or advancing the ratchet again.
    private static LeafIndex readVerifiedSender(Group group, PrivateMessage message) throws Exception {
        var packet = new MLSInputStream(MLSOutputStream.encode(message));
        var aad = new MLSOutputStream();
        aad.writeOpaque(packet.readOpaque()); // group_id
        aad.write((long) packet.read(long.class)); // epoch
        aad.write((byte) packet.read(byte.class)); // content_type
        packet.readOpaque(); // authenticated_data is not SenderDataAAD
        byte[] encryptedSender = packet.readOpaque();
        byte[] ciphertext = packet.readOpaque();

        var suite = group.getSuite();
        // The bcmls derivation consumes its input secret.
        byte[] secret = group.getKeySchedule().senderDataSecret.value().clone();
        try {
            var keys = KeyScheduleEpoch.senderDataKeys(suite, secret, ciphertext);
            try {
                byte[] data = suite.getAEAD().open(keys.key, keys.nonce, aad.toByteArray(), encryptedSender);
                if (data.length != 3 * Integer.BYTES) throw new IOException("Invalid MLS SenderData length");
                return (LeafIndex) MLSInputStream.decode(data, LeafIndex.class);
            } finally {
                Arrays.fill(keys.key, (byte) 0);
                Arrays.fill(keys.nonce, (byte) 0);
            }
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    public boolean active() {
        return group != null;
    }

    public boolean syncConfig() {
        MlsCipherSuite suite = currentSuite();
        boolean groupMismatch = group != null && group.getSuite().getSuiteID() != suite.getSuiteID();
        boolean pendingMismatch = pending != null && pending.keyPackage().getSuite().getSuiteID() != suite.getSuiteID();
        if (groupMismatch || pendingMismatch) {
            clear();
            return true;
        }
        return false;
    }

    /** Routing labels from the verified group tree, excluding this client. */
    public List<String> relayRecipients() throws IOException {
        var current = requireGroup();
        var tree = current.getTree();
        var names = new HashSet<String>();
        var recipients = new ArrayList<String>();
        for (int i = 0; i < tree.getSize().leafCount(); i++) {
            LeafNode leaf = tree.getLeafNode(new LeafIndex(i));
            if (leaf == null) continue;
            String name = playerName(leaf);
            if (name == null || !names.add(name.toLowerCase(Locale.ROOT))) {
                throw new IOException("MLS group has missing or duplicate relay recipient names");
            }
            if (i != current.getIndex().value()) recipients.add(name);
        }
        return recipients;
    }

    private static String playerName(LeafNode leaf) {
        if (leaf.getCredentialType() != CredentialType.basic) return null;
        byte[] identity = leaf.getCredential().getIdentity();
        if (identity.length < 1 || identity.length > 16) return null;
        String name = new String(identity, StandardCharsets.US_ASCII);
        return name.matches("[A-Za-z0-9_]{1,16}") ? name : null;
    }

    public int memberCount() {
        var tree = requireGroup().getTree();
        int count = 0;
        for (int i = 0; i < tree.getSize().leafCount(); i++) {
            if (tree.getLeafNode(new LeafIndex(i)) != null) count++;
        }
        return count;
    }

    public Status status() {
        var current = requireGroup();
        StringBuilder leaves = new StringBuilder();
        for (int i = 0; i < current.getTree().getSize().leafCount(); i++) {
            if (current.getTree().getLeafNode(new LeafIndex(i)) != null) {
                if (!leaves.isEmpty()) leaves.append(", ");
                leaves.append(i);
            }
        }
        return new Status(current.getEpoch(), leaves.toString(), current.getIndex().value());
    }

    public void clear() {
        group = null;
        discardPending();
    }

    private void discardPending() {
        if (pending != null) Arrays.fill(pending.initKey(), (byte) 0);
        pending = null;
    }

    private Identity identity(MlsCipherSuite suite, String player) throws Exception {
        if (player != null && !player.matches("[A-Za-z0-9_]{1,16}")) {
            throw new IOException("Expected a Minecraft player name");
        }
        var signing = suite.generateSignatureKeyPair();
        byte[] secret = suite.serializeSignaturePrivateKey(signing.getPrivate());
        byte[] publicKey = suite.serializeSignaturePublicKey(signing.getPublic());
        var encryption = suite.getHPKE().generatePrivateKey();
        var leaf = new LeafNode(suite, suite.getHPKE().serializePublicKey(encryption.getPublic()), publicKey,
                Credential.forBasic(player == null ? publicKey : player.getBytes(StandardCharsets.US_ASCII)), capabilities(suite), enrollmentLifetime(), List.of(), secret);
        return new Identity(encryption, secret, leaf);
    }

    private static LifeTime enrollmentLifetime() throws IOException {
        // bcmls 1.87's default LifeTime has no expiry. Use its two uint64 codec fields.
        var start = Instant.now();
        var stream = new MLSOutputStream();
        stream.write(start.getEpochSecond());
        stream.write(start.plus(ENROLLMENT_LIFETIME).getEpochSecond());
        return new LifeTime(new MLSInputStream(stream.toByteArray()));
    }

    private static Capabilities capabilities(MlsCipherSuite suite) throws IOException {
        // bcmls 1.87 has no public suite setter. Encode the RFC 9420 Capabilities
        // fields with its codec so the leaf advertises the actual private-use suite.
        var stream = new MLSOutputStream();
        stream.writeList(List.of(ProtocolVersion.mls10));
        stream.writeList(List.of(suite.getSuiteID()));
        stream.writeList(List.of()); // Extensions
        stream.writeList(List.of()); // Proposals
        stream.writeList(List.of(CredentialType.basic));
        return (Capabilities) MLSInputStream.decode(stream.toByteArray(), Capabilities.class);
    }

    private MlsCipherSuite currentSuite() {
        Algorithm current = algorithm.get();
        if (current == null) throw new IllegalArgumentException("Missing MLS algorithm");
        return current.cipherSuite();
    }

    private MlsCipherSuite requireMatchingSuite(Group current) {
        MlsCipherSuite suite = currentSuite();
        if (current.getSuite().getSuiteID() != suite.getSuiteID()) {
            throw new IllegalStateException("Active MLS group uses a different cipher suite; leave the group first");
        }
        return suite;
    }

    private Group requireGroup() {
        if (group == null) throw new IllegalStateException("No active MLS group");
        return group;
    }

    private void requireInactive() {
        if (active()) throw new IllegalStateException("Leave the active MLS group first");
    }

    private static void checkSize(Group group) {
        if (group.getTree().getSize().leafCount() > MAX_LEAVES) throw new IllegalStateException("MLS group exceeds eight leaves");
    }

    public static String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static void checkHash(byte[] bytes, String hash) throws Exception {
        if (bytes.length > MAX_CONTROL_BYTES || !hash(bytes).equalsIgnoreCase(hash)) {
            throw new IOException("MLS file size or verified SHA-256 does not match");
        }
    }

    private MLSMessage decode(byte[] bytes, WireFormat format) throws IOException {
        if (bytes.length > MAX_CONTROL_BYTES) throw new IOException("MLS message exceeds size limit");
        // Check routing fields before asking bcmls to parse the body or touch a group's ratchet.
        var header = new MLSInputStream(bytes);
        if (ProtocolVersion.fromValue((short) header.read(short.class)) != ProtocolVersion.mls10
                || WireFormat.fromValue((short) header.read(short.class)) != format) {
            throw new IOException("Unexpected MLS version or wire format");
        }
        if (format == WireFormat.mls_private_message && !Arrays.equals(header.readOpaque(), requireGroup().getGroupID())) {
            throw new IOException("Message belongs to a different MLS group");
        }
        if (format == WireFormat.mls_key_package
                && ProtocolVersion.fromValue((short) header.read(short.class)) != ProtocolVersion.mls10) {
            throw new IOException("Unsupported MLS KeyPackage version");
        }
        var message = (MLSMessage) MLSInputStream.decode(bytes, MLSMessage.class);
        if (!Arrays.equals(bytes, MLSOutputStream.encode(message))) {
            throw new IOException("Invalid MLS message encoding");
        }
        return message;
    }

    public record ReceivedMessage(int senderLeaf, String credentialName, String text) {}

    public record Status(long epoch, String leaves, int localLeaf) {}
    public record Change(byte[] commit, byte[] welcome, int addedLeaf, Runnable activate) {}
    private record Identity(AsymmetricCipherKeyPair encryption, byte[] signing, LeafNode leaf) {}
    private record Pending(byte[] initKey, Identity identity, KeyPackage keyPackage) {}
}
