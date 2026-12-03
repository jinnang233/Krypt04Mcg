package dev.krypt04mcg.crypto;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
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
import org.bouncycastle.mls.codec.Proposal;
import org.bouncycastle.mls.codec.ProtocolVersion;
import org.bouncycastle.mls.codec.WireFormat;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/** One live MLS group. The operator confirms enrollment and commits outside Minecraft. */
public final class MlsChat {
    private static final MlsCipherSuite SUITE = MlsCipherSuite.BCMLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;
    private static final Duration ENROLLMENT_LIFETIME = Duration.ofDays(7);
    private static final int MAX_LEAVES = 8;
    public static final int MAX_CONTROL_BYTES = 96 * 1024;
    private final SecureRandom random = new SecureRandom();
    private Group group;
    private Pending pending;

    public void create() throws Exception {
        requireInactive();
        Identity local = identity();
        group = new Group(random.generateSeed(32), SUITE, local.encryption(), local.signing(), local.leaf(), List.of());
        discardPending();
    }

    public byte[] keyPackage() throws Exception {
        requireInactive();
        Identity local = identity();
        var init = SUITE.getHPKE().generatePrivateKey();
        var keyPackage = new KeyPackage(SUITE, SUITE.getHPKE().serializePublicKey(init.getPublic()),
                local.leaf(), List.of(), local.signing());
        byte[] bytes = MLSOutputStream.encode(MLSMessage.keyPackage(keyPackage));
        discardPending();
        pending = new Pending(SUITE.getHPKE().serializePrivateKey(init.getPrivate()), local, keyPackage);
        return bytes;
    }

    public void join(byte[] welcome, String expectedHash) throws Exception {
        requireInactive();
        if (pending == null) throw new IllegalStateException("Generate a KeyPackage first");
        if (!pending.keyPackage().getLeafNode().verifyLifetime()) {
            discardPending();
            throw new IOException("Expired MLS KeyPackage; generate a new one");
        }
        var message = approved(welcome, expectedHash, WireFormat.mls_welcome);
        if (message.welcome.getSuite().getSuiteID() != SUITE.getSuiteID()) {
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
        requireGroup();
        var key = approved(keyPackage, expectedHash, WireFormat.mls_key_package).keyPackage;
        if (key.getSuite().getSuiteID() != SUITE.getSuiteID() || !key.verify() || !key.getLeafNode().verifyLifetime()
                || Arrays.equals(key.getLeafNode().getEncryptionKey(), key.getInitKey())) {
            throw new IOException("Invalid MLS KeyPackage");
        }
        return commit(Proposal.add(key));
    }

    public Change remove(int leaf) throws Exception {
        Group current = requireGroup();
        if (leaf < 0 || leaf >= current.getTree().getSize().leafCount() || leaf == current.getIndex().value()
                || current.getTree().getLeafNode(new LeafIndex(leaf)) == null) {
            throw new IllegalArgumentException("Expected another member's occupied leaf index");
        }
        return commit(Proposal.remove(new LeafIndex(leaf)));
    }

    private Change commit(Proposal proposal) throws Exception {
        Group current = requireGroup();
        var next = current.commit(new Secret(random.generateSeed(SUITE.getKDF().getHashLength())),
                new Group.CommitOptions(List.of(proposal), true, true, new Group.LeafNodeOptions()),
                new Group.MessageOptions(true, new byte[0], 0),
                new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        checkSize(next.group);
        byte[] commit = MLSOutputStream.encode(next.message);
        byte[] welcome = next.message.welcome == null ? null : encodeWelcome(next.message);
        return new Change(commit, welcome, () -> {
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
        var current = requireGroup();
        var message = approved(commit, expectedHash, WireFormat.mls_private_message);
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
        return MLSOutputStream.encode(requireGroup().protect(new byte[0], OpenPgp.textBytes(text), 0));
    }

    public String decrypt(byte[] ciphertext) throws Exception {
        if (group == null) return null;
        var message = decode(ciphertext, WireFormat.mls_private_message);
        if (message.getContentType() != ContentType.APPLICATION
                || message.getEpoch() != group.getEpoch()) return null;
        return OpenPgp.decodeText(group.unprotect(message)[1]);
    }

    public boolean active() {
        return group != null;
    }

    public String status() {
        var current = requireGroup();
        StringBuilder leaves = new StringBuilder();
        for (int i = 0; i < current.getTree().getSize().leafCount(); i++) {
            if (current.getTree().getLeafNode(new LeafIndex(i)) != null) {
                if (!leaves.isEmpty()) leaves.append(", ");
                leaves.append(i);
                if (i == current.getIndex().value()) leaves.append(" (you)");
            }
        }
        return "MLS epoch " + current.getEpoch() + ", occupied leaves " + leaves;
    }

    public void clear() {
        group = null;
        discardPending();
    }

    private void discardPending() {
        if (pending != null) Arrays.fill(pending.initKey(), (byte) 0);
        pending = null;
    }

    private Identity identity() throws Exception {
        var signing = SUITE.generateSignatureKeyPair();
        byte[] secret = SUITE.serializeSignaturePrivateKey(signing.getPrivate());
        byte[] publicKey = SUITE.serializeSignaturePublicKey(signing.getPublic());
        var encryption = SUITE.getHPKE().generatePrivateKey();
        var leaf = new LeafNode(SUITE, SUITE.getHPKE().serializePublicKey(encryption.getPublic()), publicKey,
                Credential.forBasic(publicKey), capabilities(), enrollmentLifetime(), List.of(), secret);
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

    private static Capabilities capabilities() throws IOException {
        // bcmls 1.87 has no public suite setter. Encode the RFC 9420 Capabilities
        // fields with its codec so the leaf advertises the actual private-use suite.
        var stream = new MLSOutputStream();
        stream.writeList(List.of(ProtocolVersion.mls10));
        stream.writeList(List.of(SUITE.getSuiteID()));
        stream.writeList(List.of()); // Extensions
        stream.writeList(List.of()); // Proposals
        stream.writeList(List.of(CredentialType.basic));
        return (Capabilities) MLSInputStream.decode(stream.toByteArray(), Capabilities.class);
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

    private MLSMessage approved(byte[] bytes, String hash, WireFormat format) throws Exception {
        if (bytes.length > MAX_CONTROL_BYTES || !hash(bytes).equalsIgnoreCase(hash)) {
            throw new IOException("MLS file size or verified SHA-256 does not match");
        }
        return decode(bytes, format);
    }

    private MLSMessage decode(byte[] bytes, WireFormat format) throws IOException {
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

    public record Change(byte[] commit, byte[] welcome, Runnable activate) {}
    private record Identity(AsymmetricCipherKeyPair encryption, byte[] signing, LeafNode leaf) {}
    private record Pending(byte[] initKey, Identity identity, KeyPackage keyPackage) {}
}
