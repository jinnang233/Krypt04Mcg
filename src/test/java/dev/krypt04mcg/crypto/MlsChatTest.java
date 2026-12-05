package dev.krypt04mcg.crypto;

import org.bouncycastle.mls.codec.MLSInputStream;
import org.bouncycastle.mls.codec.MLSMessage;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.codec.Welcome;
import org.bouncycastle.mls.protocol.Group;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.codec.WireFormat;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class MlsChatTest {
    @Test
    void readsTheVerifiedLeafInsteadOfANameClaimedInAuthenticatedData() throws Exception {
        var alice = new MlsChat();
        alice.create("Alice");
        var bob = new MlsChat();
        var invite = alice.addInvited(bob.keyPackage("Bob"), "Bob");
        invite.activate().run();
        bob.join(invite.welcome());

        // Use bcmls directly so a legitimate member can supply an arbitrary AAD name.
        var field = MlsChat.class.getDeclaredField("group");
        field.setAccessible(true);
        Group bobGroup = (Group) field.get(bob);
        byte[] packet = MLSOutputStream.encode(bobGroup.protect("Alice".getBytes(StandardCharsets.UTF_8),
                "hello".getBytes(StandardCharsets.UTF_8), 0));
        assertEquals(new MlsChat.ReceivedMessage(invite.addedLeaf(), "Bob", "hello"),
                alice.decryptMessage(packet));
        assertThrows(Exception.class, () -> alice.decryptMessage(packet));

        var remove = alice.remove(invite.addedLeaf());
        remove.activate().run();
        var carol = new MlsChat();
        var replacement = alice.addInvited(carol.keyPackage("Carol"), "Carol");
        assertEquals(invite.addedLeaf(), replacement.addedLeaf());
        replacement.activate().run();
        carol.join(replacement.welcome());

        assertNull(alice.decryptMessage(bob.encrypt("old epoch")));
        assertEquals(new MlsChat.ReceivedMessage(replacement.addedLeaf(), "Carol", "new member"),
                alice.decryptMessage(carol.encrypt("new member")));
    }

    @Test
    void limitsKeyPackageLifetimeAndRejectsClassicalWelcome() throws Exception {
        var member = new MlsChat();
        long before = java.time.Instant.now().getEpochSecond();
        byte[] exported = member.keyPackage();
        var pkg = ((MLSMessage) MLSInputStream.decode(exported, MLSMessage.class)).keyPackage;
        assertTrue(pkg.verify());
        var lifetime = new MLSInputStream(MLSOutputStream.encode(pkg.getLeafNode().getLifeTime()));
        long start = (long) lifetime.read(long.class);
        long end = (long) lifetime.read(long.class);
        assertTrue(start >= before && start <= java.time.Instant.now().getEpochSecond());
        assertEquals(java.time.Duration.ofDays(7).toSeconds(), end - start);

        var classical = MlsCipherSuite.BCMLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
        var wrong = new MLSMessage(WireFormat.mls_welcome);
        wrong.welcome = new Welcome(classical, new byte[classical.getKDF().getHashLength()],
                java.util.List.of(), new byte[0]);
        var bytes = MLSOutputStream.encode(wrong);
        var rejected = assertThrows(java.io.IOException.class, () -> member.join(bytes, MlsChat.hash(bytes)));
        assertEquals("Unsupported MLS cipher suite", rejected.getMessage());
        assertFalse(member.active());

        var operator = new MlsChat();
        operator.create();
        var change = operator.add(exported, MlsChat.hash(exported));
        change.activate().run();
        member.join(change.welcome(), MlsChat.hash(change.welcome()));
        assertEquals("joined", member.decrypt(operator.encrypt("joined")));
    }

    @Test
    void welcomesFitTheFileLimitAtEightMembers() throws Exception {
        var operator = new MlsChat();
        operator.create();
        var existing = new java.util.ArrayList<MlsChat>();
        for (int i = 1; i < 8; i++) {
            var member = new MlsChat();
            byte[] keyPackage = member.keyPackage();
            var change = operator.add(keyPackage, MlsChat.hash(keyPackage));
            assertTrue(change.welcome().length <= MlsChat.MAX_CONTROL_BYTES);
            assertTrue(change.commit().length <= MlsChat.MAX_CONTROL_BYTES);
            change.activate().run();
            for (var peer : existing) peer.apply(change.commit(), MlsChat.hash(change.commit()));
            member.join(change.welcome(), MlsChat.hash(change.welcome()));
            existing.add(member);
        }
        assertEquals("group of eight", existing.getLast().decrypt(operator.encrypt("group of eight")));
    }

    @Test
    void foreignCommitAtTheSameEpochLeavesTheGroupUsable() throws Exception {
        var operator = new MlsChat();
        operator.create();
        var member = new MlsChat();
        byte[] enrollment = member.keyPackage();
        var invite = operator.add(enrollment, MlsChat.hash(enrollment));
        invite.activate().run();
        member.join(invite.welcome(), MlsChat.hash(invite.welcome()));

        var foreignGroup = new MlsChat();
        foreignGroup.create();
        byte[] otherEnrollment = new MlsChat().keyPackage();
        foreignGroup.add(otherEnrollment, MlsChat.hash(otherEnrollment)).activate().run();
        byte[] otherCommit = foreignGroup.remove(1).commit();
        assertThrows(java.io.IOException.class, () -> member.apply(otherCommit, MlsChat.hash(otherCommit)));
        assertEquals("still in the original group", member.decrypt(operator.encrypt("still in the original group")));
    }

    @Test
    void joinsAppliesCommitsAndRejoinsAfterVolatileStateIsLost() throws Exception {
        var alice = new MlsChat();
        var bob = new MlsChat();
        var carol = new MlsChat();
        alice.create();

        var bobPackage = bob.keyPackage();
        var keyPackage = (MLSMessage) MLSInputStream.decode(bobPackage, MLSMessage.class);
        assertEquals(WireFormat.mls_key_package, keyPackage.wireFormat);
        assertEquals(0xf009, Short.toUnsignedInt(keyPackage.keyPackage.getSuite().getSuiteID()));
        assertThrows(Exception.class, () -> alice.add(bobPackage, "unverified"));
        var invite = alice.add(bobPackage, MlsChat.hash(bobPackage));
        assertThrows(Exception.class, () -> bob.join(invite.welcome(), "unverified"));
        invite.activate().run();
        bob.join(invite.welcome(), MlsChat.hash(invite.welcome()));
        byte[] first = alice.encrypt("one");
        assertEquals("one", bob.decrypt(first));
        assertThrows(Exception.class, () -> bob.decrypt(first));

        byte[] carolPackage = carol.keyPackage();
        var addCarol = alice.add(carolPackage, MlsChat.hash(carolPackage));
        addCarol.activate().run();
        bob.apply(addCarol.commit(), MlsChat.hash(addCarol.commit()));
        carol.join(addCarol.welcome(), MlsChat.hash(addCarol.welcome()));
        byte[] groupMessage = carol.encrypt("three");
        assertEquals("three", alice.decrypt(groupMessage));
        assertEquals("three", bob.decrypt(groupMessage));

        var removeBob = alice.remove(1);
        removeBob.activate().run();
        carol.apply(removeBob.commit(), MlsChat.hash(removeBob.commit()));
        assertThrows(Exception.class, () -> bob.apply(removeBob.commit(), MlsChat.hash(removeBob.commit())));
        assertFalse(bob.active());
        assertNull(bob.decrypt(alice.encrypt("remaining members")));
        assertEquals("remaining members", carol.decrypt(alice.encrypt("remaining members")));

        byte[] replacementPackage = bob.keyPackage();
        var rejoin = alice.add(replacementPackage, MlsChat.hash(replacementPackage));
        rejoin.activate().run();
        carol.apply(rejoin.commit(), MlsChat.hash(rejoin.commit()));
        bob.join(rejoin.welcome(), MlsChat.hash(rejoin.welcome()));
        assertEquals("restored by re-invite", bob.decrypt(alice.encrypt("restored by re-invite")));
    }

    @Test
    void selectsPostQuantumSuitesFromConfigAndRejectsClassicalSignatureSuites() throws Exception {
        var allowedSuiteIds = java.util.Set.of(
                MlsCipherSuite.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
                MlsCipherSuite.MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
                MlsCipherSuite.MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87);
        assertEquals(allowedSuiteIds.size(), MlsChat.Algorithm.values().length);

        var classicalSigHybridKem = MlsCipherSuite.BCMLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;
        var wrong = new MLSMessage(WireFormat.mls_welcome);
        wrong.welcome = new Welcome(classicalSigHybridKem,
                new byte[classicalSigHybridKem.getKDF().getHashLength()], java.util.List.of(), new byte[0]);
        byte[] wrongBytes = MLSOutputStream.encode(wrong);

        for (var algorithm : MlsChat.Algorithm.values()) {
            assertTrue(allowedSuiteIds.contains(algorithm.suiteId()));
            var config = new dev.krypt04mcg.config.Krypt04McgConfig();
            config.mlsAlgorithm = algorithm;

            var operator = new MlsChat(config);
            var member = new MlsChat(config);
            operator.create();

            byte[] kpBytes = member.keyPackage();
            var decoded = (MLSMessage) MLSInputStream.decode(kpBytes, MLSMessage.class);
            assertEquals(algorithm.suiteId(), decoded.keyPackage.getSuite().getSuiteID());

            // Rejects a Welcome whose KEM is hybrid PQ but whose signature is classical Ed25519.
            assertThrows(java.io.IOException.class, () -> member.join(wrongBytes, MlsChat.hash(wrongBytes)));

            var invite = operator.add(kpBytes, MlsChat.hash(kpBytes));
            invite.activate().run();
            member.join(invite.welcome(), MlsChat.hash(invite.welcome()));

            byte[] encrypted = operator.encrypt("x".repeat(ChatText.MAX_TEXT_BYTES));
            assertTrue(encrypted.length <= dev.krypt04mcg.chat.ChatTransport.MAX_MESSAGE_BYTES);
            assertEquals("x".repeat(ChatText.MAX_TEXT_BYTES), member.decrypt(encrypted));
        }

        // Verify 8-member Welcome fits MAX_CONTROL_BYTES even for ML-KEM-1024 + ML-DSA-87, and syncConfig resets mismatched groups.
        var config = new dev.krypt04mcg.config.Krypt04McgConfig();
        config.mlsAlgorithm = MlsChat.Algorithm.MLKEM1024_AES256GCM_SHA384_MLDSA87;
        var operator = new MlsChat(config);
        operator.create();
        var peers = new java.util.ArrayList<MlsChat>();
        for (int i = 1; i < 8; i++) {
            var peer = new MlsChat(config);
            byte[] kp = peer.keyPackage();
            var change = operator.add(kp, MlsChat.hash(kp));
            assertTrue(change.welcome().length <= MlsChat.MAX_CONTROL_BYTES);
            assertTrue(change.commit().length <= MlsChat.MAX_CONTROL_BYTES);
            change.activate().run();
            for (var existing : peers) existing.apply(change.commit(), MlsChat.hash(change.commit()));
            peer.join(change.welcome(), MlsChat.hash(change.welcome()));
            peers.add(peer);
        }
        assertEquals("eight members", peers.getLast().decrypt(operator.encrypt("eight members")));
        assertFalse(operator.syncConfig());
        config.mlsAlgorithm = MlsChat.Algorithm.MLKEM768_AES256GCM_SHA384_MLDSA65;
        assertThrows(IllegalStateException.class, () -> operator.encrypt("mismatch"));
        assertTrue(operator.syncConfig());
        assertFalse(operator.active());

        config.mlsAlgorithm = null;
        assertThrows(IllegalArgumentException.class, operator::create);
    }
}
