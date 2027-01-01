package dev.krypt04mcg.chat;

import dev.krypt04mcg.chat.ChatSendService.Refused;
import dev.krypt04mcg.crypto.OpenPgp;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class KeySharesTest {
    @TempDir Path root;
    private final Object connection = new Object();
    private final AtomicLong clock = new AtomicLong();

    @Test
    void contactRemainsUntrustedUntilTheFullFingerprintIsConfirmed() throws Exception {
        var notices = new ArrayList<List<Object>>();
        var alice = new OpenPgp(root.resolve("alice"), "Alice");
        var bob = new OpenPgp(root.resolve("bob"), "Bob");
        var receiver = new KeyShares("Bob", bob, () -> connection, (key, args) -> {
            if (key.equals("key_share_offer")) notices.add(List.of(args));
        }, clock::get);

        share(alice, receiver);
        String fingerprint = alice.sharedFingerprint(alice.publicCertificate());
        assertEquals(List.of(List.of("Alice", fingerprint)), notices);
        assertFalse(bob.hasContact("Alice"));
        assertFalse(Files.exists(root.resolve("bob/contact.asc")));
        assertEquals("key_share_mismatch", assertThrows(Refused.class,
                () -> receiver.accept("Alice", fingerprint.substring(0, 16), false)).getMessage());
        assertFalse(bob.hasContact("Alice"));

        receiver.accept("alice", fingerprint, false);
        assertTrue(bob.hasContact("Alice"));
        Path pin = root.resolve("bob/contacts/pinned/alice.asc");
        byte[] original = Files.readAllBytes(pin);

        clock.addAndGet(Duration.ofSeconds(1).toNanos());
        var replacement = new OpenPgp(root.resolve("alice-new"), "Alice");
        share(replacement, receiver);
        String newFingerprint = replacement.sharedFingerprint(replacement.publicCertificate());
        assertNotEquals(fingerprint, newFingerprint);
        assertEquals("key_share_pinned", assertThrows(Refused.class,
                () -> receiver.accept("Alice", newFingerprint, false)).getMessage());
        assertArrayEquals(original, Files.readAllBytes(pin));
        receiver.accept("Alice", newFingerprint, true);
        assertFalse(java.util.Arrays.equals(original, Files.readAllBytes(pin)));
    }

    @Test
    void expiredAndClearedOffersCannotBeImported() throws Exception {
        var alice = new OpenPgp(root.resolve("alice"), "Alice");
        var bob = new OpenPgp(root.resolve("bob"), "Bob");
        var receiver = new KeyShares("Bob", bob, () -> connection, (key, args) -> {}, clock::get);
        var sender = new KeyShares("Alice", alice, () -> connection, (key, args) -> {}, clock::get);
        assertEquals("key_share_unavailable", assertThrows(Refused.class, () -> sender.share("Bob")).getMessage());
        assertEquals("key_share_target", assertThrows(Refused.class, () -> sender.share("*")).getMessage());

        share(alice, receiver);
        String fingerprint = alice.sharedFingerprint(alice.publicCertificate());
        clock.addAndGet(Duration.ofMinutes(2).toNanos());
        assertEquals("key_share_missing", assertThrows(Refused.class,
                () -> receiver.accept("Alice", fingerprint, true)).getMessage());

        share(alice, receiver);
        receiver.clear();
        assertEquals("key_share_missing", assertThrows(Refused.class,
                () -> receiver.accept("Alice", fingerprint, true)).getMessage());
        assertFalse(bob.hasContact("Alice"));
    }

    private void share(OpenPgp alice, KeyShares receiver) throws Exception {
        var sender = new KeyShares("Alice", alice, () -> connection, (key, args) -> {}, clock::get);
        sender.setRelay(() -> true, (target, fragment) -> {
            assertEquals("Bob", target);
            assertTrue(fragment.length() <= 12100);
            receiver.receive("Alice", fragment);
        });
        sender.share("Bob");
    }
}
