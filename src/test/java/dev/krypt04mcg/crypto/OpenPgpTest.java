package dev.krypt04mcg.crypto;

import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.api.SignatureParameters;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.junit.jupiter.api.Assertions.*;

class OpenPgpTest {
    @TempDir Path root;

    @Test
    void rejectsClassicalContactsAndKeepsPriorLocalSecret() throws Exception {
        var account = root.resolve("account");
        var local = new OpenPgp(account, "Alice");
        var api = new BcOpenPGPApi();
        var oldKey = api.generateKey(4).classicKey("Bob").build();
        var oldArmor = oldKey.toAsciiArmoredString();
        new SensitiveFileStore(account).writeDurableString(account.resolve("secret.asc"), oldArmor);
        Files.writeString(account.resolve("contact.asc"), oldKey.toCertificate().toAsciiArmoredString());
        String fingerprint = java.util.HexFormat.of().formatHex(oldKey.getFingerprint());
        assertThrows(java.io.IOException.class, () -> local.importContact("Bob", fingerprint));
        assertNotEquals(fingerprint, local.exportKey().toLowerCase(java.util.Locale.ROOT));
        assertEquals(oldArmor, new SensitiveFileStore(account).readString(account.resolve("secret.asc")));
    }

    @Test
    void authenticatesPinnedSenderAndIntendedRecipientBeforeDisplaying() throws Exception {
        var alice = new OpenPgp(root.resolve("alice"), "Alice");
        var bob = new OpenPgp(root.resolve("bob"), "Bob");
        var aliceFingerprint = alice.exportKey();
        var bobFingerprint = bob.exportKey();
        Files.copy(root.resolve("alice/public.asc"), root.resolve("bob/contact.asc"));
        Files.copy(root.resolve("bob/public.asc"), root.resolve("alice/contact.asc"));
        assertThrows(Exception.class, () -> bob.importContact("Alice", bobFingerprint));
        assertThrows(IllegalArgumentException.class, () -> bob.importContact("../escape", aliceFingerprint));
        alice.importContact("Bob", bobFingerprint);
        bob.importContact("Alice", aliceFingerprint);
        var message = alice.encrypt("Bob", "你好, Bob");
        assertNull(bob.decrypt("Mallory", message));
        assertEquals("你好, Bob", bob.decrypt("Alice", message));
        assertNull(bob.decrypt("Alice", message));

        var expired = new OpenPgp(root.resolve("bob"), "Bob",
                Clock.fixed(Instant.now().plusSeconds(600), ZoneOffset.UTC));
        assertNull(expired.decrypt("Alice", message));
        var restarted = new OpenPgp(root.resolve("bob"), "Bob");
        assertEquals("new message", restarted.decrypt("Alice", alice.encrypt("Bob", "new message")));

        var api = new BcOpenPGPApi();
        var bobCert = api.readKeyOrCertificate().parseCertificate(Files.readAllBytes(root.resolve("bob/public.asc")));
        assertEquals(6, bobCert.getPrimaryKey().getVersion());
        assertEquals(PublicKeyAlgorithmTags.MLDSA65_Ed25519, bobCert.getPrimaryKey().getAlgorithm());
        assertEquals(PublicKeyAlgorithmTags.MLKEM768_X25519, bobCert.getEncryptionKeys().getFirst().getAlgorithm());
        var output = new ByteArrayOutputStream();
        try (var pgp = api.signAndOrEncryptMessage().addEncryptionCertificate(bobCert).open(output)) {
            pgp.write("unsigned".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        assertNull(bob.decrypt("Alice", output.toByteArray()));

        var aliceSecret = api.readKeyOrCertificate().parseKey(
                new SensitiveFileStore(root.resolve("alice")).readString(root.resolve("alice/secret-pq.asc")));
        output.reset();
        try (var stream = api.signAndOrEncryptMessage().addEncryptionCertificate(bobCert)
                .addSigningKey(aliceSecret, SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                    packets.addIntendedRecipientFingerprint(false, aliceSecret.getPGPSecretKeyRing().getPublicKey());
                    return packets;
                })).open(output)) {
            stream.write("incorrect intended recipient".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        assertNull(bob.decrypt("Alice", output.toByteArray()));
        assertThrows(IllegalArgumentException.class, () -> alice.encrypt("Bob", "first line\nsecond line"));

        var tampered = alice.encrypt("Bob", "bad integrity");
        tampered[tampered.length - 3] ^= 1;
        try {
            assertNull(bob.decrypt("Alice", tampered));
        } catch (java.io.IOException | org.bouncycastle.openpgp.PGPException rejected) {
            // Integrity failures can surface while reading or finalizing the library stream.
        }
    }
}
