package dev.krypt04mcg.crypto;

import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;
import org.bouncycastle.bcpg.AEADAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.api.MessageEncryptionMechanism;
import org.bouncycastle.openpgp.api.OpenPGPEncryptionNegotiator;
import org.bouncycastle.openpgp.api.OpenPGPMessageGenerator;
import org.bouncycastle.openpgp.api.jcajce.JcaOpenPGPApi;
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
    void enforcesTheWireProfileForMessagesFromTheJcaBackend() throws Exception {
        var bob = new OpenPgp(root, "Bob");
        bob.exportKey();
        var jca = new JcaOpenPGPApi(new BouncyCastleProvider());
        var bobCert = jca.readKeyOrCertificate().parseCertificate(Files.readAllBytes(root.resolve("public.asc")));
        var alice = jca.generateKey(6).mlDsa65Ed25519MlKem768X25519Key("Alice").build();
        Files.writeString(root.resolve("contact.asc"), alice.toCertificate().toAsciiArmoredString());
        bob.importContact("Alice", java.util.HexFormat.of().formatHex(alice.getFingerprint()));
        byte[] fromMod = bob.encrypt("Alice", "from the mod");
        var received = jca.decryptAndOrVerifyMessage().addDecryptionKey(alice).addVerificationCertificate(bobCert)
                .setExceptionCallback(error -> { throw new AssertionError(error); })
                .process(new java.io.ByteArrayInputStream(fromMod));
        byte[] plaintext = received.readAllBytes();
        received.close();
        var result = received.getResult();
        assertEquals("from the mod", new String(plaintext, java.nio.charset.StandardCharsets.UTF_8));
        assertEquals(MessageEncryptionMechanism.aead(SymmetricKeyAlgorithmTags.AES_256, AEADAlgorithmTags.OCB),
                result.getEncryptionMethod());
        assertEquals(PublicKeyAlgorithmTags.MLKEM768_X25519, result.getDecryptionKey().getAlgorithm());
        var signature = result.getSignatures().getFirst();
        assertTrue(signature.isValidAt(new java.util.Date()));
        assertEquals(PublicKeyAlgorithmTags.MLDSA65_Ed25519, signature.getIssuer().getAlgorithm());

        var classical = jca.generateKey(6).classicKey("Additional recipient").build().toCertificate();

        for (boolean mixed : new boolean[]{false, true}) {
            for (int cipher : new int[]{SymmetricKeyAlgorithmTags.AES_256, SymmetricKeyAlgorithmTags.AES_128}) {
                var generator = jca.signAndOrEncryptMessage().setArmored(false)
                        .setPublicKeyBasedEncryptionNegotiator(new OpenPGPEncryptionNegotiator() {
                            @Override
                            public MessageEncryptionMechanism negotiateEncryption(OpenPGPMessageGenerator configuration) {
                                return MessageEncryptionMechanism.aead(cipher, AEADAlgorithmTags.OCB);
                            }
                        })
                        .addEncryptionCertificate(bobCert)
                        .addSigningKey(alice, SignatureParameters.Callback.Util.modifyHashedSubpackets(packets -> {
                            packets.addIntendedRecipientFingerprint(false, bobCert.getPGPPublicKeyRing().getPublicKey());
                            return packets;
                        }));
                if (mixed) generator.addEncryptionCertificate(classical);
                var output = new ByteArrayOutputStream();
                try (var stream = generator.open(output)) {
                    stream.write("from JCA".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                }
                String expected = !mixed && cipher == SymmetricKeyAlgorithmTags.AES_256 ? "from JCA" : null;
                assertEquals(expected, bob.decrypt("Alice", output.toByteArray()));
            }
        }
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

    @Test
    void selectsPostQuantumHybridAlgorithmsFromConfigAndIsolatesProfiles() throws Exception {
        var allowedSignatures = java.util.Set.of(
                PublicKeyAlgorithmTags.MLDSA65_Ed25519,
                PublicKeyAlgorithmTags.MLDSA87_Ed448,
                PublicKeyAlgorithmTags.SLHDSA_SHAKE_128s);
        var allowedKems = java.util.Set.of(
                PublicKeyAlgorithmTags.MLKEM768_X25519,
                PublicKeyAlgorithmTags.MLKEM1024_X448);

        for (var algorithm : OpenPgp.Algorithm.values()) {
            assertTrue(allowedSignatures.contains(algorithm.signingTag()));
            assertTrue(allowedKems.contains(algorithm.encryptionTag()));

            var config = new dev.krypt04mcg.config.Krypt04McgConfig();
            config.openPgpAlgorithm = algorithm;
            Path pairRoot = root.resolve(algorithm.name().toLowerCase(java.util.Locale.ROOT));
            var alice = new OpenPgp(pairRoot.resolve("alice"), "Alice", config);
            var bob = new OpenPgp(pairRoot.resolve("bob"), "Bob", config);
            String aliceFp = alice.exportKey();
            String bobFp = bob.exportKey();
            Files.copy(pairRoot.resolve("alice/public.asc"), pairRoot.resolve("bob/contact.asc"));
            Files.copy(pairRoot.resolve("bob/public.asc"), pairRoot.resolve("alice/contact.asc"));
            alice.importContact("Bob", bobFp);
            bob.importContact("Alice", aliceFp);

            var api = new BcOpenPGPApi();
            var cert = api.readKeyOrCertificate().parseCertificate(Files.readAllBytes(pairRoot.resolve("alice/public.asc")));
            assertEquals(algorithm.signingTag(), cert.getPrimaryKey().getAlgorithm());
            assertEquals(algorithm.encryptionTag(), cert.getEncryptionKeys().getFirst().getAlgorithm());

            String text = "hello post-quantum chat (" + algorithm.name() + ") " + "x".repeat(256);
            byte[] packet = alice.encrypt("Bob", text);
            assertTrue(packet.length <= dev.krypt04mcg.chat.ChatTransport.MAX_MESSAGE_BYTES);
            assertEquals(text, bob.decrypt("Alice", packet));
        }

        // Switching algorithm in config uses a separate key without overwriting secret-pq.asc or accepting mismatched peers.
        var switchConfig = new dev.krypt04mcg.config.Krypt04McgConfig();
        Path sharedAccount = root.resolve("switched");
        var switched = new OpenPgp(sharedAccount, "Alice", switchConfig);
        String defaultFp = switched.exportKey();
        switchConfig.openPgpAlgorithm = OpenPgp.Algorithm.MLDSA87_ED448_MLKEM1024_X448;
        String level5Fp = switched.exportKey();
        assertNotEquals(defaultFp, level5Fp);
        Files.copy(sharedAccount.resolve("public.asc"), sharedAccount.resolve("contact.asc"));
        switchConfig.openPgpAlgorithm = OpenPgp.Algorithm.DEFAULT;
        assertEquals(defaultFp, switched.exportKey());
        assertThrows(java.io.IOException.class, () -> switched.importContact("Peer", level5Fp));

        switchConfig.openPgpAlgorithm = null;
        assertThrows(IllegalArgumentException.class, switched::exportKey);
    }

    @Test
    void toleratesClockSkewPersistsReplayCacheAndAvoidsKeyExpiration() throws Exception {
        Instant base = Instant.now();
        var alice = new OpenPgp(root.resolve("alice"), "Alice", Clock.fixed(base.minusSeconds(120), ZoneOffset.UTC));
        var bobSetup = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(base.minusSeconds(120), ZoneOffset.UTC));
        String aliceFp = alice.exportKey();
        String bobFp = bobSetup.exportKey();
        Files.copy(root.resolve("alice/public.asc"), root.resolve("bob/contact.asc"));
        Files.copy(root.resolve("bob/public.asc"), root.resolve("alice/contact.asc"));
        alice.importContact("Bob", bobFp);
        bobSetup.importContact("Alice", aliceFp);

        var bobBehind = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(base.minusSeconds(30), ZoneOffset.UTC));
        byte[] message = alice.encrypt("Bob", "skewed clock ok");
        assertEquals("skewed clock ok", bobBehind.decrypt("Alice", message));

        // Replay is rejected even after restarting OpenPgp and near the end of the 5m + skew window.
        var bobRestarted = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(base.minusSeconds(10), ZoneOffset.UTC));
        assertNull(bobRestarted.decrypt("Alice", message));
        var bobNearExpiry = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(base.plusSeconds(290), ZoneOffset.UTC));
        assertNull(bobNearExpiry.decrypt("Alice", message));

        // Beyond 60s future skew is rejected.
        var bobTooFarBehind = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(base.minusSeconds(65), ZoneOffset.UTC));
        assertNull(bobTooFarBehind.decrypt("Alice", alice.encrypt("Bob", "too far in future")));

        // Generated certificates do not expire after 5 years.
        var api = new BcOpenPGPApi();
        var aliceCert = api.readKeyOrCertificate().parseCertificate(Files.readAllBytes(root.resolve("alice/public.asc")));
        assertNull(aliceCert.getExpirationTime());
        Instant tenYearsLater = base.plus(java.time.Duration.ofDays(3650));
        var aliceFuture = new OpenPgp(root.resolve("alice"), "Alice", Clock.fixed(tenYearsLater, ZoneOffset.UTC));
        var bobFuture = new OpenPgp(root.resolve("bob"), "Bob", Clock.fixed(tenYearsLater, ZoneOffset.UTC));
        assertEquals(aliceFp, aliceFuture.exportKey());
        assertEquals(bobFp, bobFuture.exportKey());
    }

    @Test
    void enforcesPerAlgorithmTextLimitsAndRejectsUnsafeText() throws Exception {
        for (var algorithm : OpenPgp.Algorithm.values()) {
            Path pairRoot = root.resolve("limits-" + algorithm.name().toLowerCase(java.util.Locale.ROOT));
            var alice = new OpenPgp(pairRoot.resolve("alice"), "Alice", algorithm);
            var bob = new OpenPgp(pairRoot.resolve("bob"), "Bob", algorithm);
            String aliceFp = alice.exportKey();
            String bobFp = bob.exportKey();
            Files.copy(pairRoot.resolve("alice/public.asc"), pairRoot.resolve("bob/contact.asc"));
            Files.copy(pairRoot.resolve("bob/public.asc"), pairRoot.resolve("alice/contact.asc"));
            alice.importContact("Bob", bobFp);
            bob.importContact("Alice", aliceFp);

            String maxText = "a".repeat(algorithm.maxTextBytes());
            byte[] packet = alice.encrypt("Bob", maxText);
            assertTrue(packet.length <= dev.krypt04mcg.chat.ChatTransport.MAX_MESSAGE_BYTES,
                    algorithm + " packet length " + packet.length + " exceeded transport limit");
            assertEquals(maxText, bob.decrypt("Alice", packet));
            assertThrows(IllegalArgumentException.class, () -> alice.encrypt("Bob", maxText + "a"));
        }

        assertThrows(IllegalArgumentException.class, () -> OpenPgp.textBytes("color \u00A7ccode"));
        assertThrows(IllegalArgumentException.class, () -> OpenPgp.textBytes("bidi \u202Eoverride"));
        assertThrows(IllegalArgumentException.class, () -> OpenPgp.textBytes("isolate \u2066text"));
        assertThrows(IllegalArgumentException.class, () -> OpenPgp.textBytes("lone \uD800surrogate"));
    }

    @Test
    void isolatesContactsPerAlgorithmProfile() throws Exception {
        var aliceConfig = new dev.krypt04mcg.config.Krypt04McgConfig();
        var bobConfig = new dev.krypt04mcg.config.Krypt04McgConfig();
        var alice = new OpenPgp(root.resolve("iso-alice"), "Alice", aliceConfig);
        var bob = new OpenPgp(root.resolve("iso-bob"), "Bob", bobConfig);

        // Exchange keys under DEFAULT.
        String aliceDefaultFp = alice.exportKey();
        String bobDefaultFp = bob.exportKey();
        Files.copy(root.resolve("iso-alice/public.asc"), root.resolve("iso-bob/contact.asc"));
        Files.copy(root.resolve("iso-bob/public.asc"), root.resolve("iso-alice/contact.asc"));
        alice.importContact("Bob", bobDefaultFp);
        bob.importContact("Alice", aliceDefaultFp);
        assertEquals(java.util.List.of("bob"), alice.contacts());

        // Switch to another profile: contacts list is isolated and importing does not overwrite DEFAULT.
        aliceConfig.openPgpAlgorithm = OpenPgp.Algorithm.MLDSA87_ED448_MLKEM1024_X448;
        bobConfig.openPgpAlgorithm = OpenPgp.Algorithm.MLDSA87_ED448_MLKEM1024_X448;
        assertTrue(alice.contacts().isEmpty());
        String aliceL5Fp = alice.exportKey();
        String bobL5Fp = bob.exportKey();
        Files.copy(root.resolve("iso-alice/public.asc"), root.resolve("iso-bob/contact.asc"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.copy(root.resolve("iso-bob/public.asc"), root.resolve("iso-alice/contact.asc"),
                java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        alice.importContact("Bob", bobL5Fp);
        bob.importContact("Alice", aliceL5Fp);
        assertEquals("level 5", bob.decrypt("Alice", alice.encrypt("Bob", "level 5")));

        // Switch back to DEFAULT: original contact still works without re-importing.
        aliceConfig.openPgpAlgorithm = OpenPgp.Algorithm.DEFAULT;
        bobConfig.openPgpAlgorithm = OpenPgp.Algorithm.DEFAULT;
        assertEquals(java.util.List.of("bob"), alice.contacts());
        assertEquals("back to default", bob.decrypt("Alice", alice.encrypt("Bob", "back to default")));
    }
}
