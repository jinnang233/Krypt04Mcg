package dev.krypt04mcg.crypto;

import dev.krypt04mcg.crypto.OpenPgp.Algorithm;
import dev.krypt04mcg.util.SecureFiles;
import dev.krypt04mcg.util.SensitiveFileStore;
import org.bouncycastle.bcpg.BCPGInputStream;
import org.bouncycastle.bcpg.PacketTags;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPKey;
import org.bouncycastle.openpgp.api.bc.BcOpenPGPApi;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;

/** Owns local OpenPGP keys and the certificates pinned to Minecraft contacts. */
final class OpenPgpKeys {
    private final Path root;
    private final Path contacts;
    private final SensitiveFileStore sensitive;
    private final String owner;
    private final BcOpenPGPApi pgp;
    private final Clock clock;
    private OpenPGPKey local;
    private Algorithm localAlgorithm;

    OpenPgpKeys(Path root, String owner, BcOpenPGPApi pgp, Clock clock) throws IOException {
        this.root = root;
        this.owner = owner;
        this.pgp = pgp;
        this.clock = clock;
        contacts = root.resolve("contacts");
        SecureFiles.createPrivateDirectories(root);
        SecureFiles.createPrivateDirectories(contacts);
        sensitive = new SensitiveFileStore(root);
    }

    String exportKey(Algorithm current) throws Exception {
        var certificate = localKey(true, current).toCertificate();
        SecureFiles.atomicWrite(root.resolve("public.asc"),
                certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII));
        return fingerprint(certificate);
    }

    byte[] publicCertificate(Algorithm current) throws Exception {
        return localKey(true, current).toCertificate().getEncoded();
    }

    String sharedFingerprint(byte[] bytes, Algorithm current) throws Exception {
        return fingerprint(readSharedCertificate(bytes, current));
    }

    boolean importSharedContact(String player, String expectedFingerprint, byte[] bytes,
                                Algorithm current, boolean replace) throws Exception {
        return pinContact(player, expectedFingerprint, readSharedCertificate(bytes, current), current, replace);
    }

    void importContact(String player, String expectedFingerprint, Algorithm current) throws Exception {
        var certificate = readCertificate(root.resolve("contact.asc"), current);
        pinContact(player, expectedFingerprint, certificate, current, true);
    }

    private boolean pinContact(String player, String expectedFingerprint, OpenPGPCertificate certificate,
                               Algorithm current, boolean replace) throws Exception {
        if (!fingerprint(certificate).equalsIgnoreCase(expectedFingerprint)) {
            throw new IOException("OpenPGP certificate fingerprint does not match");
        }
        Path target = contactPath(player, current);
        byte[] armored = certificate.toAsciiArmoredString().getBytes(StandardCharsets.US_ASCII);
        if (armored.length > OpenPgp.MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
        Path lockFile = contacts.resolve(".import.lock");
        // Keep the existence check and write together across clients sharing the account directory.
        synchronized (OpenPgpKeys.class) {
            SecureFiles.rejectLinks(lockFile);
            try (var channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                    LinkOption.NOFOLLOW_LINKS);
                 var lock = channel.lock()) {
                if (!replace && !Files.notExists(target, LinkOption.NOFOLLOW_LINKS)) return false;
                SecureFiles.atomicWrite(target, armored);
                return true;
            }
        }
    }

    boolean hasContact(String player, Algorithm current) {
        return Files.isRegularFile(contactPath(player, current), LinkOption.NOFOLLOW_LINKS);
    }

    List<String> contacts(Algorithm current) throws IOException {
        Path dir = contactsDir(current);
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) return List.of();
        try (var files = Files.list(dir)) {
            return files.map(path -> path.getFileName().toString())
                    .filter(name -> name.matches("[a-z0-9_]{1,16}\\.asc"))
                    .map(name -> name.substring(0, name.length() - 4)).toList();
        }
    }

    OpenPGPCertificate readContact(String player, Algorithm current) throws Exception {
        return readCertificate(contactPath(player, current), current);
    }

    OpenPGPKey localKey(boolean create, Algorithm current) throws Exception {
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
            return parseCertificate(input.readNBytes(OpenPgp.MAX_CERTIFICATE_BYTES + 1), current);
        }
    }

    private OpenPGPCertificate readSharedCertificate(byte[] bytes, Algorithm current) throws Exception {
        var packets = BCPGInputStream.wrap(new ByteArrayInputStream(bytes));
        if (packets.nextPacketTag() != PacketTags.PUBLIC_KEY) {
            throw new IOException("Expected a binary OpenPGP public certificate");
        }
        return parseCertificate(bytes, current);
    }

    private OpenPGPCertificate parseCertificate(byte[] bytes, Algorithm current) throws Exception {
        if (bytes.length > OpenPgp.MAX_CERTIFICATE_BYTES) throw new IOException("OpenPGP certificate is too large");
        var certificate = pgp.readKeyOrCertificate().parseCertificate(bytes);
        requireHybrid(certificate, current, keyValidityTime());
        return certificate;
    }

    Date keyValidityTime() {
        return Date.from(clock.instant().plus(OpenPgp.CLOCK_SKEW));
    }

    private static void requireHybrid(OpenPGPCertificate certificate, Algorithm current, Date now) throws IOException {
        var primary = certificate.getPrimaryKey();
        if (primary.getVersion() != 6 || primary.getAlgorithm() != current.signingTag()
                || certificate.getSigningKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.signingTag())
                || certificate.getEncryptionKeys(now).stream().noneMatch(key -> key.getVersion() == 6 && key.getAlgorithm() == current.encryptionTag())) {
            throw new IOException("Expected a v6 RFC 9980 hybrid certificate (" + current + ")");
        }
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
}
