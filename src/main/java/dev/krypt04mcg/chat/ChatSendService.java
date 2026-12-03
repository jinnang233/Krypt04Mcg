package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.Krypt04McgApi;
import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;
import dev.krypt04mcg.util.SecureFiles;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Connects the existing chat UI and commands to the two built-in Providers. */
public final class ChatSendService {
    private static final int OPENPGP = 1;
    private static final int MLS = 2;
    public static final String GROUP = "mls";
    private final OpenPgp pgp;
    private final MlsChat mls;
    private final ChatTransport transport;
    private final ChatConversationStore history;
    private final Krypt04McgConfig config;
    private final Consumer<String> notice;
    private final BiConsumer<String, Path> mlsExportNotice;
    private final Path root;

    public ChatSendService(Path root, String owner, Krypt04McgConfig config, Supplier<?> connection,
                           Consumer<String> sendChat, Consumer<String> notice,
                           BiConsumer<String, Path> mlsExportNotice) throws IOException {
        this.root = root;
        this.config = config;
        this.notice = notice;
        this.mlsExportNotice = mlsExportNotice;
        pgp = new OpenPgp(root, owner, config);
        mls = new MlsChat(config);
        history = new ChatConversationStore(root, () -> config.enableConversationHistory);
        transport = new ChatTransport(connection, sendChat, config.transportKey(), this::receivePgp, this::receiveMls);
        Krypt04McgApi.initialize(transport.api());
    }

    public void applyConfig(Krypt04McgConfig updated) {
        updated.openPgpAlgorithm();
        updated.mlsAlgorithm();
        transport.setKey(updated.transportKey());
        if (mls.syncConfig()) {
            history.clearGroup();
        }
    }

    public ChatTransport transport() {
        return transport;
    }

    public ChatConversationStore history() {
        return history;
    }

    public List<String> contacts() throws IOException {
        return pgp.contacts();
    }

    public boolean hasGroup() {
        return mls.active();
    }

    public boolean send(String target, String text) {
        return run(() -> {
            if (target.equals("#" + GROUP)) {
                if (!transport.readyForGroupSend()) {
                    throw new IllegalStateException("Connect and wait for the chat send queue to finish");
                }
                transport.api().send(MLS, mls.encrypt(text));
                history.outgoingGroup(GROUP, text);
            } else {
                transport.api().send(OPENPGP, pgp.encrypt(target, text));
                history.outgoing(target, text);
            }
            notice.accept("Queued for " + target + (config.showSentPlaintext ? ": " + text : ""));
        }) == 1;
    }

    public int exportKey() {
        return run(() -> notice.accept(pgp.exportKey() + "  " + root.resolve("public.asc")));
    }

    public int importContact(String player, String fingerprint) {
        return run(() -> {
            pgp.importContact(player, fingerprint);
            notice.accept("Saved verified OpenPGP certificate for " + player);
        });
    }

    public int createGroup() {
        return run(() -> {
            mls.create();
            notice.accept(mls.status());
        });
    }

    public int exportKeyPackage() {
        return run(() -> writeMlsFile("keypackage.mls", mls.keyPackage()));
    }

    public int addMember(String hash) {
        return run(() -> saveChange(mls.add(readMlsFile("keypackage.mls"), hash)));
    }

    public int removeMember(int leaf) {
        return run(() -> saveChange(mls.remove(leaf)));
    }

    public int joinGroup(String hash) {
        return run(() -> {
            mls.join(readMlsFile("welcome.mls"), hash);
            notice.accept(mls.status());
        });
    }

    public int applyCommit(String hash) {
        return run(() -> {
            transport.clear();
            mls.apply(readMlsFile("commit.mls"), hash);
            notice.accept(mls.status());
        });
    }

    public int showGroup() {
        return run(() -> notice.accept(mls.status()));
    }

    public int leaveGroup() {
        disconnect();
        notice.accept("Cleared local MLS state");
        return 1;
    }

    public void disconnect() {
        transport.clear();
        mls.clear();
        history.clearGroup();
    }

    private void receivePgp(String sender, byte[] packet) throws Exception {
        String text = pgp.decrypt(sender, packet);
        if (text == null) return;
        history.incoming(sender, text);
        notice.accept("OpenPGP • " + sender + ": " + text);
    }

    private void receiveMls(String sender, byte[] packet) throws Exception {
        String text = mls.decrypt(packet);
        if (text == null) return;
        history.incomingGroup(GROUP, text);
        notice.accept("MLS group: " + text);
    }

    private void saveChange(MlsChat.Change change) throws Exception {
        writeMlsFile("commit.mls", change.commit());
        if (change.welcome() != null) writeMlsFile("welcome.mls", change.welcome());
        transport.clear();
        change.activate().run();
        notice.accept(mls.status());
    }

    private void writeMlsFile(String name, byte[] bytes) throws Exception {
        Path path = root.resolve(name);
        SecureFiles.atomicWrite(path, bytes);
        mlsExportNotice.accept(MlsChat.hash(bytes), path);
    }

    private byte[] readMlsFile(String name) throws IOException {
        Path path = root.resolve(name);
        SecureFiles.rejectLinks(path);
        try (var input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            return input.readNBytes(MlsChat.MAX_CONTROL_BYTES + 1);
        }
    }

    private int run(Action action) {
        try {
            action.run();
            return 1;
        } catch (Exception error) {
            notice.accept("Krypt04Mcg: " + error.getMessage());
            return 0;
        }
    }

    @FunctionalInterface
    private interface Action {
        void run() throws Exception;
    }
}
