package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.Krypt04McgApi;
import dev.krypt04mcg.config.Krypt04McgConfig;
import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;
import dev.krypt04mcg.util.SecureFiles;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Connects the existing chat UI and commands to the two built-in Providers. */
public final class ChatSendService {
    private static final Logger LOGGER = LoggerFactory.getLogger(ChatSendService.class);
    private static final int OPENPGP = 1;
    public static final String GROUP = "mls";
    private final OpenPgp pgp;
    private final MlsChat mls;
    private final MlsInvites invites;
    private final KeyShares keyShares;
    private final ChatTransport transport;
    private final ChatConversationStore history;
    private final Krypt04McgConfig config;
    private final Notice notice;
    private final BiConsumer<String, Path> exportNotice;
    private final Path root;
    private final String owner;

    public ChatSendService(Path root, String owner, Krypt04McgConfig config, Supplier<?> connection,
                           Consumer<String> sendChat, Notice notice,
                           BiConsumer<String, Path> exportNotice) throws IOException {
        this.root = root;
        this.owner = owner;
        this.config = config;
        this.notice = notice;
        this.exportNotice = exportNotice;
        pgp = new OpenPgp(root, owner, config);
        keyShares = new KeyShares(owner, pgp, connection, notice, System::nanoTime);
        mls = new MlsChat(config);
        history = new ChatConversationStore(root, () -> config.enableConversationHistory);
        transport = new ChatTransport(connection, sendChat, config.transportKey(), this::receivePgp, this::receiveMls);
        invites = new MlsInvites(owner, mls, pgp, transport, notice);
        transport.setControlReceiver((sender, packet) -> run(() -> invites.receive(sender, packet)));
        Krypt04McgApi.initialize(transport.api());
    }

    /** Refreshes the transport and MLS state after the live settings are updated. */
    public void applyConfig(byte[] transportKey) {
        transport.setKey(transportKey);
        keyShares.clear();
        if (mls.syncConfig()) {
            invites.clear();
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
        boolean group = target.equals("#" + GROUP);
        if (group) {
            if (!mls.active()) {
                notice.show("group_inactive");
                return false;
            }
            if (!transport.readyForGroupSend()) {
                notice.show("group_wait");
                return false;
            }
        }
        return run(() -> {
            if (group) {
                invites.sendMessage(text);
                history.outgoingGroup(GROUP, text);
            } else {
                transport.sendDirect(OPENPGP, target, pgp.encrypt(target, text));
                history.outgoing(target, text);
            }
            notice.show("queued", target, config.showSentPlaintext ? " · " + text : "");
        }) == 1;
    }

    public int exportKey() {
        return run(() -> exportNotice.accept(pgp.exportKey(), root.resolve("public.asc")));
    }

    public int importContact(String player, String fingerprint) {
        return run(() -> {
            pgp.importContact(player, fingerprint);
            notice.show("key_verified", player);
        });
    }

    public int shareKey(String player) {
        return run(() -> keyShares.share(player));
    }

    public int acceptSharedKey(String player, String fingerprint, boolean replace) {
        return run(() -> keyShares.accept(player, fingerprint, replace));
    }

    public void setPublicKeyRelay(BooleanSupplier available, BiConsumer<String, String> sendFragment) {
        keyShares.setRelay(available, sendFragment);
    }

    public void receivePublicKeyFragment(String sender, String line) {
        keyShares.receive(sender, line);
    }

    public void tick() {
        keyShares.expire();
        transport.tick();
    }

    public int createGroup() {
        return run(() -> {
            mls.create(owner);
            invites.clear();
            showGroupStatus();
        });
    }

    public int inviteMember(String player) {
        return run(() -> invites.invite(player));
    }

    public int acceptInvite(String player) {
        return run(() -> invites.accept(player));
    }

    private int manualMls(Action action) {
        if (invites.managed()) {
            notice.show("group_managed");
            return 0;
        }
        return run(action);
    }

    public int exportKeyPackage() {
        return manualMls(() -> writeMlsFile("keypackage.mls", mls.keyPackage()));
    }

    public int addMember(String hash) {
        return manualMls(() -> saveChange(mls.add(readMlsFile("keypackage.mls"), hash)));
    }

    public int removeMember(int leaf) {
        if (!mls.active()) {
            notice.show("group_inactive");
            return 0;
        }
        if (!mls.canRemove(leaf)) {
            notice.show("remove_target", leaf);
            return 0;
        }
        if (invites.managed()) return run(() -> invites.remove(leaf));
        return run(() -> saveChange(mls.remove(leaf)));
    }

    public int joinGroup(String hash) {
        return manualMls(() -> {
            mls.join(readMlsFile("welcome.mls"), hash);
            showGroupStatus();
        });
    }

    public int applyCommit(String hash) {
        return manualMls(() -> {
            transport.clear();
            mls.apply(readMlsFile("commit.mls"), hash);
            showGroupStatus();
        });
    }

    public int showGroup() {
        if (!mls.active()) {
            notice.show("group_inactive");
            return 1;
        }
        return run(this::showGroupStatus);
    }

    public int leaveGroup() {
        clearChatState();
        notice.show("group_left");
        return 1;
    }

    public void disconnect() {
        keyShares.clear();
        clearChatState();
    }

    private void clearChatState() {
        transport.clear();
        mls.clear();
        invites.clear();
        history.clearGroup();
    }

    private void receivePgp(String sender, byte[] packet) throws Exception {
        String text = pgp.decrypt(sender, packet);
        if (text == null) return;
        history.incoming(sender, text);
        notice.show("direct_message", sender, text);
    }

    private void receiveMls(String sender, byte[] packet) throws Exception {
        var received = mls.decryptMessage(packet);
        if (received == null) return;
        String author = invites.managed() ? received.credentialName() : null;
        if (author == null) author = "#" + received.senderLeaf();
        history.incomingGroup(GROUP, author, received.text());
        notice.show("group_message", author, received.text());
    }

    private void showGroupStatus() {
        var status = mls.status();
        notice.show("group_status", status.epoch(), status.leaves(), status.localLeaf());
    }

    private void saveChange(MlsChat.Change change) throws Exception {
        writeMlsFile("commit.mls", change.commit());
        if (change.welcome() != null) writeMlsFile("welcome.mls", change.welcome());
        transport.clear();
        change.activate().run();
        showGroupStatus();
    }

    private void writeMlsFile(String name, byte[] bytes) throws Exception {
        Path path = root.resolve(name);
        SecureFiles.atomicWrite(path, bytes);
        exportNotice.accept(MlsChat.hash(bytes), path);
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
        } catch (Refused refused) {
            notice.show(refused.key, refused.arguments);
            return 0;
        } catch (Exception error) {
            LOGGER.warn("Encrypted chat operation failed", error);
            notice.show("failed");
            return 0;
        }
    }

    static final class Refused extends Exception {
        private final String key;
        private final Object[] arguments;

        Refused(String key, Object... arguments) {
            super(key);
            this.key = key;
            this.arguments = arguments;
        }
    }

    @FunctionalInterface
    public interface Notice {
        void show(String key, Object... arguments);
    }

    @FunctionalInterface
    private interface Action {
        void run() throws Exception;
    }
}
