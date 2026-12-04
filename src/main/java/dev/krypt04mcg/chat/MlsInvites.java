package dev.krypt04mcg.chat;

import dev.krypt04mcg.crypto.MlsChat;
import dev.krypt04mcg.crypto.OpenPgp;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/** Relays MLS control bytes inside authenticated, recipient-bound OpenPGP messages. */
final class MlsInvites {
    private static final byte INVITE = 1;
    private static final byte KEY_PACKAGE = 2;
    private static final byte WELCOME = 3;
    private static final byte COMMIT = 4;
    private static final int HEADER = 1 + 2 * Long.BYTES;
    private static final long TIMEOUT = Duration.ofMinutes(5).toNanos();

    private final String owner;
    private final MlsChat mls;
    private final OpenPgp pgp;
    private final ChatTransport transport;
    private final ChatSendService.Notice notice;
    private final Map<Integer, String> members = new LinkedHashMap<>();
    private Invitation sent;
    private Invitation offered;
    private Invitation accepted;
    private String operator;
    private boolean hosting;

    MlsInvites(String owner, MlsChat mls, OpenPgp pgp, ChatTransport transport, ChatSendService.Notice notice) {
        this.owner = owner;
        this.mls = mls;
        this.pgp = pgp;
        this.transport = transport;
        this.notice = notice;
    }

    void invite(String peer) throws Exception {
        if (!mls.active()) throw new Refused("group_inactive");
        if (!peer.matches("[A-Za-z0-9_]{1,16}") || peer.equalsIgnoreCase(owner)
                || members.values().stream().anyMatch(peer::equalsIgnoreCase)) {
            throw new Refused("invite_target");
        }
        if (operator != null || mls.memberCount() != members.size() + 1) {
            throw new Refused("invite_operator");
        }
        requireRelay();
        if (!pgp.hasContact(peer)) throw new Refused("invite_contact", peer);
        var invitation = new Invitation(peer, UUID.randomUUID(), System.nanoTime());
        transport.sendInvitation(peer, encrypt(peer, INVITE, invitation.id(), new byte[0]));
        hosting = true;
        sent = invitation;
        notice.show("invite_sent", peer);
    }

    void accept(String peer) throws Exception {
        if (mls.active()) throw new Refused("invite_already_group");
        if (!live(offered) || !offered.peer().equalsIgnoreCase(peer)) {
            throw new Refused("invite_expired", peer);
        }
        requireRelay();
        if (!pgp.hasContact(offered.peer())) throw new Refused("invite_contact", offered.peer());
        transport.sendControls(Map.of(offered.peer(),
                encrypt(offered.peer(), KEY_PACKAGE, offered.id(), mls.keyPackage(owner))));
        accepted = offered;
        offered = null;
        notice.show("invite_accepted", peer);
    }

    void receive(String peer, byte[] ciphertext) throws Exception {
        byte[] content;
        try {
            content = pgp.decryptControl(peer, ciphertext);
        } catch (Exception rejected) {
            return;
        }
        if (content == null || content.length < HEADER || peer.equalsIgnoreCase(owner)) return;
        var input = ByteBuffer.wrap(content);
        byte type = input.get();
        UUID id = new UUID(input.getLong(), input.getLong());
        byte[] payload = new byte[input.remaining()];
        input.get(payload);
        if (type == INVITE && payload.length == 0 && !mls.active() && !live(accepted)) {
            offered = new Invitation(peer, id, System.nanoTime());
            notice.show("invite_received", peer);
        } else if (type == KEY_PACKAGE && matches(sent, peer, id)) {
            add(peer, id, payload);
        } else if (type == WELCOME && matches(accepted, peer, id)) {
            mls.join(payload);
            operator = peer;
            accepted = null;
            notice.show("invite_joined", peer);
        } else if (type == COMMIT && operator != null && operator.equalsIgnoreCase(peer) && mls.active()) {
            try {
                mls.apply(payload);
                notice.show("group_updated");
            } catch (Exception error) {
                if (mls.active()) throw error;
                notice.show("group_left");
            }
        }
    }

    private void add(String peer, UUID id, byte[] keyPackage) throws Exception {
        var change = mls.addInvited(keyPackage, peer);
        if (change.addedLeaf() < 0 || members.containsKey(change.addedLeaf())) {
            throw new IOException("Unexpected MLS leaf for invited member");
        }
        var messages = commits(id, change.commit());
        messages.put(peer, encrypt(peer, WELCOME, id, change.welcome()));
        transport.sendControls(messages);
        change.activate().run();
        members.put(change.addedLeaf(), peer);
        sent = null;
        notice.show("group_updated");
    }

    void remove(int leaf) throws Exception {
        if (!hosting) throw new Refused("remove_operator");
        if (!members.containsKey(leaf)) throw new Refused("remove_target", leaf);
        requireRelay();
        var change = mls.remove(leaf);
        transport.sendControls(commits(UUID.randomUUID(), change.commit()));
        change.activate().run();
        members.remove(leaf);
        sent = null;
        notice.show("group_updated");
    }

    private Map<String, byte[]> commits(UUID id, byte[] commit) throws Exception {
        var messages = new LinkedHashMap<String, byte[]>();
        for (String member : members.values()) {
            messages.put(member, encrypt(member, COMMIT, id, commit));
        }
        return messages;
    }

    private void requireRelay() throws Refused {
        if (!transport.largeRelayAvailable()) throw new Refused("invite_relay");
        if (!transport.readyForGroupSend()) throw new Refused("group_wait");
    }

    private byte[] encrypt(String peer, byte type, UUID id, byte[] payload) throws Exception {
        var message = ByteBuffer.allocate(HEADER + payload.length)
                .put(type).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).put(payload);
        return pgp.encryptControl(peer, message.array());
    }

    void sendMessage(String text) throws Exception {
        if ((hosting || operator != null) && transport.largeRelayAvailable()) {
            transport.sendGroupRelay(mls.relayRecipients(), mls.encrypt(text));
            return;
        }
        transport.api().send(ChatTransport.MLS_PROVIDER, mls.encrypt(text));
    }

    boolean managed() {
        return hosting || operator != null || live(accepted);
    }

    void clear() {
        sent = null;
        offered = null;
        accepted = null;
        operator = null;
        hosting = false;
        members.clear();
    }

    private static boolean live(Invitation invitation) {
        return invitation != null && System.nanoTime() - invitation.started() < TIMEOUT;
    }

    private static boolean matches(Invitation invitation, String peer, UUID id) {
        return live(invitation) && invitation.peer().equalsIgnoreCase(peer) && invitation.id().equals(id);
    }

    static final class Refused extends Exception {
        final String key;
        final Object[] arguments;

        Refused(String key, Object... arguments) {
            super(key);
            this.key = key;
            this.arguments = arguments;
        }
    }

    private record Invitation(String peer, UUID id, long started) {}
}
