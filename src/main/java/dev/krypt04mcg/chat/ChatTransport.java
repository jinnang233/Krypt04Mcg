package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.Krypt04McgApi;
import dev.krypt04mcg.fragment.ChatTransferLimits;
import dev.krypt04mcg.fragment.FragmentReassembler;
import dev.krypt04mcg.fragment.FragmentService;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Minecraft carries only opaque Provider messages. The public default key authenticates no peer. */
public final class ChatTransport {
    private static final int MAGIC = 0x4b303402;
    private static final int HEADER = Integer.BYTES + 1;
    private static final int NONCE = 12;
    private static final int TAG = 16;
    public static final int MAX_MESSAGE_BYTES = ChatTransferLimits.MAX_PACKET_BYTES - HEADER - NONCE - TAG;
    private final SecureRandom random = new SecureRandom();
    private final FragmentService fragments = new FragmentService();
    private final FragmentReassembler incoming;
    private final FragmentSendQueue outgoing;
    private final Consumer<String> chat;
    private final Krypt04McgApi api;
    private SecretKeySpec key;

    public ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                         Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls) {
        this(connection, chat, key, openPgp, mls, System::nanoTime);
    }

    ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                  Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls,
                  java.util.function.LongSupplier clock) {
        this.chat = chat;
        incoming = new FragmentReassembler(clock);
        outgoing = new FragmentSendQueue(connection, clock);
        api = new Krypt04McgApi(this::send, openPgp, mls);
        setKey(key);
    }

    public Krypt04McgApi api() {
        return api;
    }

    public void setKey(byte[] keyBytes) {
        if (keyBytes.length != 32) throw new IllegalArgumentException("Expected a 32-byte obfuscation key");
        key = new SecretKeySpec(keyBytes, "AES");
        clear();
    }

    private void send(int provider, byte[] message) throws GeneralSecurityException {
        if (message.length == 0 || message.length > MAX_MESSAGE_BYTES) {
            throw new IllegalArgumentException("Protocol message exceeds Minecraft transport limits");
        }
        byte[] nonce = new byte[NONCE];
        random.nextBytes(nonce);
        byte[] plain = ByteBuffer.allocate(HEADER + message.length)
                .putInt(MAGIC).put((byte) provider).put(message).array();
        byte[] sealed = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(plain);
        byte[] packet = ByteBuffer.allocate(NONCE + sealed.length).put(nonce).put(sealed).array();
        outgoing.enqueue(fragments.fragment(packet), chat);
    }

    public void receive(String sender, String line) {
        if (sender == null || !sender.matches("[A-Za-z0-9_]{1,16}")) return;
        var fragment = fragments.parse(line);
        if (fragment == null) return;
        byte[] packet = incoming.accept(sender.toLowerCase(java.util.Locale.ROOT), fragment);
        if (packet == null || packet.length <= NONCE + TAG + HEADER) return;
        try {
            byte[] nonce = java.util.Arrays.copyOf(packet, NONCE);
            ByteBuffer plain = ByteBuffer.wrap(cipher(Cipher.DECRYPT_MODE, nonce)
                    .doFinal(packet, NONCE, packet.length - NONCE));
            if (plain.getInt() != MAGIC) return;
            int id = Byte.toUnsignedInt(plain.get());
            byte[] protocol = new byte[plain.remaining()];
            plain.get(protocol);
            api.receive(id, sender, protocol);
        } catch (Exception rejected) {
            // Public-key traffic commonly belongs to other players. Never log arbitrary input.
        }
    }

    boolean readyForGroupSend() {
        return outgoing.idleAndConnected();
    }

    public void tick() {
        incoming.expire();
        outgoing.tick();
    }

    public void setProgressListener(Consumer<TransferProgressTracker.Update> listener) {
        outgoing.setProgressListener(listener);
    }

    public void clear() {
        incoming.clear();
        outgoing.clear();
    }

    private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(TAG * 8, nonce));
        return cipher;
    }
}
