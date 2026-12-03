package dev.krypt04mcg.chat;

import dev.krypt04mcg.api.Krypt04McgApi;
import dev.krypt04mcg.fragment.ChatTransferLimits;
import dev.krypt04mcg.fragment.FragmentReassembler;
import dev.krypt04mcg.fragment.FragmentService;
import dev.krypt04mcg.model.Fragment;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** Minecraft carries only opaque Provider messages. The public default key authenticates no peer. */
public final class ChatTransport {
    private static final Pattern DISPLAY_CHAT = Pattern.compile("(?:<([A-Za-z0-9_]{1,16})> |([A-Za-z0-9_]{1,16}): )(.+)");
    private static final int MAGIC = 0x4b303402;
    private static final int HEADER = Integer.BYTES + 1;
    private static final int NONCE = 12;
    private static final int TAG = 16;
    private static final int MAX_RECENT_LINES = 2 * ChatTransferLimits.MAX_FRAGMENTS;
    private static final long ECHO_TIMEOUT = Duration.ofMinutes(2).toNanos();
    public static final int MAX_MESSAGE_BYTES = ChatTransferLimits.MAX_PACKET_BYTES - HEADER - NONCE - TAG;
    private final SecureRandom random = new SecureRandom();
    private final FragmentService fragments = new FragmentService();
    private final FragmentReassembler incoming;
    private final FragmentSendQueue outgoing;
    private final Consumer<String> chat;
    private final Supplier<?> connection;
    private final LongSupplier clock;
    private final LinkedHashMap<Fragment, Long> recentSends = new LinkedHashMap<>();
    private Object echoConnection;
    private final Krypt04McgApi api;
    private SecretKeySpec key;
    private BooleanSupplier relayAvailable = () -> false;
    private BiConsumer<String, String> relaySender;

    public ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                         Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls) {
        this(connection, chat, key, openPgp, mls, System::nanoTime);
    }

    ChatTransport(Supplier<?> connection, Consumer<String> chat, byte[] key,
                  Krypt04McgApi.Provider openPgp, Krypt04McgApi.Provider mls,
                  LongSupplier clock) {
        this.chat = chat;
        this.connection = connection;
        this.clock = clock;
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

    public void setRelay(BooleanSupplier available, BiConsumer<String, String> sender) {
        relayAvailable = available;
        relaySender = sender;
    }

    void sendDirect(int provider, String recipient, byte[] message) throws GeneralSecurityException {
        if (!relayAvailable.getAsBoolean()) {
            send(provider, message);
            return;
        }
        send(provider, message, line -> {
            if (!relayAvailable.getAsBoolean()) {
                throw new IllegalStateException("The chat relay channel is no longer available");
            }
            relaySender.accept(recipient, line);
        }, false);
    }

    private void send(int provider, byte[] message) throws GeneralSecurityException {
        send(provider, message, this::sendLine, true);
    }

    private void send(int provider, byte[] message, Consumer<String> route, boolean pacedChat)
            throws GeneralSecurityException {
        if (message.length == 0 || message.length > MAX_MESSAGE_BYTES) {
            throw new IllegalArgumentException("Protocol message exceeds Minecraft transport limits");
        }
        byte[] nonce = new byte[NONCE];
        random.nextBytes(nonce);
        byte[] plain = ByteBuffer.allocate(HEADER + message.length)
                .putInt(MAGIC).put((byte) provider).put(message).array();
        byte[] sealed = cipher(Cipher.ENCRYPT_MODE, nonce).doFinal(plain);
        byte[] packet = ByteBuffer.allocate(NONCE + sealed.length).put(nonce).put(sealed).array();
        outgoing.enqueue(fragments.fragment(packet), route, pacedChat);
    }

    private void sendLine(String line) {
        chat.accept(line);
        updateEchoCache();
        recentSends.put(fragments.parse(line), clock.getAsLong());
        if (recentSends.size() > MAX_RECENT_LINES) recentSends.pollFirstEntry();
    }

    private void updateEchoCache() {
        Object current = connection.get();
        if (echoConnection != current) {
            recentSends.clear();
            echoConnection = current;
        }
        long now = clock.getAsLong();
        recentSends.values().removeIf(sent -> now - sent >= ECHO_TIMEOUT);
    }

    public void receive(String sender, String line) {
        receivePlayerChat(sender, line, null, null);
    }

    /** Returns true when the client should suppress this transport fragment from chat. */
    public boolean receivePlayerChat(String sender, String body, String displayed, String localPlayer) {
        if (sender == null || !sender.matches("[A-Za-z0-9_]{1,16}")) return false;
        var fragment = fragments.parse(body);
        if (fragment == null && displayed != null && displayed.length() <= ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH + 19) {
            var match = DISPLAY_CHAT.matcher(displayed);
            if (match.matches() && sender.equalsIgnoreCase(displaySender(match))) {
                fragment = fragments.parse(match.group(3));
            }
            if (fragment == null) fragment = fragments.parse(displayed);
        }
        if (fragment == null) return false;
        if (sender.equalsIgnoreCase(localPlayer)) {
            updateEchoCache();
            return recentSends.containsKey(fragment);
        }
        accept(sender, fragment);
        // Chat events decide visibility per line, before a multipart envelope can be verified.
        return true;
    }

    private void accept(String sender, Fragment fragment) {
        byte[] packet = incoming.accept(sender.toLowerCase(java.util.Locale.ROOT), fragment);
        if (packet == null || packet.length <= NONCE + TAG + HEADER) return;
        ByteBuffer plain;
        try {
            byte[] nonce = java.util.Arrays.copyOf(packet, NONCE);
            plain = ByteBuffer.wrap(cipher(Cipher.DECRYPT_MODE, nonce)
                    .doFinal(packet, NONCE, packet.length - NONCE));
        } catch (GeneralSecurityException rejected) {
            return;
        }
        if (plain.getInt() != MAGIC) return;
        int id = Byte.toUnsignedInt(plain.get());
        byte[] protocol = new byte[plain.remaining()];
        plain.get(protocol);
        try {
            api.receive(id, sender, protocol);
        } catch (Exception rejected) {
            // Public-key traffic commonly belongs to other players. Never log arbitrary input.
        }
    }

    public boolean receiveDisplayedChat(String displayed, String localPlayer) {
        if (displayed == null || displayed.length() > ChatTransferLimits.MAX_CHAT_MESSAGE_LENGTH + 19) return false;
        var match = DISPLAY_CHAT.matcher(displayed);
        if (!match.matches()) return false;
        String sender = displaySender(match);
        return receivePlayerChat(sender, match.group(3), null, localPlayer);
    }

    private static String displaySender(java.util.regex.Matcher match) {
        return match.group(1) == null ? match.group(2) : match.group(1);
    }

    boolean readyForGroupSend() {
        return outgoing.idleAndConnected();
    }

    public void tick() {
        updateEchoCache();
        incoming.expire();
        outgoing.tick();
    }

    public void setProgressListener(Consumer<TransferProgressTracker.Update> listener) {
        outgoing.setProgressListener(listener);
        incoming.setProgressListener(listener);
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
