package dev.krypt04mcg.fragment;

public final class ChatTransferLimits {
    public static final int MAX_PACKET_BYTES = 12 * 1024;
    public static final int MAX_RELAY_PACKET_BYTES = 144 * 1024;
    public static final int MAX_FRAGMENTS = 80;
    public static final int MAX_CHAT_MESSAGE_LENGTH = 256;

    public static final int MAX_RELAY_LINE_LENGTH = 8192 + headerLength(MAX_FRAGMENTS);
    static final int ID_LENGTH = 32;

    static int fieldWidth(int maxFragments) {
        if (maxFragments < 1) throw new IllegalArgumentException("Invalid fragment limit");
        return Math.max(2, Integer.toString(maxFragments).length());
    }

    static int headerLength(int maxFragments) {
        return ID_LENGTH + 3 + 2 * fieldWidth(maxFragments);
    }

    private ChatTransferLimits() {}
}
