package dev.krypt04mcg.fragment;

public final class ChatTransferLimits {
    public static final int MAX_PACKET_BYTES = 12 * 1024;
    public static final int MAX_RELAY_PACKET_BYTES = 144 * 1024;
    public static final int MAX_RELAY_LINE_LENGTH = 8192 + 39;
    public static final int MAX_FRAGMENTS = 80;
    public static final int MAX_CHAT_MESSAGE_LENGTH = 256;

    private ChatTransferLimits() {}
}
