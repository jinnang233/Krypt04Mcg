package dev.krypt04mcg.protocol;

import dev.krypt04mcg.fragment.ChatTransferLimits;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** The relay replaces the intended recipient with the sender on the clientbound leg. */
public record ChatFragmentPayload(String peer, String fragment, int version) implements CustomPacketPayload {
    public static final int VERSION = 2;
    public static final int CONTROL_VERSION = 3;
    public static final Type<ChatFragmentPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath("krypt04mcg", "chat_fragment"));
    public static final StreamCodec<FriendlyByteBuf, ChatFragmentPayload> CODEC = StreamCodec.of(
            (buf, payload) -> {
                buf.writeUtf(payload.peer(), 16);
                buf.writeUtf(payload.fragment(), ChatTransferLimits.MAX_RELAY_LINE_LENGTH);
                buf.writeVarInt(payload.version());
            },
            buf -> new ChatFragmentPayload(buf.readUtf(16),
                    buf.readUtf(ChatTransferLimits.MAX_RELAY_LINE_LENGTH), buf.readVarInt()));

    @Override
    public Type<ChatFragmentPayload> type() {
        return TYPE;
    }
}
