package dev.krypt04mcg.protocol;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** Keeps the relay's version-1 wire layout. The relay replaces the recipient with the sender. */
public record PublicKeyPayload(String peer, String fragment, int version) implements CustomPacketPayload {
    public static final int VERSION = 1;
    private static final int MAX_FRAGMENT_CHARS = 12100;
    public static final Type<PublicKeyPayload> TYPE =
            new Type<>(Identifier.fromNamespaceAndPath("krypt04mcg", "public_key"));
    public static final StreamCodec<FriendlyByteBuf, PublicKeyPayload> CODEC = StreamCodec.of(
            (buf, payload) -> {
                buf.writeUtf(payload.peer(), 16);
                buf.writeUtf(payload.fragment(), MAX_FRAGMENT_CHARS);
                buf.writeVarInt(payload.version());
            },
            buf -> new PublicKeyPayload(buf.readUtf(16), buf.readUtf(MAX_FRAGMENT_CHARS), buf.readVarInt()));

    @Override
    public Type<PublicKeyPayload> type() {
        return TYPE;
    }
}
