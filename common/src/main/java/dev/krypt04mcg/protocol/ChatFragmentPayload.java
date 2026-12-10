package dev.krypt04mcg.protocol;

import dev.krypt04mcg.fragment.ChatTransferLimits;
import net.minecraft.network.FriendlyByteBuf;
//? if >=1.20.5 {
import net.minecraft.network.codec.StreamCodec;
//?}
//? if >=1.20.2
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** The relay replaces the intended recipient with the sender on the clientbound leg. */
public record ChatFragmentPayload(String peer, String fragment, int version)
        //? if >=1.20.2
        implements CustomPacketPayload
{
    public static final int VERSION = 2;
    public static final int CONTROL_VERSION = 3;
    public static final Identifier CHANNEL =
            //? if <1.21 {
            /*new Identifier("krypt04mcg", "chat_fragment");
            *///?} else
            Identifier.fromNamespaceAndPath("krypt04mcg", "chat_fragment");

    //? if >=1.20.5 {
    public static final Type<ChatFragmentPayload> TYPE = new Type<>(CHANNEL);
    public static final StreamCodec<FriendlyByteBuf, ChatFragmentPayload> CODEC =
            StreamCodec.of((buf, payload) -> payload.write(buf), ChatFragmentPayload::read);

    @Override
    public Type<ChatFragmentPayload> type() {
        return TYPE;
    }
    //?} else if >=1.20.2 {
    /*@Override
    public Identifier id() {
        return CHANNEL;
    }
    *///?}

    public void write(FriendlyByteBuf buf) {
        buf.writeUtf(peer, 16);
        buf.writeUtf(fragment, ChatTransferLimits.MAX_RELAY_LINE_LENGTH);
        buf.writeVarInt(version);
    }

    public static ChatFragmentPayload read(FriendlyByteBuf buf) {
        return new ChatFragmentPayload(buf.readUtf(16), buf.readUtf(ChatTransferLimits.MAX_RELAY_LINE_LENGTH), buf.readVarInt());
    }
}
