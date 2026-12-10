package dev.krypt04mcg.protocol;

import net.minecraft.network.FriendlyByteBuf;
//? if >=1.20.5 {
import net.minecraft.network.codec.StreamCodec;
//?}
//? if >=1.20.2
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/** Keeps the relay's version-1 wire layout. The relay replaces the recipient with the sender. */
public record PublicKeyPayload(String peer, String fragment, int version)
        //? if >=1.20.2
        implements CustomPacketPayload
{
    public static final int VERSION = 1;
    private static final int MAX_FRAGMENT_CHARS = 12100;
    public static final Identifier CHANNEL =
            //? if <1.21 {
            /*new Identifier("krypt04mcg", "public_key");
            *///?} else
            Identifier.fromNamespaceAndPath("krypt04mcg", "public_key");

    //? if >=1.20.5 {
    public static final Type<PublicKeyPayload> TYPE = new Type<>(CHANNEL);
    public static final StreamCodec<FriendlyByteBuf, PublicKeyPayload> CODEC =
            StreamCodec.of((buf, payload) -> payload.write(buf), PublicKeyPayload::read);

    @Override
    public Type<PublicKeyPayload> type() {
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
        buf.writeUtf(fragment, MAX_FRAGMENT_CHARS);
        buf.writeVarInt(version);
    }

    public static PublicKeyPayload read(FriendlyByteBuf buf) {
        return new PublicKeyPayload(buf.readUtf(16), buf.readUtf(MAX_FRAGMENT_CHARS), buf.readVarInt());
    }
}
