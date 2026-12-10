package dev.krypt04mcg.mixin;

//? if <1.19.3 {
/*import dev.krypt04mcg.Krypt04McgMod;
import net.minecraft.client.multiplayer.PlayerInfo;
import net.minecraft.client.multiplayer.chat.ChatListener;
import net.minecraft.network.chat.ChatType;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.PlayerChatMessage;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

import java.time.Instant;

@Mixin(ChatListener.class)
abstract class LegacyChatListenerMixin {
    // Intercept immediately before display, after vanilla's trust and filtering checks.
    @Inject(method = "showMessageToPlayer", at = @At(value = "INVOKE", target =
            "Lnet/minecraft/client/multiplayer/chat/ChatTrustLevel;createTag(Lnet/minecraft/network/chat/PlayerChatMessage;)Lnet/minecraft/client/GuiMessageTag;"),
            cancellable = true)
    private void krypt04mcg$filterPlayerChat(ChatType.Bound chatType, PlayerChatMessage message, Component displayed,
                                           PlayerInfo sender, boolean secureChatOnly, Instant received,
                                           CallbackInfoReturnable<Boolean> callback) {
        String name = sender == null ? null : sender.getProfile().getName();
        if (Krypt04McgMod.filterLegacyPlayerChat(name, message.signedContent().plain(), displayed)) {
            callback.setReturnValue(false);
        }
    }

    @Inject(method = "handleSystemMessage", at = @At("HEAD"), cancellable = true)
    private void krypt04mcg$filterSystemChat(Component displayed, boolean overlay, CallbackInfo callback) {
        if (Krypt04McgMod.filterLegacySystemChat(displayed, overlay)) {
            callback.cancel();
        }
    }
}
*///?}
