package dev.krypt04mcg.crypto;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

/** The text format shared by OpenPGP and MLS application messages. */
final class ChatText {
    static final int MAX_TEXT_BYTES = 4096;

    private ChatText() {}

    static byte[] encode(String text) {
        return encode(text, MAX_TEXT_BYTES);
    }

    static byte[] encode(String text, int maxBytes) {
        if (!validText(text)) throw new IllegalArgumentException("Invalid chat text");
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            if (encoded.remaining() > maxBytes) {
                throw new IllegalArgumentException("Chat text exceeds maximum length (" + maxBytes + " bytes)");
            }
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException error) {
            throw new IllegalArgumentException("Invalid chat text", error);
        }
    }

    static String decode(byte[] bytes) throws IOException {
        if (bytes.length == 0 || bytes.length > MAX_TEXT_BYTES) throw new IOException("Invalid chat text length");
        String text = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString();
        if (!validText(text)) throw new IOException("Invalid chat text");
        return text;
    }

    private static boolean validText(String text) {
        return !text.isBlank() && text.codePoints().noneMatch(cp -> Character.isISOControl(cp)
                || cp == '\u00A7'
                || Character.getType(cp) == Character.FORMAT
                || cp == 0x2028 || cp == 0x2029);
    }
}
