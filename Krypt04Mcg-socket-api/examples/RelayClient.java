import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Single-shot binary file example. Use only with non-sensitive test data or protected protocol messages. */
public class RelayClient {
    private static final int LIMIT = 144 * 1024 - 33;

    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) {
            throw new IllegalArgumentException("Usage: RelayClient SOCKET OUTPUT or RelayClient SOCKET INPUT RECIPIENT");
        }
        Path file = Path.of(args[1]);
        boolean sending = args.length == 3;
        try (var socket = SocketChannel.open(UnixDomainSocketAddress.of(args[0]))) {
            var input = new DataInputStream(Channels.newInputStream(socket));
            if (sending) {
                if (!args[2].matches("[A-Za-z0-9_]{1,16}")) throw new IllegalArgumentException("Invalid player");
                byte[] name = args[2].getBytes(StandardCharsets.US_ASCII);
                byte[] bytes;
                try (var source = Files.newInputStream(file)) {
                    bytes = source.readNBytes(LIMIT + 1);
                }
                checkSize(bytes.length);
                var output = new DataOutputStream(Channels.newOutputStream(socket));
                output.writeByte(name.length);
                output.writeInt(bytes.length);
                output.write(name);
                output.write(bytes);
                output.flush();
            }
            while (true) {
                int event = input.readUnsignedByte();
                if (sending && event == 0) {
                    System.out.println("Queued locally");
                    return;
                }
                if (event != 2) throw new IllegalStateException("Rejected or unexpected status " + event);
                int length = input.readUnsignedByte();
                if (length < 1 || length > 16) throw new IllegalArgumentException("Invalid name length");
                int size = input.readInt();
                checkSize(size);
                byte[] name = new byte[length];
                byte[] bytes = new byte[size];
                input.readFully(name);
                input.readFully(bytes);
                if (sending) continue;
                Files.write(file, bytes, StandardOpenOption.CREATE_NEW);
                System.out.println("Unverified sender: " + new String(name, StandardCharsets.US_ASCII));
                return;
            }
        }
    }

    private static void checkSize(int size) {
        if (size < 1 || size > LIMIT) throw new IllegalArgumentException("Invalid protocol message size");
    }
}
