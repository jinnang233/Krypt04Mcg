package dev.krypt04mcg.prelaunch;

import net.fabricmc.loader.api.entrypoint.PreLaunchEntrypoint;
import net.fabricmc.loader.impl.launch.FabricLauncherBase;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public final class BouncyCastleClasspathBootstrap implements PreLaunchEntrypoint {
    private static final List<String> LIBRARIES = List.of("bcprov.jar", "bcutil.jar", "bcpg.jar", "bcmls.jar");

    @Override
    public void onPreLaunch() {
        try {
            Path directory = Files.createTempDirectory("krypt04mcg-bc-");
            directory.toFile().deleteOnExit();
            var libraries = new ArrayList<Path>();
            for (String name : LIBRARIES) {
                Path library = directory.resolve(name);
                library.toFile().deleteOnExit();
                try (var input = BouncyCastleClasspathBootstrap.class.getResourceAsStream(
                        "/META-INF/krypt04mcg-libs/" + name)) {
                    if (input == null) {
                        throw new IOException("Missing embedded Bouncy Castle library " + name);
                    }
                    Files.copy(input, library);
                }
                libraries.add(library);
            }
            for (Path library : libraries) {
                FabricLauncherBase.getLauncher().addToClassPath(library);
            }
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load embedded Bouncy Castle libraries", e);
        }
    }
}
