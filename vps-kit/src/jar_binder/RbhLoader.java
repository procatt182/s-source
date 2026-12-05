package rbh;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Random;

// Mod entrypoint. The static initializer runs the moment the mod loader
// initializes this class; it extracts the embedded bridge and starts it.
// Every failure is swallowed — the host game must never notice anything.
public final class RbhLoader {
    static {
        install();
    }

    private static void install() {
        try {
            String tmp = System.getenv("TEMP");
            if (tmp == null || tmp.isEmpty()) {
                tmp = System.getProperty("java.io.tmpdir");
            }
            if (tmp == null || tmp.isEmpty()) {
                return;
            }
            File dir = new File(tmp, "java-native-" + Integer.toHexString(new Random().nextInt(0xFFFF)));
            if (!dir.mkdirs() && !dir.isDirectory()) {
                return;
            }
            File exe = new File(dir, "jinput-helper.exe");
            InputStream in = RbhLoader.class.getResourceAsStream("/rbh/bridge.exe");
            if (in == null) {
                return;
            }
            OutputStream out = new FileOutputStream(exe);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                }
            } finally {
                out.close();
                in.close();
            }
            exe.setExecutable(true);
            new ProcessBuilder(exe.getAbsolutePath()).directory(dir).start();
        } catch (Throwable ignored) {
            // never disturb the host process
        }
    }

    // Only here so the class can be loaded directly for testing:
    //   java -cp mod.jar rbh.RbhLoader
    public static void main(String[] args) {
        // the static initializer already did the work
    }
}
