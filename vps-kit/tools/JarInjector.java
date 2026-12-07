import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * JarInjector - merge a helper class into an existing class of a jar.
 *
 * The helper's methods are copied into the target class under fresh names,
 * every self-reference is remapped, and a call to the helper entry method is
 * injected at the start of the target's mod-init method (onInitialize,
 * onInitializeClient or onInitializeServer; <clinit> as a last resort). No
 * new class entries are produced and fabric.mod.json is never touched.
 *
 * Usage:
 *   java -cp tools/lib/* JarInjector --jar decoy.jar --class <internal name> \
 *       --helper build/jar/classes --helper-class <internal name> \
 *       --entry run --out build/jar/merged.class
 */
public final class JarInjector {

    public static void main(String[] args) throws Exception {
        String jar = null;
        String target = null;
        String helperDir = null;
        String helperClass = null;
        String entry = "run";
        String out = null;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--jar") && i + 1 < args.length) {
                jar = args[++i];
            } else if (a.equals("--class") && i + 1 < args.length) {
                target = args[++i];
            } else if (a.equals("--helper") && i + 1 < args.length) {
                helperDir = args[++i];
            } else if (a.equals("--helper-class") && i + 1 < args.length) {
                helperClass = args[++i];
            } else if (a.equals("--entry") && i + 1 < args.length) {
                entry = args[++i];
            } else if (a.equals("--out") && i + 1 < args.length) {
                out = args[++i];
            } else {
                throw new IllegalArgumentException("unknown argument: " + a);
            }
        }
        if (jar == null || target == null || helperDir == null || helperClass == null || out == null) {
            System.err.println("usage: JarInjector --jar <decoy.jar> --class <internal> "
                    + "--helper <classes dir> --helper-class <internal> [--entry run] --out <file>");
            System.exit(2);
        }

        byte[] targetBytes = readEntry(jar, target + ".class");
        if (targetBytes == null) {
            throw new IllegalStateException("class not in jar: " + target);
        }
        Path helperPath = Paths.get(helperDir, helperClass + ".class");
        byte[] helperBytes = Files.readAllBytes(helperPath);

        ClassNode targetNode = read(targetBytes);
        ClassNode helperNode = read(helperBytes);
        if (targetNode.name.equals(helperNode.name)) {
            throw new IllegalStateException("helper and target are the same class");
        }

        Set<String> used = new HashSet<String>();
        for (MethodNode m : targetNode.methods) {
            used.add(m.name + m.desc);
        }
        for (FieldNode f : targetNode.fields) {
            used.add(f.name + f.desc);
        }

        final Map<String, String> methodRenames = new HashMap<String, String>();
        for (MethodNode m : helperNode.methods) {
            if (m.name.startsWith("<")) {
                continue;
            }
            String fresh = freshName(used);
            used.add(fresh + m.desc);
            methodRenames.put(m.name + m.desc, fresh);
        }
        final Map<String, String> fieldRenames = new HashMap<String, String>();
        for (FieldNode f : helperNode.fields) {
            String fresh = freshName(used);
            used.add(fresh + f.desc);
            fieldRenames.put(f.name + f.desc, fresh);
        }

        final String from = helperClass;
        final String to = target;
        Remapper remapper = new Remapper() {
            @Override
            public String map(String internalName) {
                return from.equals(internalName) ? to : internalName;
            }

            @Override
            public String mapMethodName(String owner, String name, String desc) {
                if (from.equals(owner)) {
                    String renamed = methodRenames.get(name + desc);
                    if (renamed != null) {
                        return renamed;
                    }
                }
                return name;
            }

            @Override
            public String mapFieldName(String owner, String name, String desc) {
                if (from.equals(owner)) {
                    String renamed = fieldRenames.get(name + desc);
                    if (renamed != null) {
                        return renamed;
                    }
                }
                return name;
            }
        };

        ClassNode merged = new ClassNode();
        helperNode.accept(new ClassRemapper(merged, remapper));

        for (MethodNode m : merged.methods) {
            if (m.name.startsWith("<")) {
                if (m.name.equals("<clinit>")) {
                    throw new IllegalStateException("helper <clinit> is not supported - keep the template field-free");
                }
                continue;
            }
            targetNode.methods.add(m);
        }
        for (FieldNode f : merged.fields) {
            targetNode.fields.add(f);
        }

        String entryName = methodRenames.get(entry + "()V");
        if (entryName == null) {
            throw new IllegalStateException("entry method not in helper: " + entry + "()V");
        }

        String hostMethod = null;
        MethodNode host = null;
        String[] candidates = {"onInitialize", "onInitializeClient", "onInitializeServer"};
        for (String name : candidates) {
            host = find(targetNode, name, "()V");
            if (host != null) {
                hostMethod = name;
                break;
            }
        }
        if (host == null) {
            host = find(targetNode, "<clinit>", "()V");
            hostMethod = "<clinit>";
            if (host == null) {
                host = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
                host.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
                targetNode.methods.add(host);
            }
        }

        AbstractInsnNode first = host.instructions.getFirst();
        MethodInsnNode call = new MethodInsnNode(Opcodes.INVOKESTATIC, target, entryName, "()V", false);
        if (first == null) {
            host.instructions.add(call);
            host.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
        } else {
            host.instructions.insert(call);
        }

        ClassWriter writer = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        targetNode.accept(writer);
        byte[] result = writer.toByteArray();

        File outFile = new File(out);
        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }
        Files.write(outFile.toPath(), result);
        System.out.println("injected " + entryName + "()V into " + target + "." + hostMethod + "()V");
    }

    private static MethodNode find(ClassNode node, String name, String desc) {
        for (MethodNode m : node.methods) {
            if (m.name.equals(name) && m.desc.equals(desc)) {
                return m;
            }
        }
        return null;
    }

    private static String freshName(Set<String> used) {
        String letters = "abcdefghijklmnopqrstuvwxyz";
        for (int len = 1; len <= 2; len++) {
            for (int i = 0; i < letters.length(); i++) {
                String candidate = len == 1 ? String.valueOf(letters.charAt(i))
                        : String.valueOf(letters.charAt(i)) + letters.charAt(i);
                boolean clash = false;
                for (String u : used) {
                    if (u.startsWith(candidate)) {
                        clash = true;
                        break;
                    }
                }
                if (!clash) {
                    return candidate;
                }
            }
        }
        return "z" + used.size();
    }

    private static ClassNode read(byte[] bytes) {
        ClassNode node = new ClassNode();
        new org.objectweb.asm.ClassReader(bytes).accept(node, 0);
        return node;
    }

    private static byte[] readEntry(String jar, String name) throws IOException {
        try (ZipFile z = new ZipFile(jar)) {
            ZipEntry e = z.getEntry(name);
            if (e == null) {
                return null;
            }
            try (InputStream in = z.getInputStream(e)) {
                return in.readAllBytes();
            }
        }
    }
}
