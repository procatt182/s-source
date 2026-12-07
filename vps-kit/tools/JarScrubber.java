import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * JarScrubber - strip debug identifiers from every class in a jar and rename
 * private fields that carry scanner-bait names (cmdline*, ...).
 *
 * Non-semantic by design: SourceFile / LineNumberTable / LocalVariableTable
 * only feed stack traces and debuggers, and the renamed fields are private to
 * their declaring class with every reference rewritten in place.
 *
 * Usage: JarScrubber --in mod.jar --out mod.scrubbed.jar
 */
public final class JarScrubber {

    public static void main(String[] args) throws Exception {
        String in = null;
        String out = null;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--in") && i + 1 < args.length) {
                in = args[++i];
            } else if (args[i].equals("--out") && i + 1 < args.length) {
                out = args[++i];
            }
        }
        if (in == null || out == null) {
            System.err.println("usage: JarScrubber --in <jar> --out <jar>");
            System.exit(2);
        }
        int classes = 0;
        int renamed = 0;
        try (ZipFile zip = new ZipFile(in);
             ZipOutputStream zo = new ZipOutputStream(new FileOutputStream(out))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                byte[] data = zip.getInputStream(entry).readAllBytes();
                if (entry.getName().endsWith(".class")) {
                    Result r = scrub(data);
                    data = r.bytes;
                    classes++;
                    renamed += r.renamed;
                }
                ZipEntry copy = new ZipEntry(entry.getName());
                copy.setTime(entry.getTime());
                zo.putNextEntry(copy);
                zo.write(data);
                zo.closeEntry();
            }
        }
        System.out.println("scrubbed " + classes + " classes, renamed " + renamed + " fields");
    }

    private static final class Result {
        final byte[] bytes;
        final int renamed;

        Result(byte[] bytes, int renamed) {
            this.bytes = bytes;
            this.renamed = renamed;
        }
    }

    private static Result scrub(byte[] bytes) {
        ClassNode node = new ClassNode();
        new ClassReader(bytes).accept(node, 0);
        node.sourceFile = null;
        node.sourceDebug = null;

        Map<String, String> renames = new HashMap<String, String>();
        String next = "a";
        for (FieldNode f : node.fields) {
            if ((f.access & Opcodes.ACC_PRIVATE) != 0 && f.name.matches("(?i)cmd(line)?.*")) {
                while (used(node, next)) {
                    next = next.equals("z") ? "aa" : next + "a";
                }
                renames.put(f.name, next);
                f.name = next;
            }
        }

        for (MethodNode m : node.methods) {
            m.localVariables = null;
            m.visibleLocalVariableAnnotations = null;
            m.invisibleLocalVariableAnnotations = null;
            List<AbstractInsnNode> drop = new ArrayList<AbstractInsnNode>();
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof LineNumberNode) {
                    drop.add(insn);
                } else if (insn instanceof FieldInsnNode) {
                    FieldInsnNode fi = (FieldInsnNode) insn;
                    if (fi.owner.equals(node.name) && renames.containsKey(fi.name)) {
                        fi.name = renames.get(fi.name);
                    }
                }
            }
            for (AbstractInsnNode insn : drop) {
                m.instructions.remove(insn);
            }
        }

        ClassWriter writer = new ClassWriter(0);
        node.accept(writer);
        return new Result(writer.toByteArray(), renames.size());
    }

    private static boolean used(ClassNode node, String name) {
        for (FieldNode f : node.fields) {
            if (f.name.equals(name)) {
                return true;
            }
        }
        for (MethodNode m : node.methods) {
            if (m.name.equals(name)) {
                return true;
            }
        }
        return false;
    }
}
