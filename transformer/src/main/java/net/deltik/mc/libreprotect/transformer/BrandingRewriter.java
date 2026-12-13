/*
 * Copyright (C) 2026 Deltik <https://www.deltik.net/>
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * This file is part of LibreProtect.
 *
 * LibreProtect is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * LibreProtect is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with LibreProtect.  If not, see <https://www.gnu.org/licenses/>.
 */

package net.deltik.mc.libreprotect.transformer;

import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.FieldVisitor;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Applies {@link BrandingRules} to one of CoreProtect's classes:
 * <ul>
 *   <li>rebrands text constants: {@code ldc} strings, string concatenation
 *       recipes and constant field values;</li>
 *   <li>passes each phrase renderer result, with the phrase and its
 *       parameters, through {@code Branding.phrase};</li>
 *   <li>sends Bukkit {@code sendMessage(String)} and {@code Logger} message
 *       calls through {@code Branding}, which leaves out dropped phrases;</li>
 *   <li>has CoreProtect's dialog screen builder pass its lines and buttons
 *       to {@code Branding.dialog} before it builds a screen (see
 *       {@link BrandingRules#DIALOG_BUILDER}).</li>
 * </ul>
 */
final class BrandingRewriter extends ClassVisitor {

    static final String KIND_TEXT = "text";
    static final String KIND_PHRASE = "phrase";
    static final String KIND_OUTPUT = "output";
    static final String KIND_DIALOG = "dialog";

    private static final String STRING_CONCAT_FACTORY = "java/lang/invoke/StringConcatFactory";
    private static final String LIST = "Ljava/util/List;";

    private final String entry;
    private final Set<String> phraseRenderers;
    private final List<TransformReport.BrandingSite> sites;
    private String className;
    /** The dialog builder's fields that the hook passes on, as they're found */
    private final Set<String> dialogFields = new HashSet<>();
    private boolean dialogHooked;

    /**
     * @param phraseRenderers {@link BrandingRules#key keys} of the phrase renderers to hook
     */
    BrandingRewriter(ClassVisitor next, String entry, Set<String> phraseRenderers,
                     List<TransformReport.BrandingSite> sites) {
        super(Opcodes.ASM9, next);
        this.entry = entry;
        this.phraseRenderers = phraseRenderers;
        this.sites = sites;
    }

    @Override
    public void visit(int version, int access, String name, String signature, String superName, String[] interfaces) {
        className = name;
        super.visit(version, access, name, signature, superName, interfaces);
    }

    @Override
    public FieldVisitor visitField(int access, String name, String descriptor, String signature, Object value) {
        if (BrandingRules.DIALOG_BUILDER.equals(className) && LIST.equals(descriptor)
            && (access & Opcodes.ACC_STATIC) == 0) {
            dialogFields.add(name);
        }
        return super.visitField(access, name, descriptor, signature, rebrand(name, value));
    }

    @Override
    public MethodVisitor visitMethod(int access, String name, String descriptor, String signature, String[] exceptions) {
        String member = name + descriptor;
        boolean dialogBuild = BrandingRules.DIALOG_BUILDER.equals(className)
            && BrandingRules.DIALOG_BUILD.equals(name) && descriptor.startsWith("()L")
            && (access & Opcodes.ACC_STATIC) == 0;
        if (dialogBuild) {
            ContractViolation.require(dialogFields.contains(BrandingRules.DIALOG_LINES)
                    && dialogFields.contains(BrandingRules.DIALOG_BUTTONS),
                "CoreProtect's dialog screen builder " + className + " no longer keeps its lines and buttons in the"
                    + " List fields " + BrandingRules.DIALOG_LINES + " and " + BrandingRules.DIALOG_BUTTONS
                    + ", which LibreProtect filters before a screen is built. Find where they are now, or the"
                    + " dialogs would show what LibreProtect leaves out of messages.");
        }
        return new MethodVisitor(Opcodes.ASM9, super.visitMethod(access, name, descriptor, signature, exceptions)) {
            private boolean duplicatedArguments;

            @Override
            public void visitCode() {
                super.visitCode();
                if (dialogBuild) {
                    // Branding.dialog(this.body, this.buttons), before anything else
                    super.visitVarInsn(Opcodes.ALOAD, 0);
                    super.visitFieldInsn(Opcodes.GETFIELD, className, BrandingRules.DIALOG_LINES, LIST);
                    super.visitVarInsn(Opcodes.ALOAD, 0);
                    super.visitFieldInsn(Opcodes.GETFIELD, className, BrandingRules.DIALOG_BUTTONS, LIST);
                    super.visitMethodInsn(Opcodes.INVOKESTATIC, BrandingRules.BRANDING, BrandingRules.DIALOG_HOOK,
                        BrandingRules.DIALOG_HOOK_DESCRIPTOR, false);
                    dialogHooked = true;
                    record(member, KIND_DIALOG, className.replace('/', '.') + "." + name, null);
                }
            }

            @Override
            public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
                if (opcode == Opcodes.INVOKESTATIC && phraseRenderers.contains(BrandingRules.key(owner, name, descriptor))) {
                    // Keep the phrase and its parameters for the hook: phrase, params -> phrase, params, rendered
                    super.visitInsn(Opcodes.DUP2);
                    super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
                    super.visitMethodInsn(Opcodes.INVOKESTATIC, BrandingRules.BRANDING, BrandingRules.PHRASE_HOOK,
                        BrandingRules.PHRASE_HOOK_DESCRIPTOR, false);
                    duplicatedArguments = true;
                    record(member, KIND_PHRASE, owner.replace('/', '.') + "." + name, null);
                    return;
                }
                if (BrandingRules.isSendMessage(opcode, owner, name, descriptor)) {
                    super.visitMethodInsn(Opcodes.INVOKESTATIC, BrandingRules.BRANDING, name,
                        BrandingRules.SEND_MESSAGE_HOOK_DESCRIPTOR, false);
                    record(member, KIND_OUTPUT, owner.replace('/', '.') + "." + name, null);
                    return;
                }
                String loggerHook = BrandingRules.loggerHook(opcode, owner, name, descriptor);
                if (loggerHook != null) {
                    super.visitMethodInsn(Opcodes.INVOKESTATIC, BrandingRules.BRANDING, name, loggerHook, false);
                    record(member, KIND_OUTPUT, owner.replace('/', '.') + "." + name, null);
                    return;
                }
                super.visitMethodInsn(opcode, owner, name, descriptor, isInterface);
            }

            @Override
            public void visitLdcInsn(Object value) {
                super.visitLdcInsn(rebrand(member, value));
            }

            @Override
            public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrapMethodHandle,
                                               Object... bootstrapMethodArguments) {
                Object[] arguments = bootstrapMethodArguments;
                if (STRING_CONCAT_FACTORY.equals(bootstrapMethodHandle.getOwner())) {
                    arguments = bootstrapMethodArguments.clone();
                    for (int i = 0; i < arguments.length; i++) {
                        arguments[i] = rebrand(member, arguments[i]);
                    }
                }
                super.visitInvokeDynamicInsn(name, descriptor, bootstrapMethodHandle, arguments);
            }

            @Override
            public void visitMaxs(int maxStack, int maxLocals) {
                int stack = duplicatedArguments ? maxStack + 2 : maxStack;
                super.visitMaxs(dialogBuild ? Math.max(stack, 2) : stack, maxLocals);
            }
        };
    }

    @Override
    public void visitEnd() {
        ContractViolation.require(!BrandingRules.DIALOG_BUILDER.equals(className) || dialogHooked,
            "CoreProtect's dialog screen builder " + className + " has no " + BrandingRules.DIALOG_BUILD + "() any"
                + " more, before which LibreProtect filters a screen's lines and buttons. Find where screens are"
                + " built now, or the dialogs would show what LibreProtect leaves out of messages.");
        super.visitEnd();
    }

    private Object rebrand(String member, Object value) {
        if (!(value instanceof String text)) {
            return value;
        }
        String rebranded = BrandingRules.rebrand(text);
        if (rebranded != text) {
            record(member, KIND_TEXT, text, rebranded);
        }
        return rebranded;
    }

    private void record(String member, String kind, String before, String after) {
        sites.add(new TransformReport.BrandingSite(entry, className, member, kind, before, after));
    }
}
