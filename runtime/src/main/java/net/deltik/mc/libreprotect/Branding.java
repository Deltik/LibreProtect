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

package net.deltik.mc.libreprotect;

import net.deltik.mc.libreprotect.update.UpdatePhrases;
import org.bukkit.command.CommandSender;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Makes CoreProtect's messages name LibreProtect, point to LibreProtect, and
 * leave out what doesn't apply to it, such as donation keys.
 *
 * <p>The transformer makes three changes to CoreProtect's code:
 * <ul>
 *   <li>Text constants that show the plugin name, such as the
 *       {@code "CoreProtect - "} chat prefix and {@code "----- CoreProtect -----"}
 *       headers, say LibreProtect. This happens at build time.</li>
 *   <li>Every call to CoreProtect's phrase renderer passes its result through
 *       {@link #phrase}. Phrases are identified by their names, which are
 *       also the keys of CoreProtect's {@code language.yml}.</li>
 *   <li>Every Bukkit {@code sendMessage(String)} call and every
 *       {@link Logger} call goes through {@link #sendMessage} or {@link #log},
 *       which leave out messages that contain a dropped phrase.</li>
 *   <li>Later CoreProtect 25 builds' dialogs on Paper pass their lines and
 *       buttons through {@link #dialog} before a screen is built.</li>
 * </ul>
 *
 * <p>Only JDK and Bukkit types may be used here, as in {@link Bootstrap}.
 * Nothing here may throw because of a message: if anything goes wrong, the
 * message is shown unchanged.
 */
public final class Branding {

    /**
     * Marks a phrase whose whole message is left out. It is random, so text
     * written by players, which CoreProtect shows in lookups, can't contain
     * it and hide a line. A dropped phrase renders as this alone, without
     * its text: some paths send a message to players other than through
     * {@code sendMessage(String)}, such as CoreProtect's clickable links on
     * Paper and Spigot, which find no link in it then and fall back to
     * {@code sendMessage(String)}, and nothing of the phrase can show if one
     * doesn't.
     */
    static final String DROP = "\uFDD0" + UUID.randomUUID() + "\uFDD1";

    /** Donation-key status, which LibreProtect doesn't use, and upstream's Patreon link */
    static final Set<String> DROPPED = Set.of(
        "STATUS_LICENSE", "VALID_DONATION_KEY", "INVALID_DONATION_KEY", "LINK_PATREON");

    /** Phrases in which the plugin names itself */
    static final Set<String> SELF_NAMING = Set.of(
        "ENABLE_SUCCESS", "ENABLE_FAILED", "DISABLE_SUCCESS", "STATUS_VERSION", "HELP_HEADER", "LOOKUP_HEADER",
        "UPDATE_HEADER", "VERSION_INCOMPATIBLE", "CORE_NOT_READY", "UI_TITLE_MENU");

    /** Links to upstream's community and downloads, as a label and LibreProtect's replacement link */
    static final Map<String, String[]> LINKS = Map.of(
        "LINK_DISCORD", new String[] {"Website", PrivacyConstants.FORK_DISPLAY_URL},
        "LINK_DOWNLOAD", new String[] {"Download", PrivacyConstants.FORK_DISPLAY_URL + "/releases"});

    /**
     * Links whose label still fits LibreProtect's link, so a translated label
     * stays and only the link changes. "Discord" doesn't fit a website.
     */
    static final Set<String> RELINKED = Set.of("LINK_DOWNLOAD");

    /** Links of upstream's buttons in dialogs, which LibreProtect leaves out */
    static final Set<String> DROPPED_LINKS = Set.of("patreon.com/coreprotect");

    /** A link of upstream's buttons in dialogs, whose button links to LibreProtect instead */
    static final String DISCORD_LINK = "coreprotect.net/discord";

    /** How deep {@link #texts} looks into the objects that a dialog's lines and buttons hold */
    private static final int TEXT_DEPTH = 3;

    /** Upstream's "Enjoy CoreProtect? Join our Discord!" startup line */
    static final String INTRODUCTION = "ENJOY_COREPROTECT";

    private Branding() {
    }

    /**
     * Called with each phrase that CoreProtect renders.
     *
     * @param phrase CoreProtect's phrase constant
     * @param params the parameters it was rendered with
     * @param rendered CoreProtect's rendering
     * @return the text to use instead
     */
    public static String phrase(Enum<?> phrase, String[] params, String rendered) {
        if (phrase == null || rendered == null) {
            return rendered;
        }
        try {
            String name = phrase.name();
            if (DROPPED.contains(name)) {
                return DROP;
            }
            // Update messages show the release that LibreProtect found, when there is one
            String update = UpdatePhrases.rewrite(name, params, rendered);
            if (update != null) {
                return update;
            }
            String[] link = LINKS.get(name);
            if (link != null) {
                return RELINKED.contains(name) ? relink(rendered, params, link[0], link[1])
                    : link[0] + ":" + leadingColor(params) + " " + link[1];
            }
            if (INTRODUCTION.equals(name)) {
                return PrivacyConstants.FORK_NAME + " is a privacy-hardened build of " + PrivacyConstants.ORIGINAL_NAME
                    + " by " + PrivacyConstants.ORIGINAL_AUTHOR + ".";
            }
            if (SELF_NAMING.contains(name)) {
                return rendered.replace(PrivacyConstants.ORIGINAL_NAME, PrivacyConstants.FORK_NAME);
            }
        } catch (RuntimeException e) {
            // Show the phrase unchanged
        }
        return rendered;
    }

    /**
     * Replace upstream's link, the phrase's last parameter after any leading
     * color, in the rendered phrase. That keeps the label as rendered, such
     * as {@code Herunterladen:}. If the rendering doesn't show the link, the
     * English label comes with the new link instead.
     */
    static String relink(String rendered, String[] params, String label, String link) {
        int first = leadingColor(params).isEmpty() ? 0 : 1;
        String upstreamLink = params != null && params.length > first ? params[params.length - 1] : null;
        if (upstreamLink != null && !upstreamLink.isEmpty() && rendered.contains(upstreamLink)) {
            return rendered.replace(upstreamLink, link);
        }
        return label + ":" + leadingColor(params) + " " + link;
    }

    /**
     * CoreProtect's convention: a color code as the first parameter colors
     * the text after the phrase's colon.
     */
    private static String leadingColor(String[] params) {
        if (params != null && params.length > 0 && params[0] != null && params[0].length() == 2
            && params[0].charAt(0) == '\u00A7') {
            return params[0];
        }
        return "";
    }

    static boolean isDropped(String message) {
        return message != null && message.contains(DROP);
    }

    /**
     * Called by CoreProtect's dialog screen builder with the lines and
     * buttons of a screen, before it builds it: leaves out each line that
     * shows a dropped phrase, such as the donation-key line of
     * {@code /co status}, and the button to upstream's Patreon page, and has
     * the button to upstream's Discord link to LibreProtect instead.
     * CoreProtect's types aren't known here, so this reads their text
     * fields, and makes the new button with the button's and its action's
     * own factories, {@code of(String, String, action)} and
     * {@code openUrl(String)}; without them, it leaves the button out.
     *
     * @param lines   the screen's lines, which this may change
     * @param buttons the screen's buttons, which this may change
     */
    public static void dialog(List<Object> lines, List<Object> buttons) {
        try {
            if (lines != null) {
                lines.removeIf(line -> texts(line).stream().anyMatch(Branding::isDropped));
            }
            if (buttons == null) {
                return;
            }
            for (ListIterator<Object> iterator = buttons.listIterator(); iterator.hasNext(); ) {
                Object button = iterator.next();
                List<String> texts = texts(button);
                if (texts.stream().anyMatch(text -> isDropped(text)
                    || DROPPED_LINKS.stream().anyMatch(text::contains))) {
                    iterator.remove();
                } else if (texts.stream().anyMatch(text -> text.contains(DISCORD_LINK))) {
                    Object relinked = websiteButton(button);
                    if (relinked == null) {
                        iterator.remove();
                    } else {
                        iterator.set(relinked);
                    }
                }
            }
        } catch (RuntimeException | LinkageError e) {
            // Show the screen unchanged
        }
    }

    /**
     * @return the text in an object's fields, and in the fields of the
     *         objects of the same class loader that it holds, such as a
     *         button's action
     */
    static List<String> texts(Object object) {
        List<String> texts = new ArrayList<>();
        collectTexts(object, object == null ? null : object.getClass().getClassLoader(), TEXT_DEPTH, texts);
        return texts;
    }

    private static void collectTexts(Object object, ClassLoader loader, int depth, List<String> texts) {
        if (object == null || depth == 0) {
            return;
        }
        if (object instanceof String) {
            texts.add((String) object);
            return;
        }
        if (object.getClass().getClassLoader() != loader || object.getClass().isEnum()) {
            return;
        }
        for (Class<?> type = object.getClass(); type != null && type != Object.class; type = type.getSuperclass()) {
            for (Field field : type.getDeclaredFields()) {
                if (Modifier.isStatic(field.getModifiers()) || field.getType().isPrimitive()
                    || !field.trySetAccessible()) {
                    continue;
                }
                try {
                    collectTexts(field.get(object), loader, depth - 1, texts);
                } catch (IllegalAccessException e) {
                    // Not text that could show
                }
            }
        }
    }

    /**
     * @return a button like this one, labeled Website, that opens
     *         LibreProtect's page, or {@code null} if the button's class
     *         can't make one
     */
    static Object websiteButton(Object button) {
        Class<?> type = button.getClass();
        for (Field field : type.getDeclaredFields()) {
            Class<?> action = field.getType();
            if (Modifier.isStatic(field.getModifiers()) || action.getClassLoader() != type.getClassLoader()) {
                continue;
            }
            try {
                Method openUrl = action.getMethod("openUrl", String.class);
                Method of = type.getMethod("of", String.class, String.class, action);
                if (!Modifier.isStatic(openUrl.getModifiers()) || !action.isAssignableFrom(openUrl.getReturnType())
                    || !Modifier.isStatic(of.getModifiers()) || !type.isAssignableFrom(of.getReturnType())
                    || !openUrl.trySetAccessible() || !of.trySetAccessible()) {
                    continue;
                }
                return of.invoke(null, LINKS.get("LINK_DISCORD")[0], PrivacyConstants.FORK_URL,
                    openUrl.invoke(null, PrivacyConstants.FORK_URL));
            } catch (ReflectiveOperationException e) {
                // Not the action, or no factory for it
            }
        }
        return null;
    }

    /** Replaces {@code sendMessage(String)} of {@link CommandSender} and its subinterfaces */
    public static void sendMessage(CommandSender sender, String message) {
        if (!isDropped(message)) {
            sender.sendMessage(message);
        }
    }

    /** Replaces {@link Logger#log(Level, String)} */
    public static void log(Logger logger, Level level, String message) {
        if (!isDropped(message)) {
            logger.log(level, message);
        }
    }

    /** Replaces {@link Logger#info(String)} */
    public static void info(Logger logger, String message) {
        if (!isDropped(message)) {
            logger.info(message);
        }
    }

    /** Replaces {@link Logger#warning(String)} */
    public static void warning(Logger logger, String message) {
        if (!isDropped(message)) {
            logger.warning(message);
        }
    }

    /** Replaces {@link Logger#severe(String)} */
    public static void severe(Logger logger, String message) {
        if (!isDropped(message)) {
            logger.severe(message);
        }
    }
}
