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

/*
 * Portions of this file are copied or adapted from CoreProtect
 * <https://github.com/PlayPro/CoreProtect>:
 *
 * Copyright (c) Intelli and the CoreProtect contributors
 *
 * CoreProtect is licensed under the Artistic License 2.0 (see
 * LICENSES/Artistic-2.0.txt). As section 4(c)(ii) of that license
 * permits, LibreProtect distributes these portions under the
 * GNU General Public License, version 3 or later. See NOTICE.
 */

package net.deltik.mc.libreprotect.transformer.fixture;

import org.bukkit.plugin.PluginDescriptionFile;

/**
 * Mirrors the shape of later upstream builds' {@code VersionUtils}, which
 * read plugin.yml's version in {@code getRawPluginVersion()}, falling back
 * to their build metadata, and strip it in {@code getPluginVersion()}.
 */
public class RawVersionFixture {

    public static PluginDescriptionFile description =
        new PluginDescriptionFile("CoreProtect", "24.1-635-gcaba570-libre-dev", "net.coreprotect.CoreProtect");

    public static String getRawPluginVersion() {
        String version = description.getVersion();
        if (version != null && !version.isBlank()) {
            return version.trim();
        }
        return "25.0";
    }

    public static String getPluginVersion() {
        String version = getRawPluginVersion();
        int dash = version.indexOf('-');
        return dash < 0 ? version : version.substring(0, dash);
    }

    /** Shows the version, as {@code /co status} does: must be left alone */
    public static String shownVersion() {
        return "v" + description.getVersion();
    }
}
