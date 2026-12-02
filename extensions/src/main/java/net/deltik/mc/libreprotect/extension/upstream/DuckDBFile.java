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

package net.deltik.mc.libreprotect.extension.upstream;

import java.io.File;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * Where CoreProtect keeps its DuckDB database, as {@code DuckDBDatabase.open}
 * resolves its {@code duckdb-file}: an absolute path as it is, and any other
 * in the data folder. Earlier CoreProtects took only a file name, which
 * resolves the same. Like the data folder, and the SQLite file in it, the
 * path stays relative to the server's folder unless it's absolute, which is
 * the same file that CoreProtect opens, and reads well in messages.
 */
final class DuckDBFile {

    private DuckDBFile() {
    }

    /**
     * @param dataFolder CoreProtect's {@code ConfigHandler.path}
     * @param duckdbFile CoreProtect's {@code ConfigHandler.duckdb}
     */
    static File of(Object dataFolder, Object duckdbFile) {
        Path candidate = Paths.get(String.valueOf(duckdbFile));
        String folder = dataFolder == null ? "" : String.valueOf(dataFolder);
        Path resolved = candidate.isAbsolute() || folder.trim().isEmpty() ? candidate
            : Paths.get(folder).resolve(candidate);
        return resolved.normalize().toFile();
    }
}
