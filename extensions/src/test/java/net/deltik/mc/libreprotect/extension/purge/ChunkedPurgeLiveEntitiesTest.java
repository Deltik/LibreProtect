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

package net.deltik.mc.libreprotect.extension.purge;

import net.deltik.mc.libreprotect.extension.common.Engine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.sql.SQLException;
import java.sql.Statement;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("ChunkedPurge: rows of live tracked entities")
class ChunkedPurgeLiveEntitiesTest extends ChunkedPurgeFixture {

    /**
     * Old rows that live tracked entities refer to, and old rows like them
     * that only gone ones do, as CoreProtect 25 links them
     */
    private void seed() throws SQLException {
        String p = database.prefix();
        long old = CUTOFF - DAY;
        long recent = CUTOFF + DAY;
        database.execute(
            // 1: A's spawn; 2: B's spawn, each with its entity_spawn row's rowid as data; 3: C's kill; 4: D's kill;
            // 5: a player kill, whose data is a user; 6: anything else; 7: recent
            "INSERT INTO " + p + "block (rowid, time, type, data, action) VALUES (1, " + old + ", 5, 1, 13),"
                + " (2, " + old + ", 5, 2, 13), (3, " + old + ", 5, 1, 3), (4, " + old + ", 5, 2, 3),"
                + " (5, " + old + ", 0, 1, 3), (6, " + old + ", 1, 0, 0), (7, " + recent + ", 1, 0, 0)",
            // 1: C's, which a rollback brought back; 2: D's; 3: recent
            "INSERT INTO " + p + "entity (rowid, time) VALUES (1, " + old + "), (2, " + old + "), (3, " + recent + ")",
            // A lives; B is gone; C was killed and brought back; D was killed; E is alive and newest
            "INSERT INTO " + p + "entity_spawn (rowid, time, block_rowid, kill_rowid, uuid, removed) VALUES"
                + " (1, " + old + ", 1, NULL, 'a', 0), (2, " + old + ", 2, NULL, 'b', 1),"
                + " (3, " + old + ", NULL, 1, 'c', 0), (4, " + old + ", NULL, 2, 'd', 1),"
                + " (5, " + recent + ", NULL, NULL, 'e', 0)");
        bridge.tables = List.of("block", "entity");
        bridge.entitySpawns = true;
    }

    @ParameterizedTest
    @EnumSource(value = Engine.class, names = {"SQLITE", "DUCKDB", "MYSQL"})
    @DisplayName("should keep, however old, the block and entity rows that live tracked entities refer to, and their"
        + " links")
    void keepsLiveEntitiesRows(Engine engine) throws SQLException {
        setUp(engine);
        seed();

        PurgeResult result = purge(CUTOFF);

        assertTrue(result.completed(), () -> result.stopReason() + ": " + result.detail());
        assertTrue(result.orphansCleaned());
        assertEquals(List.of(1L, 3L, 7L), database.rowids("block"));
        assertEquals(List.of(1L, 3L), database.rowids("entity"));
        // B's and D's spawns were left without links, and removed as orphans
        assertEquals(List.of(1L, 3L, 5L), database.rowids("entity_spawn"));
        assertEquals(Arrays.asList(1L, null, null),
            database.longs("SELECT block_rowid FROM " + database.prefix() + "entity_spawn ORDER BY rowid"));
        assertEquals(Arrays.asList(null, 1L, null),
            database.longs("SELECT kill_rowid FROM " + database.prefix() + "entity_spawn ORDER BY rowid"));
        // Blocks 2, 4, 5 and 6, entity 2, and spawns 2 and 4
        assertEquals(7, result.removed());
    }

    @Test
    @DisplayName("should purge everything old where the schema never links rows to entity_spawn, as on CoreProtect 24")
    void withoutEntityTracking() throws SQLException {
        setUp(Engine.SQLITE);
        seed();
        bridge.entitySpawns = false;

        PurgeResult result = purge(CUTOFF);

        assertTrue(result.completed(), () -> result.stopReason() + ": " + result.detail());
        assertEquals(List.of(7L), database.rowids("block"));
        assertEquals(List.of(3L), database.rowids("entity"));
    }

    @Test
    @DisplayName("should keep them while the bridge can't tell whether the schema links rows to entity_spawn")
    void unknown() throws SQLException {
        setUp(Engine.SQLITE);
        seed();
        bridge.entitySpawnsUnknown = true;

        PurgeResult result = purge(CUTOFF);

        assertTrue(result.completed(), () -> result.stopReason() + ": " + result.detail());
        assertFalse(result.orphansCleaned(), "a later run looks again");
        assertEquals(List.of(1L, 3L, 7L), database.rowids("block"));
        assertEquals(List.of(1L, 3L), database.rowids("entity"));
    }

    @Test
    @DisplayName("should keep the spawn's row of an entity that a rollback brought back while the purge runs, from"
        + " the next chunk on")
    void revivedBetweenChunks() throws SQLException {
        setUp(Engine.SQLITE);
        // Enough old rows for several chunks, then a recent one
        int rows = 4 * ChunkSizer.MAXIMUM_ROWS;
        database.insertRange("block", 1, rows, CUTOFF - DAY);
        database.execute("UPDATE co_block SET action = 13, data = 1 WHERE rowid = " + rows,
            "INSERT INTO co_block (rowid, time) VALUES (" + (rows + 1) + ", " + (CUTOFF + DAY) + ")",
            // Gone as the run starts; its spawn's row comes in the last chunk
            "INSERT INTO co_entity_spawn (rowid, time, block_rowid, uuid, removed) VALUES (1, " + (CUTOFF - DAY)
                + ", " + rows + ", 'revived', 1)");
        bridge.tables = List.of("block");
        bridge.entitySpawns = true;
        AtomicBoolean revived = new AtomicBoolean();
        bridge.connections = connection -> StatementHooks.wrap(connection, (sql, parameters) -> {
            if (sql.startsWith("DELETE FROM co_block") && revived.compareAndSet(false, true)) {
                // A rollback of its kill, as the first chunk runs
                try (Statement statement = connection.createStatement()) {
                    statement.executeUpdate("UPDATE co_entity_spawn SET removed = 0 WHERE rowid = 1");
                }
            }
        });

        PurgeResult result = purger(CUTOFF).timing(0, 1, 60_000).run(false);

        assertTrue(result.completed(), () -> result.stopReason() + ": " + result.detail());
        assertTrue(revived.get());
        assertEquals(List.of((long) rows, rows + 1L), database.rowids("block"));
        assertEquals(rows - 1, result.removed());
    }

    @Test
    @DisplayName("should keep only a spawn's own row: a live spawn keeps no other row that names it")
    void onlyTheSpawnsRow() throws SQLException {
        setUp(Engine.SQLITE);
        long old = CUTOFF - DAY;
        database.execute(
            // 1: the spawn's row; 2: a spawn row whose entity_spawn row links another; 3: recent
            "INSERT INTO co_block (rowid, time, type, data, action) VALUES (1, " + old + ", 5, 1, 13),"
                + " (2, " + old + ", 5, 1, 13), (3, " + (CUTOFF + DAY) + ", 1, 0, 0)",
            "INSERT INTO co_entity_spawn (rowid, time, block_rowid, uuid, removed) VALUES (1, " + old + ", 1, 'a', 0)");
        bridge.tables = List.of("block");
        bridge.entitySpawns = true;

        PurgeResult result = purge(CUTOFF);

        assertTrue(result.completed(), () -> result.stopReason() + ": " + result.detail());
        assertEquals(List.of(1L, 3L), database.rowids("block"));
    }
}
