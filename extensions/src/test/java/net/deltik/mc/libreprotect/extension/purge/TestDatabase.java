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

package net.deltik.mc.libreprotect.extension.purge;

import net.deltik.mc.libreprotect.extension.common.Engine;
import org.duckdb.DuckDBConnection;
import org.junit.jupiter.api.Assumptions;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;

/**
 * A SQLite, DuckDB or MySQL database with CoreProtect's purgeable tables, or
 * the parts of them that purging reads, for tests. MySQL is the container of
 * {@code scripts/lp db up}, which {@code scripts/lp build} passes as
 * {@code -Dlpit.containers}; tests of it are skipped without it, and its
 * tables have a prefix of their own, which they drop when closed.
 */
final class TestDatabase implements AutoCloseable {

    /** The tables that every engine's test database has */
    private static final String[] TABLES = {"block", "chat", "entity_container", "entity_interaction", "entity",
        "entity_spawn"};

    private final Engine engine;
    private final Path file;
    private final DuckDBConnection duckRoot;
    private final String prefix;
    /** Where MySQL is, and who to connect as, or {@code null} */
    private final Properties mysql;

    private TestDatabase(Engine engine, Path file, DuckDBConnection duckRoot, String prefix, Properties mysql) {
        this.engine = engine;
        this.file = file;
        this.duckRoot = duckRoot;
        this.prefix = prefix;
        this.mysql = mysql;
    }

    /**
     * @param engine {@link Engine#SQLITE}, {@link Engine#DUCKDB} or {@link Engine#MYSQL}
     */
    static TestDatabase create(Engine engine, Path directory) throws SQLException {
        if (engine == Engine.MYSQL) {
            return createMySQL();
        }
        if (engine == Engine.SQLITE) {
            TestDatabase database = new TestDatabase(engine, directory.resolve("database.db"), null, "co_", null);
            try (Connection connection = database.open(); Statement statement = connection.createStatement()) {
                statement.executeUpdate("PRAGMA journal_mode=WAL");
                for (String table : new String[]{"block", "chat", "entity_container", "entity_interaction"}) {
                    statement.executeUpdate("CREATE TABLE co_" + table + " (time INTEGER, user INTEGER,"
                        + (table.startsWith("entity_") ? " entity_spawn_rowid INTEGER NOT NULL," : "")
                        + " wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER"
                        + (table.equals("block") ? ", data INTEGER, action INTEGER" : "") + ")");
                    statement.executeUpdate("CREATE INDEX co_" + table + "_index ON co_" + table + "(wid,x,z,time)");
                }
                statement.executeUpdate("CREATE TABLE co_entity (id INTEGER PRIMARY KEY ASC, time INTEGER, data BLOB)");
                statement.executeUpdate("CREATE TABLE co_entity_spawn (id INTEGER PRIMARY KEY ASC, time INTEGER,"
                    + " block_rowid INTEGER, kill_rowid INTEGER, uuid TEXT UNIQUE, removed INTEGER)");
                statement.executeUpdate("CREATE UNIQUE INDEX co_entity_spawn_kill_rowid_index ON co_entity_spawn(kill_rowid)");
            }
            return database;
        }
        Path file = directory.resolve("database.duckdb");
        DuckDBConnection root = (DuckDBConnection) DriverManager.getConnection("jdbc:duckdb:" + file);
        TestDatabase database = new TestDatabase(engine, file, root, "co_", null);
        try (Statement statement = root.createStatement()) {
            for (String table : TABLES) {
                statement.executeUpdate("CREATE SEQUENCE co_" + table + "_rowid_seq START 1");
            }
            for (String table : new String[]{"block", "chat", "entity_container", "entity_interaction"}) {
                statement.executeUpdate("CREATE TABLE co_" + table + " (" + rowid(table) + ", time INTEGER, \"user\" INTEGER,"
                    + (table.startsWith("entity_") ? " entity_spawn_rowid INTEGER NOT NULL," : "")
                    + " wid INTEGER, x INTEGER, y INTEGER, z INTEGER, type INTEGER"
                    + (table.equals("block") ? ", data INTEGER, action TINYINT" : "") + ")");
            }
            statement.executeUpdate("CREATE TABLE co_entity (" + rowid("entity") + ", time INTEGER, data BLOB)");
            statement.executeUpdate("CREATE TABLE co_entity_spawn (" + rowid("entity_spawn") + ", time INTEGER,"
                + " block_rowid BIGINT, kill_rowid INTEGER, uuid VARCHAR UNIQUE, removed TINYINT, UNIQUE(kill_rowid))");
        }
        return database;
    }

    /**
     * The tables as CoreProtect creates them on MySQL, but for the columns
     * that purging doesn't read, under a prefix of this test JVM's own
     */
    private static TestDatabase createMySQL() throws SQLException {
        String env = System.getProperty("lpit.containers");
        Assumptions.assumeTrue(env != null && Files.isRegularFile(Path.of(env)),
            "No database containers; start them with scripts/lp db up");
        Properties containers = new Properties();
        try (Reader in = Files.newBufferedReader(Path.of(env), StandardCharsets.UTF_8)) {
            containers.load(in);
        } catch (IOException e) {
            throw new SQLException("Can't read " + env, e);
        }
        String prefix = "purge" + ProcessHandle.current().pid() % 100_000 + "_";
        TestDatabase database = new TestDatabase(Engine.MYSQL, null, null, prefix, containers);
        database.dropMySQLTables();
        String engine = " ENGINE=InnoDB DEFAULT CHARACTER SET utf8mb4";
        database.execute(
            "CREATE TABLE " + prefix + "block (rowid bigint NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid), time int,"
                + " user int, wid int, x int, y int, z int, type int, data int, action tinyint,"
                + " INDEX(wid,x,y,z,time))" + engine,
            "CREATE TABLE " + prefix + "chat (rowid int NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid), time int,"
                + " user int, wid int, x int, y int, z int, INDEX(time))" + engine,
            "CREATE TABLE " + prefix + "entity_container (rowid int NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid),"
                + " time int, user int, entity_spawn_rowid int NOT NULL, wid int, x int, y int, z int, type int,"
                + " INDEX(entity_spawn_rowid,time))" + engine,
            "CREATE TABLE " + prefix + "entity_interaction (rowid int NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid),"
                + " time int, user int, entity_spawn_rowid int NOT NULL, wid int, x int, y int, z int, type int,"
                + " INDEX(entity_spawn_rowid,time))" + engine,
            "CREATE TABLE " + prefix + "entity (rowid int NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid), time int,"
                + " data mediumblob)" + engine,
            "CREATE TABLE " + prefix + "entity_spawn (rowid int NOT NULL AUTO_INCREMENT, PRIMARY KEY(rowid),"
                + " time int, block_rowid bigint, kill_rowid int, uuid varchar(36), removed tinyint,"
                + " UNIQUE INDEX(uuid), UNIQUE INDEX " + prefix + "entity_spawn_kill_rowid_index(kill_rowid),"
                + " INDEX(time))" + engine);
        return database;
    }

    private void dropMySQLTables() throws SQLException {
        try (Connection connection = open(); Statement statement = connection.createStatement()) {
            for (String table : TABLES) {
                statement.executeUpdate("DROP TABLE IF EXISTS " + prefix + table);
            }
        }
    }

    private static String rowid(String table) {
        return "rowid " + (table.equals("block") ? "BIGINT" : "INTEGER") + " NOT NULL DEFAULT nextval('co_" + table + "_rowid_seq')";
    }

    Engine engine() {
        return engine;
    }

    /**
     * @return the prefix of the tables: {@code co_}, but on MySQL, one of
     *         this test JVM's own
     */
    String prefix() {
        return prefix;
    }

    Path file() {
        return file;
    }

    /**
     * @return a new connection, as CoreProtect would hand out
     */
    Connection open() throws SQLException {
        if (duckRoot != null) {
            return duckRoot.duplicate();
        }
        if (mysql != null) {
            return DriverManager.getConnection("jdbc:mysql://" + mysql.getProperty("MYSQL_HOST") + ":"
                    + mysql.getProperty("MYSQL_PORT") + "/" + mysql.getProperty("MYSQL_DATABASE"),
                mysql.getProperty("MYSQL_USERNAME"), mysql.getProperty("MYSQL_PASSWORD"));
        }
        return DriverManager.getConnection("jdbc:sqlite:" + file);
    }

    /**
     * Insert rows with the given rowids and times into a table that has
     * {@code time} and nothing else required.
     */
    void insert(String table, long[] rowids, long[] times) throws SQLException {
        String extra = table.startsWith("entity_") && !table.equals("entity_spawn") ? ", entity_spawn_rowid" : "";
        String extraValue = extra.isEmpty() ? "" : ", 0";
        try (Connection connection = open();
             PreparedStatement statement = connection.prepareStatement(
                 "INSERT INTO " + prefix + table + " (rowid, time" + extra + ") VALUES (?, ?" + extraValue + ")")) {
            connection.setAutoCommit(false);
            for (int i = 0; i < rowids.length; i++) {
                statement.setLong(1, rowids[i]);
                statement.setLong(2, times[i]);
                statement.addBatch();
            }
            statement.executeBatch();
            connection.commit();
        }
    }

    /**
     * Insert a row for every rowid from {@code first} to {@code last}, all
     * with the same time.
     */
    void insertRange(String table, long first, long last, long time) throws SQLException {
        String extra = table.startsWith("entity_") && !table.equals("entity_spawn") ? ", entity_spawn_rowid" : "";
        String extraValue = extra.isEmpty() ? "" : ", 0";
        if (engine == Engine.DUCKDB) {
            execute("INSERT INTO co_" + table + " (rowid, time" + extra + ") SELECT range, " + time + extraValue
                + " FROM range(" + first + ", " + (last + 1) + ")");
        } else if (engine == Engine.MYSQL) {
            long[] rowids = new long[(int) (last - first + 1)];
            long[] times = new long[rowids.length];
            for (int i = 0; i < rowids.length; i++) {
                rowids[i] = first + i;
                times[i] = time;
            }
            insert(table, rowids, times);
        } else {
            execute("WITH RECURSIVE r(x) AS (SELECT " + first + " UNION ALL SELECT x + 1 FROM r WHERE x < " + last + ")"
                + " INSERT INTO co_" + table + " (rowid, time" + extra + ") SELECT x, " + time + extraValue + " FROM r");
        }
    }

    /**
     * Run statements, such as inserts of specific rows.
     */
    void execute(String... sql) throws SQLException {
        try (Connection connection = open(); Statement statement = connection.createStatement()) {
            for (String each : sql) {
                statement.executeUpdate(each);
            }
        }
    }

    /**
     * @return the rowids of a table, in order
     */
    List<Long> rowids(String table) throws SQLException {
        return longs("SELECT rowid FROM " + prefix + table + " ORDER BY rowid");
    }

    /**
     * @return the first column of every row
     */
    List<Long> longs(String sql) throws SQLException {
        List<Long> values = new ArrayList<>();
        try (Connection connection = open(); Statement statement = connection.createStatement();
             ResultSet results = statement.executeQuery(sql)) {
            while (results.next()) {
                long value = results.getLong(1);
                values.add(results.wasNull() ? null : value);
            }
        }
        return values;
    }

    long count(String sql) throws SQLException {
        return longs(sql).get(0);
    }

    @Override
    public void close() throws SQLException {
        if (duckRoot != null) {
            duckRoot.close();
        }
        if (mysql != null) {
            dropMySQLTables();
        }
    }
}
