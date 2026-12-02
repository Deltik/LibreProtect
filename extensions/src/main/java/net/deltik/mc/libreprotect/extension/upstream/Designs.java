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

import net.deltik.mc.libreprotect.extension.upstream.reflect.Design;

/**
 * The designs of CoreProtect that replaced older ways, in one place.
 */
public final class Designs {

    /**
     * CoreProtect 25's multi-engine database layer, and the database
     * lifecycle that came with it: engine types instead of
     * {@code use-mysql}, DuckDB and ClickHouse, reload and purge claims, a
     * status for unfinished migrations, and connections it tracks. Its
     * traces come from every part of it, so that renaming one, or a class
     * together with the fields of its type, still shows the design, and no
     * way of CoreProtect 24 is taken on it: CoreProtect 25 keeps many of
     * CoreProtect 24's names, such as {@code Config.MYSQL}, with other
     * meanings.
     */
    public static final Design MULTI_ENGINE = Design.of("multi-engine database layer (CoreProtect 25)",
        Names.DATABASE_TYPE,
        Names.CONFIG_HANDLER + "#databaseType",
        Names.CONFIG + "#DATABASE_TYPE",
        Names.DATABASE_CONFIG_WRITER,
        Names.DUCKDB_DATABASE,
        Names.DUCKDB_RECOVERY,
        Names.CLICKHOUSE_DATABASE,
        Names.CLICKHOUSE_JDBC_CONFIG,
        Names.OPERATION_START_RESULT,
        Names.CONSUMER + "#beginDatabaseReload",
        Names.CONSUMER + "#claimBackgroundPurge",
        Names.CONSUMER + "#isPersistenceHalted",
        Names.CONFIG_HANDLER + "#shutdownDrainRunning",
        Names.DATABASE + "#DATABASE_LOCK_MIGRATION_INCOMPLETE",
        Names.DATABASE + "#awaitConnectionDrain",
        Names.PURGE_POLICY);

    /**
     * CoreProtect's lookup index of its ClickHouse data, which lookups by
     * player read instead of the events: its writer stamps every row of the
     * event table with its write version, which the table then requires,
     * and adds an index row beside each row of the tables that those lookups
     * search. A purge closes the index while it deletes, and CoreProtect
     * refuses to start while a purge that didn't complete is still deleting.
     * Databases from before it are upgraded in place when CoreProtect opens
     * them. LibreProtect writes ClickHouse through that writer, so it takes
     * the same way with or without the index; it relies on the index only
     * while CoreProtect has it. Its traces come from the index, the lookups
     * that read it, the upgrade's check of the older schema and the writer
     * registration that the index is owned by.
     */
    public static final Design CLICKHOUSE_LOOKUP_INDEX = Design.of("ClickHouse lookup index",
        Names.CLICKHOUSE_LOOKUP_INDEX,
        Names.CLICKHOUSE_LOOKUP,
        Names.CLICKHOUSE_SCHEMA + "#validateLegacyPhysicalSchema",
        Names.CLICKHOUSE_WRITER_REGISTRATION + "#schemaOwner");

    /**
     * CoreProtect's claims of its consumer's pause gate: lookups and the
     * consumer's batches claim {@code Consumer.isPaused} under one monitor,
     * and give it back so that it stays set only while maintenance, such as
     * a manual purge, pauses the consumer. Before them, each set and cleared
     * the flag itself, and one that cleared it ended a pause that someone
     * else held. Its traces come from the claims and the maintenance pause.
     */
    public static final Design PAUSE_CLAIMS = Design.of("consumer pause claims",
        Names.CONSUMER + "#claimLookupPause",
        Names.CONSUMER + "#tryClaimConsumerPause",
        Names.CONSUMER + "#releaseOperationPause",
        Names.CONSUMER + "#setMaintenancePaused");

    /**
     * CoreProtect's recovery of the ClickHouse lookup index after
     * maintenance: at startup, it opens the index again where this build or
     * an older one left it closed, and its purge, as the only installation
     * that uses the database, which the purge's need of
     * {@code database-lock} vouches for, first opens it wherever any
     * installation left it closed, such as one that stopped during a purge.
     * Its traces come from the exclusive purge and both recoveries.
     */
    public static final Design CLICKHOUSE_GATE_RECOVERY = Design.of("ClickHouse lookup gate recovery",
        Names.CLICKHOUSE_DATABASE + "#purgeExclusive",
        Names.CLICKHOUSE_LOOKUP_INDEX + "#recoverStale",
        Names.CLICKHOUSE_LOOKUP_INDEX + "#recoverStartup");

    /**
     * CoreProtect's lease on the lock row of a relational database, which it
     * claims by compare-and-set when it loads one and renews from a thread of
     * its own, refusing the unfinished migration's status, and which its
     * consumer's batches no longer write themselves while it's held. Its
     * traces come from the lease and the database's claim and check of it.
     */
    public static final Design RELATIONAL_LEASES = Design.of("relational database lock leases",
        Names.RELATIONAL_DATABASE_LOCK,
        Names.DATABASE + "#claimRelationalDatabaseLock",
        Names.DATABASE + "#hasActiveRelationalLock");

    /**
     * CoreProtect's runtime lifecycle, which coordinates its readiness, its
     * maintenance claims and reopens of its database, after a failure with
     * the settings of its last snapshot of them. It gates reads: lookups,
     * inspections and API reads each take a read lease, which maintenance,
     * a background purge claim included, refuses while it's held, or waits
     * for reads to drain. Its traces come from the runtime, its snapshot of
     * the settings, its check of whether only reads keep a purge from
     * starting, and the plugin's accessor of it.
     */
    public static final Design RUNTIME = Design.of("runtime lifecycle",
        Names.CORE_PROTECT_RUNTIME,
        Names.CORE_PROTECT_RUNTIME + "#setInitialSnapshot",
        Names.CORE_PROTECT_RUNTIME + "#isLegacyPurgeBlockedOnlyByReads",
        Names.CONFIG_HANDLER + "#captureReloadSnapshot",
        Names.CORE_PROTECT + "#getRuntime");

    /**
     * CoreProtect's build versions, which keep the pre-release of its own
     * version, such as {@code 2.25.0-dev} for a development build, and which
     * it records in its database and compares, a pre-release lower than its
     * release: a database whose version is the release refuses the
     * pre-release's build. Its traces come from the version, CoreProtect's
     * own, and what it takes the pre-release from: its raw version and its
     * build metadata.
     */
    public static final Design BUILD_VERSIONS = Design.of("build versions",
        Names.BUILD_VERSION,
        Names.PATCH + "#currentPluginBuildVersion",
        Names.VERSION_UTILS + "#getRawPluginVersion",
        Names.BUILD_METADATA);

    /**
     * CoreProtect's keeping of the rows that live tracked entities refer to:
     * its purge keeps the {@code block} row of a live entity's spawn, the
     * kill row and the {@code entity} row of one that a rollback brought
     * back, however old, so that its lookups and rollbacks still find the
     * entity. Before it, its purge removed them, and then forgot the links.
     * Its traces come from the conditions that keep them.
     */
    public static final Design LIVE_ENTITY_ROWS = Design.of("purge's keeping of live tracked entities' rows",
        Names.PURGE_FILTER + "#activeBlockNotExists",
        Names.PURGE_FILTER + "#activeEntityNotExists");

    /**
     * CoreProtect's isolation of ClickHouse datasets, its schema 6: each row
     * of its tables names the dataset that it belongs to and the producer,
     * the writer of one dataset, that wrote it; its read of the row ID
     * high-water marks takes them from the namespace's storage metadata and
     * refuses a namespace that another dataset or producer wrote; the rows of
     * its lookup index stay under the family of the table that they index;
     * and an installation that uses the database alone, with
     * {@code database-lock} on, holds a catalog lock on the namespace.
     * Databases from before it are upgraded in place when CoreProtect opens
     * them. Its traces come from the producer identity, the catalog lock and
     * the upgrade.
     */
    public static final Design CLICKHOUSE_DATASETS = Design.of("ClickHouse dataset isolation (schema 6)",
        Names.CLICKHOUSE_STORAGE_IDENTITY + "#producerIdFor",
        Names.CLICKHOUSE_CATALOG_LOCK,
        Names.CLICKHOUSE_SCHEMA_UPGRADE,
        Names.CLICKHOUSE_SCHEMA + "#V5");

    private Designs() {
    }
}
