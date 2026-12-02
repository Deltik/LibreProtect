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

import net.deltik.mc.libreprotect.extension.common.Engine;
import net.deltik.mc.libreprotect.extension.upstream.clickhouse.ClickHouseApi;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Choice;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Upstream;
import net.deltik.mc.libreprotect.testutil.AssumeCapability;
import net.deltik.mc.libreprotect.testutil.CoreProtectFixture;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.sql.Connection;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * CoreProtect 25 keeps many names of CoreProtect 24 with other meanings, so
 * none of CoreProtect 24's ways may be taken on it, however much of its
 * design is renamed: they only run on an upstream without any trace of it.
 */
class NewerDesignTest {

    private static final boolean MULTI_ENGINE = Designs.MULTI_ENGINE.isIn(Upstream.coreProtect());

    @RegisterExtension
    final CoreProtectFixture coreProtect = new CoreProtectFixture();

    private static final List<Capability<?>> WITH_OLDER_WAYS = List.of(ActiveDatabase.CAPABILITY,
        Schema.CAPABILITY, IncompleteMarks.CAPABILITY, PurgeTables.CAPABILITY, Leases.CAPABILITY);

    @Test
    @DisplayName("should know CoreProtect 25 by every one of its traces, and CoreProtect 24 by none")
    void traces() {
        // A reviewed CoreProtect has all or none; a renamed trace leaves the design known by the others
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.MULTI_ENGINE.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should know ClickHouse's lookup index by every one of its traces, and CoreProtect 24 by none")
    void lookupIndexTraces() {
        // The reviewed CoreProtect 25 has the index, and CoreProtect 24 has no ClickHouse
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.CLICKHOUSE_LOOKUP_INDEX.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should rely on ClickHouse's lookup index while any one trace of it is left, and not before it")
    void lookupIndexRelies() {
        AssumeCapability.strategy("clickhouse.writes", "compatibility-rows");
        assumeTrue(Designs.CLICKHOUSE_LOOKUP_INDEX.isIn(Upstream.coreProtect()), "needs ClickHouse's lookup index");
        Capabilities renamed = Capabilities.probe(Upstream.coreProtect().hiding(
            Names.CLICKHOUSE_LOOKUP_INDEX + "#append", Names.CLICKHOUSE_LOOKUP_INDEX + "#recover"));
        // With isolated datasets, index rows and their recovery take the batch's ordinal and the dataset
        boolean datasets = Designs.CLICKHOUSE_DATASETS.isIn(Upstream.coreProtect());

        assertEquals("CoreProtect has no ClickHouseLookupIndex.append(ClickHouseRowBinaryBuffer, ClickHouseFamily,"
            + (datasets ? " int, int, boolean)" : " int, boolean)"), renamed.get(ClickHouseApi.WRITES).reason());
        // Reading ClickHouse doesn't write the index
        assertEquals("migration-reads", renamed.get(ClickHouseApi.READS).strategy());
        assertEquals("CoreProtect has no ClickHouseLookupIndex.recover(Connection, String, String, UUID"
            + (datasets ? ", UUID, UUID)" : ")"), renamed.get(PurgeEngine.CLICKHOUSE).reason());

        // As before the index, which had nothing of it to rely on
        Capabilities before = Capabilities.probe(Upstream.coreProtect().hiding(
            Designs.CLICKHOUSE_LOOKUP_INDEX.traces().toArray(new String[0])));
        assertEquals("compatibility-rows", before.get(ClickHouseApi.WRITES).strategy());
        assertEquals("retention", before.get(PurgeEngine.CLICKHOUSE).strategy());
    }

    @Test
    @DisplayName("should know ClickHouse's lookup gate recovery by every one of its traces, and CoreProtect 24 by none")
    void gateRecoveryTraces() {
        // The reviewed CoreProtect 25 has it
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.CLICKHOUSE_GATE_RECOVERY.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should purge ClickHouse as the only installation while any one trace of gate recovery is left")
    void gateRecoveryAnyTrace() {
        AssumeCapability.strategy("auto-purge.engine.clickhouse", "retention");
        assumeTrue(Designs.CLICKHOUSE_GATE_RECOVERY.isIn(Upstream.coreProtect()),
            "needs ClickHouse's lookup gate recovery");
        // With isolated datasets, the recoveries take the dataset, and the writer registration
        boolean datasets = Designs.CLICKHOUSE_DATASETS.isIn(Upstream.coreProtect());
        Map<String, String> missing = Map.of(
            Names.CLICKHOUSE_DATABASE + "#purgeExclusive",
            "CoreProtect has no ClickHouseDatabase.purgeExclusive(long, long, int, List, boolean)",
            Names.CLICKHOUSE_LOOKUP_INDEX + "#recoverStale",
            "CoreProtect has no ClickHouseLookupIndex.recoverStale(Connection, String, String"
                + (datasets ? ", UUID, UUID, ClickHouseWriterRegistration)" : ")"),
            Names.CLICKHOUSE_LOOKUP_INDEX + "#recoverStartup",
            "CoreProtect has no ClickHouseLookupIndex.recoverStartup(Connection, String, String, UUID, UUID"
                + (datasets ? ", UUID, UUID, ClickHouseWriterRegistration)" : ")"));
        assertEquals(Designs.CLICKHOUSE_GATE_RECOVERY.traces().size(), missing.size());
        for (Map.Entry<String, String> trace : missing.entrySet()) {
            Choice<?> without = Capabilities.probe(Upstream.coreProtect().hiding(trace.getKey()))
                .get(PurgeEngine.CLICKHOUSE);
            assertEquals(trace.getValue(), without.reason(), trace::getKey);
        }

        // Without any, the purge before it is tried, which here fails only on the retention's older shape; with
        // isolated datasets, which came after it, there's no going back to it
        Choice<?> before = Capabilities.probe(Upstream.coreProtect().hiding(
            Designs.CLICKHOUSE_GATE_RECOVERY.traces().toArray(new String[0]))).get(PurgeEngine.CLICKHOUSE);
        assertEquals(datasets ? "CoreProtect has no ClickHouseDatabase.purgeExclusive(long, long, int, List, boolean)"
            : "CoreProtect has no ClickHouseRetention.purge(long, long, int, List, boolean)", before.reason());
    }

    @Test
    @DisplayName("should know ClickHouse's dataset isolation by every one of its traces, and CoreProtect 24 by none")
    void datasetsTraces() {
        // The reviewed CoreProtect 25 has it
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.CLICKHOUSE_DATASETS.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should know CoreProtect's relational lock leases by every one of their traces, and CoreProtect 24 by"
        + " none")
    void relationalLeasesTraces() {
        // The reviewed CoreProtect 25 has them
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.RELATIONAL_LEASES.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should know CoreProtect's build versions by every one of their traces, and CoreProtect 24 by none")
    void buildVersionsTraces() {
        // The reviewed CoreProtect 25 has them
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.BUILD_VERSIONS.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should know CoreProtect's keeping of live tracked entities' rows by every one of its traces, and"
        + " CoreProtect 24 by none")
    void liveEntityRowsTraces() {
        // The reviewed CoreProtect 25 has it
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.LIVE_ENTITY_ROWS.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should rely on CoreProtect's keeping of live tracked entities' rows while any one trace of it is"
        + " left, and not before it")
    void liveEntityRowsRelies() {
        AssumeCapability.strategy("auto-purge.tables", "purge-policy");
        assumeTrue(Designs.LIVE_ENTITY_ROWS.isIn(Upstream.coreProtect()),
            "needs CoreProtect's keeping of live tracked entities' rows");
        Choice<?> without = Capabilities.probe(Upstream.coreProtect().hiding(Names.PURGE_FILTER + "#deleteCondition"))
            .get(PurgeTables.CAPABILITY);
        assertEquals("CoreProtect has no PurgeFilter.deleteCondition(String, String)", without.reason());

        Choice<?> before = Capabilities.probe(Upstream.coreProtect().hiding(
            Designs.LIVE_ENTITY_ROWS.traces().toArray(new String[0]))).get(PurgeTables.CAPABILITY);
        assertEquals("purge-policy", before.strategy(), before::toString);
    }

    @Test
    @DisplayName("should know CoreProtect's runtime lifecycle by every one of its traces, and CoreProtect 24 by none")
    void runtimeTraces() {
        // The reviewed CoreProtect 25 has them
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.RUNTIME.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should check CoreProtect's reads before a claim while any one trace of its runtime lifecycle is left")
    void runtimeAnyTrace() {
        AssumeCapability.strategy("auto-purge.coordination", "background-claims");
        assumeTrue(Designs.RUNTIME.isIn(Upstream.coreProtect()), "needs CoreProtect's runtime lifecycle");
        String check = Names.CORE_PROTECT_RUNTIME.replace('.', '/') + "#isLegacyPurgeBlockedOnlyByReads()Z";
        List<String> traces = Designs.RUNTIME.traces();
        for (String kept : traces) {
            List<String> hidden = new ArrayList<>(traces);
            hidden.remove(kept);
            // A member that's left keeps its class
            hidden.removeIf(trace -> kept.startsWith(trace + "#"));
            Choice<?> leases = Capabilities.probe(Upstream.coreProtect().hiding(hidden.toArray(new String[0])))
                .get(Leases.CAPABILITY);
            // Claims either check the reads first or aren't taken at all
            assertTrue(!leases.isAvailable() || leases.reportLines().stream().anyMatch(line -> line.contains(check)),
                () -> "took " + leases.strategy() + " without checking reads, with only " + kept + " left");
        }

        Choice<?> before = Capabilities.probe(Upstream.coreProtect().hiding(traces.toArray(new String[0])))
            .get(Leases.CAPABILITY);
        assertEquals("background-claims", before.strategy(), before::toString);
        assertTrue(before.reportLines().stream().noneMatch(line -> line.contains(check)), before::toString);
    }

    @Test
    @DisplayName("should know pause claims by every one of their traces, and CoreProtect 24 by none")
    void pauseClaimsTraces() {
        // The reviewed CoreProtect 25 has them
        AssumeCapability.reviewedUpstream();
        Upstream upstream = Upstream.coreProtect();
        for (String trace : Designs.PAUSE_CLAIMS.traces()) {
            assertEquals(MULTI_ENGINE, upstream.has(trace), trace);
        }
    }

    @Test
    @DisplayName("should not set the consumer's gate itself while any one trace of pause claims is left")
    void pauseClaimsAnyTrace() {
        AssumeCapability.strategy("consumer.gate", "pause-claims");
        List<String> traces = Designs.PAUSE_CLAIMS.traces();
        for (String kept : traces) {
            List<String> hidden = new ArrayList<>(traces);
            hidden.remove(kept);
            Choice<?> gate = Capabilities.probe(Upstream.coreProtect().hiding(hidden.toArray(new String[0])))
                .get(ConsumerGate.CAPABILITY);
            assertFalse(gate.isAvailable(), () -> "took " + gate.strategy() + " with only " + kept + " left");
        }

        // Without any, the older way is tried, and here fails only on the newer shape of the consumer's pause loop
        Choice<?> before = Capabilities.probe(Upstream.coreProtect().hiding(traces.toArray(new String[0])))
            .get(ConsumerGate.CAPABILITY);
        assertEquals("pause-flags: CoreProtect has no Consumer.pauseConsumer(int)", before.rejected().get(1));
    }

    @Test
    @DisplayName("should not take CoreProtect 24's ways when CoreProtect 25 renames its engine types")
    void renamedEngineTypes() throws Exception {
        AssumeCapability.strategy("database.selector", "database-type");
        // As if DatabaseType and its field became StorageEngine and storageEngine
        Upstream renamed = Upstream.coreProtect().hiding(Names.DATABASE_TYPE, Names.CONFIG_HANDLER + "#databaseType");
        Capabilities capabilities = Capabilities.probe(renamed);
        Choice<ActiveDatabase> selector = capabilities.get(ActiveDatabase.CAPABILITY);
        Choice<Schema> schema = capabilities.get(Schema.CAPABILITY);

        assertEquals("unavailable", selector.strategy(), selector::toString);
        assertEquals("CoreProtect has no ConfigHandler.databaseType", selector.reason());
        assertEquals(List.of("database-type: CoreProtect has no ConfigHandler.databaseType",
            "use-mysql: CoreProtect has Config.DATABASE_TYPE, part of its multi-engine database layer (CoreProtect 25),"
                + " which replaced use-mysql"), selector.rejected());
        assertEquals("unavailable", schema.strategy(), schema::toString);
        assertTrue(schema.rejected().get(1).startsWith("by-use-mysql: CoreProtect has Config.DATABASE_TYPE, part of"
            + " its multi-engine database layer"), schema.rejected().toString());
        // With DuckDB active, CoreProtect 24's way would have seen SQLite
        coreProtect.useEngine(Engine.DUCKDB);
        assertEquals(Engine.DUCKDB, Capabilities.current().require(ActiveDatabase.CAPABILITY).activeEngine());
    }

    @Test
    @DisplayName("should not take CoreProtect 24's ways while any one trace of CoreProtect 25 is left")
    void anyTrace() {
        AssumeCapability.strategy("database.selector", "database-type");
        List<String> traces = Designs.MULTI_ENGINE.traces();
        for (String kept : traces) {
            List<String> hidden = new ArrayList<>(traces);
            hidden.remove(kept);
            Capabilities capabilities = Capabilities.probe(Upstream.coreProtect().hiding(hidden.toArray(new String[0])));
            for (Capability<?> capability : WITH_OLDER_WAYS) {
                Choice<?> choice = capabilities.get(capability);
                assertFalse(choice.isAvailable() && !choice.strategy().equals(Capabilities.current()
                    .get(capability).strategy()), () -> capability + " took " + choice.strategy() + " with only "
                    + kept + " left");
            }
        }
    }

    @Test
    @DisplayName("should need what CoreProtect 25 brought, rather than behave like CoreProtect 24 without it")
    void newerMembers() {
        AssumeCapability.strategy("database.selector", "database-type");
        Capabilities capabilities = Capabilities.probe(Upstream.coreProtect().hiding(
            Names.CONSUMER + "#isPersistenceHalted", Names.CONFIG_HANDLER + "#shutdownDrainRunning"));

        assertEquals("CoreProtect has no Database.awaitConnectionDrain(long)",
            Capabilities.probe(Upstream.coreProtect().hiding(Names.DATABASE + "#awaitConnectionDrain"))
                .get(Leases.CAPABILITY).reason());
        assertEquals("CoreProtect has no Consumer.isPersistenceHalted()",
            capabilities.get(ConsumerGate.CAPABILITY).reason());
        assertEquals("CoreProtect has no ConfigHandler.shutdownDrainRunning",
            capabilities.get(Flags.CAPABILITY).reason());
    }

    @Test
    @DisplayName("should need the behavior it relies on from CoreProtect 25 rather than drop it quietly")
    void newerRelies() {
        AssumeCapability.strategy("database.selector", "database-type");
        AssumeCapability.reviewedUpstream();
        assertEquals("CoreProtect has no Consumer.processConsumerBatch(int, boolean)", Capabilities.probe(
            Upstream.coreProtect().hiding(Names.CONSUMER + "#processConsumerBatch")).get(ConsumerGate.CAPABILITY)
            .reason());

        Capabilities capabilities = Capabilities.probe(Upstream.coreProtect().hiding(
            Names.DUCKDB_DATABASE + "#createTables"));
        assertEquals("CoreProtect has no DuckDBDatabase.createTables(String, Connection, boolean)",
            capabilities.get(CoreProtectMigration.target(Engine.DUCKDB)).reason());
        // Only DuckDB targets rely on DuckDB's tables, not CoreProtect's schema code for every engine
        assertEquals("by-engine-type", capabilities.get(Schema.CAPABILITY).strategy());
        assertEquals("jdbc", capabilities.get(CoreProtectMigration.target(Engine.SQLITE)).strategy());
        assertEquals("jdbc", capabilities.get(CoreProtectMigration.target(Engine.MYSQL)).strategy());
    }

    @Test
    @DisplayName("should take an older way on CoreProtect 24 even though the newer way looked up a class both have")
    void sharedClasses() {
        AssumeCapability.reviewedUpstream();
        Choice<String> choice = Choice.first(Upstream.coreProtect(), "test.drain",
            Choice.way("drain", "CoreProtect 25's connection drain", Designs.MULTI_ENGINE, u -> {
                u.type(Names.DATABASE).staticMethod("awaitConnectionDrain", boolean.class, long.class);
                return "drain";
            }),
            Choice.way("no-drain", "CoreProtect 24's untracked connections", u -> {
                u.type(Names.DATABASE).staticMethod("getConnection", Connection.class, boolean.class, int.class);
                return "no-drain";
            }));

        assertEquals(MULTI_ENGINE ? "drain" : "no-drain", choice.strategy(), choice.rejected()::toString);
    }

    @Test
    @DisplayName("should not call DuckDB writes absent when CoreProtect 25 renames and moves its DuckDB classes")
    void movedDuckDB() {
        AssumeCapability.strategy("migrate-db.duckdb-writes", "appender");
        // As if DatabaseType became StorageEngine and DuckDB's classes moved to a package of their own
        Capabilities capabilities = Capabilities.probe(Upstream.coreProtect().hiding(Names.DATABASE_TYPE,
            Names.DUCKDB_DATABASE, Names.DUCKDB_RECOVERY));

        // Not absent, since CoreProtect still has its multi-engine design; only unavailable with the migrations
        // that write DuckDB, which need DatabaseType
        Choice<DuckDBWrites> writes = capabilities.get(DuckDBWrites.CAPABILITY);
        assertEquals("unavailable", writes.strategy());
        assertEquals(capabilities.get(MigrationProtocol.CAPABILITY).reason(), writes.reason());
        assertEquals("CoreProtect has no class DuckDBRecovery", capabilities.get(Hooks.DUCKDB_RECOVERY).reason());
        assertEquals("unavailable", capabilities.get(Schema.CAPABILITY).strategy());
    }

    @Test
    @DisplayName("should take CoreProtect 24's ways on CoreProtect 24")
    void olderWays() {
        assumeFalse(MULTI_ENGINE, "needs CoreProtect 24");
        AssumeCapability.reviewedUpstream();
        for (Capability<?> capability : WITH_OLDER_WAYS) {
            Choice<?> choice = Capabilities.current().get(capability);
            assertTrue(choice.isAvailable(), choice::toString);
            assertEquals(1, choice.rejected().size(), choice::toString);
        }
    }
}
