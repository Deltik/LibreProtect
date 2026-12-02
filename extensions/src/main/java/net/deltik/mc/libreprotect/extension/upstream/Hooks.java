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

import net.deltik.mc.libreprotect.extension.upstream.reflect.Choice;
import net.deltik.mc.libreprotect.extension.upstream.reflect.InstanceMethod;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Missing;
import net.deltik.mc.libreprotect.extension.upstream.reflect.StaticField;
import net.deltik.mc.libreprotect.extension.upstream.reflect.StaticMethod;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Upstream;
import net.deltik.mc.libreprotect.extension.upstream.reflect.UpstreamClass;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Small steps around database maintenance, each a capability of its own,
 * so that one upstream reshaped leaves the others working.
 *
 * <p>The counter of purged rows and the lock heartbeat are in every
 * CoreProtect that LibreProtect knows, so one that lacks them renamed them,
 * and they're unavailable, never absent; their steps are harmless to skip.
 * The others belong to CoreProtect 25's multi-engine layer, which needs
 * them: absent before it, and unavailable if it lacks them.
 */
public final class Hooks {

    public static final Capability<AutoPurgeCounter> AUTO_PURGE_COUNTER = Capability.of("hook.auto-purge-counter",
        Choice.way("rows-purged", "CoreProtect's count of rows that automatic purges removed",
            AutoPurgeCounter::new));

    public static final Capability<LockHeartbeat> LOCK_HEARTBEAT = Capability.of("hook.lock-heartbeat",
        Choice.way("last-lock-update", "CoreProtect's time of its last database lock update", LockHeartbeat::new));

    public static final Capability<EntitySpawnVerification> ENTITY_SPAWN_VERIFICATION = Capability.of(
        "hook.entity-spawn-verification",
        Choice.way("invalidate", "CoreProtect's check of tracked entities against the database",
            EntitySpawnVerification::new));

    public static final Capability<DuckDBRecovery> DUCKDB_RECOVERY = Capability.of("hook.duckdb-recovery",
        Choice.way("recovery-requests", "CoreProtect's recovery of its DuckDB database after a failure",
            DuckDBRecovery::new));

    public static final Capability<PurgeWorker> PURGE_WORKER = Capability.of("hook.purge-worker",
        Choice.way("worker-running", "CoreProtect's sign of a manual purge still at work", PurgeWorker::new));

    public static final Capability<ReloadSnapshot> RELOAD_SNAPSHOT = Capability.of("hook.reload-snapshot",
        Choice.way("runtime-snapshot", "CoreProtect's snapshot of the database settings that it reopens its"
            + " database with after a failure", ReloadSnapshot::new));

    private Hooks() {
    }

    /**
     * {@code ConfigHandler.autoPurgeRowsPurged}, which CoreProtect's status shows.
     */
    public static final class AutoPurgeCounter {
        private final StaticField counter;

        private AutoPurgeCounter(Upstream upstream) throws Missing {
            counter = upstream.type(Names.CONFIG_HANDLER).staticField("autoPurgeRowsPurged", AtomicLong.class);
        }

        /**
         * Count rows that an automatic purge removed.
         */
        public void add(long rows) {
            Object value = counter.get();
            if (value instanceof AtomicLong) {
                ((AtomicLong) value).addAndGet(rows);
            }
        }
    }

    /**
     * {@code Process.lastLockUpdate}, the time the consumer last wrote the
     * database lock's heartbeat. Where CoreProtect holds a lease on the lock
     * instead ({@link Designs#RELATIONAL_LEASES}), the lease writes it, and
     * sets that time itself, which recovering DuckDB reads.
     */
    public static final class LockHeartbeat {
        private final StaticField lastLockUpdate;
        /** Absent before leases */
        private final StaticMethod<Boolean, RuntimeException> leased;

        private LockHeartbeat(Upstream upstream) throws Missing {
            lastLockUpdate = upstream.type(Names.PROCESS).writableStaticField("lastLockUpdate", int.class);
            leased = upstream.type(Names.DATABASE).staticMethodSince(Designs.RELATIONAL_LEASES,
                "hasActiveRelationalLock", boolean.class);
            if (leased.exists()) {
                upstream.relyOn("says whether CoreProtect holds a lease on the active database's lock row, which"
                    + " renews it from a thread of its own, while the consumer writes the lock itself only without"
                    + " one", leased);
            }
        }

        /**
         * Make the consumer write the heartbeat at its next batch, such as to
         * a database it was just switched to, unless a lease writes it.
         */
        public void reset() {
            if (leased.exists() && leased.call()) {
                return;
            }
            lastLockUpdate.setInt(0);
        }
    }

    /**
     * {@code CoreProtectRuntime}'s last snapshot of the database settings,
     * which it reopens its database with after a failure, such as DuckDB's,
     * and which only its own reloads and its start take. After a migration
     * switches CoreProtect to the target, the snapshot must be the target's,
     * or such a reopen would go back to the source. Absent before the
     * runtime.
     */
    public static final class ReloadSnapshot {
        private final StaticMethod<?, RuntimeException> active;
        private final InstanceMethod<Void, RuntimeException> set;
        private final StaticMethod<?, RuntimeException> capture;

        private ReloadSnapshot(Upstream upstream) throws Missing {
            Designs.RUNTIME.requireIn(upstream);
            UpstreamClass runtime = upstream.type(Names.CORE_PROTECT_RUNTIME);
            UpstreamClass snapshot = upstream.type(Names.CONFIG_HANDLER + "$ReloadSnapshot");
            active = runtime.staticMethod("active", runtime.type());
            set = runtime.method("setInitialSnapshot", void.class, snapshot.type());
            capture = upstream.type(Names.CONFIG_HANDLER).staticMethod("captureReloadSnapshot", snapshot.type());
            upstream.relyOn("captures the database settings that CoreProtect uses now, such as its database type,"
                + " table prefix and database files", capture);
            upstream.relyOn("replaces the runtime's last snapshot of the database settings", Names.CORE_PROTECT_RUNTIME,
                "setInitialSnapshot(L" + Names.CONFIG_HANDLER.replace('.', '/') + "$ReloadSnapshot;)V");
            upstream.relyOn("reopens the database after a failure, such as DuckDB's, with the settings of the"
                + " runtime's last snapshot, which only its own reloads and its start take", Names.CORE_PROTECT_RUNTIME,
                "executeReload(ZZLorg/bukkit/command/CommandSender;)L" + Names.CORE_PROTECT_RUNTIME.replace('.', '/')
                    + "$ReloadOutcome;");
        }

        /**
         * Make the database settings that CoreProtect uses now the ones that
         * it reopens its database with after a failure.
         */
        public void refresh() {
            set.call(active.call(), capture.call());
        }
    }

    /**
     * {@code EntitySpawnTracking.invalidateDatabaseVerification()}.
     */
    public static final class EntitySpawnVerification {
        private final StaticMethod<Void, RuntimeException> invalidate;

        private EntitySpawnVerification(Upstream upstream) throws Missing {
            Designs.MULTI_ENGINE.requireIn(upstream);
            invalidate = upstream.type(Names.ENTITY_SPAWN_TRACKING).staticMethod("invalidateDatabaseVerification",
                void.class);
        }

        /**
         * Make CoreProtect check again which tracked entities still have a
         * row, after rows were removed or the database changed.
         */
        public void invalidate() {
            invalidate.call();
        }
    }

    /**
     * {@code DuckDBRecovery}, which reopens DuckDB after a failure.
     */
    public static final class DuckDBRecovery {
        private final StaticMethod<Boolean, RuntimeException> pending;
        private final StaticMethod<Void, RuntimeException> reset;

        private DuckDBRecovery(Upstream upstream) throws Missing {
            Designs.MULTI_ENGINE.requireIn(upstream);
            UpstreamClass recovery = upstream.type(Names.DUCKDB_RECOVERY);
            pending = recovery.staticMethod("isPending", boolean.class);
            reset = recovery.staticMethod("reset", void.class);
        }

        public boolean pending() {
            return pending.call();
        }

        /**
         * Forget a recovery that was asked for, such as after switching to
         * another database.
         */
        public void reset() {
            reset.call();
        }
    }

    /**
     * {@code PurgeCommand.isPurgeWorkerRunning()}: a manual purge keeps its
     * worker running after {@code purgeRunning} clears.
     */
    public static final class PurgeWorker {
        private final StaticMethod<Boolean, RuntimeException> running;

        private PurgeWorker(Upstream upstream) throws Missing {
            Designs.MULTI_ENGINE.requireIn(upstream);
            running = upstream.type(Names.PURGE_COMMAND).staticMethod("isPurgeWorkerRunning", boolean.class);
            upstream.relyOn("says whether a manual purge's worker is still running, from when it claims its purge"
                + " until it's done", running);
        }

        public boolean running() {
            return running.call();
        }
    }
}
