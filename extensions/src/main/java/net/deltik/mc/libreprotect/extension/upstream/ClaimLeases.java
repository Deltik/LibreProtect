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

import net.deltik.mc.libreprotect.LibreProtectLogger;
import net.deltik.mc.libreprotect.extension.purge.CooperativeGate;
import net.deltik.mc.libreprotect.extension.purge.Lease;
import net.deltik.mc.libreprotect.extension.purge.PurgeContext;
import net.deltik.mc.libreprotect.extension.purge.StopReason;
import net.deltik.mc.libreprotect.extension.upstream.reflect.InstanceMethod;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Missing;
import net.deltik.mc.libreprotect.extension.upstream.reflect.StaticMethod;
import net.deltik.mc.libreprotect.extension.upstream.reflect.Upstream;
import net.deltik.mc.libreprotect.extension.upstream.reflect.UpstreamClass;

import java.sql.Connection;
import java.util.function.BooleanSupplier;

/**
 * CoreProtect 25's background purge claims: each unit of work claims a
 * background purge, which makes manual purges, rollbacks and reloads wait,
 * and releases it on the same thread right after. CoreProtect's shutdown
 * waits for a claim to be released, so stopping doesn't wait. A claim
 * refused because a manual purge is running is the only sign of one, and
 * stops the purge; one refused for a rollback or reload waits and retries.
 * An exclusive claim also takes CoreProtect's database write lock, which
 * the consumer and every new connection wait for, and waits for open
 * connections to close.
 *
 * <p>On SQLite, each unit of work also holds the consumer's pause gate,
 * taken only while the claim is held, so that shutdown, which waits for the
 * claim, never finds the gate held.
 *
 * <p>Where CoreProtect gates its reads on maintenance ({@link Designs#RUNTIME}),
 * a claim also makes it refuse lookups, inspections and API reads, rather
 * than let them wait, for as long as it's held, and claiming waits up to 5
 * seconds for the reads already open to end, refusing new ones meanwhile.
 * So while CoreProtect's reads alone keep a claim from starting, a unit of
 * work waits without claiming, as the purge does for anything else that
 * keeps the database busy, and claims anyway only once they have for
 * {@value #READS_YIELD_MILLIS} ms; then, for {@value #READS_COOLDOWN_MILLIS}
 * ms, units of work claim without waiting for reads, so that reads that
 * never stop slow each unit of work down by no more than CoreProtect's own
 * wait for them.
 */
final class ClaimLeases extends Leases {

    /** How long CoreProtect's reads may keep a unit of work from claiming before it claims anyway */
    static final long READS_YIELD_MILLIS = 30_000;
    /** How long units of work claim without waiting for reads, once they claimed anyway */
    static final long READS_COOLDOWN_MILLIS = 60_000;

    /** How long a unit of work waits, before claiming, for the consumer or a lookup to let go of the gate */
    private static final long GATE_WAIT_MILLIS = 10_000;
    /** How long a unit of work holding a claim waits for the gate */
    private static final long CLAIMED_GATE_WAIT_MILLIS = 250;
    /** How long an exclusive claim waits for other connections to close; everything else waits meanwhile */
    private static final long DRAIN_WAIT_MILLIS = 250;

    private final StaticMethod<?, RuntimeException> claim;
    private final StaticMethod<Void, RuntimeException> release;
    private final StaticMethod<Boolean, InterruptedException> awaitDrain;
    private final StaticMethod<Connection, RuntimeException> connection;
    private final CooperativeGate gate;
    /** Where CoreProtect gates its reads, whether only they keep a claim from starting now; else {@code null} */
    private final BooleanSupplier blockedOnlyByReads;
    private final ReadsYield readsYield = new ReadsYield(READS_YIELD_MILLIS * 1_000_000L,
        READS_COOLDOWN_MILLIS * 1_000_000L);

    ClaimLeases(Upstream upstream) throws Missing {
        UpstreamClass consumer = upstream.type(Names.CONSUMER);
        claim = consumer.staticMethod("claimBackgroundPurge", Object.class, boolean.class);
        upstream.type(claim.returnType()).asEnum().require(StartResult.Kind.STARTED.name());
        release = consumer.staticMethod("releaseBackgroundPurge", void.class);
        UpstreamClass database = upstream.type(Names.DATABASE);
        awaitDrain = database.staticMethod("awaitConnectionDrain", boolean.class, long.class)
            .throwing(InterruptedException.class);
        connection = database.staticMethod("getConnection", Connection.class, boolean.class, int.class);
        gate = gate(upstream);

        if (Designs.RUNTIME.isIn(upstream)) {
            UpstreamClass runtime = upstream.type(Names.CORE_PROTECT_RUNTIME);
            StaticMethod<?, RuntimeException> active = runtime.staticMethod("active", Object.class);
            InstanceMethod<Boolean, RuntimeException> readsOnly = runtime.method("isLegacyPurgeBlockedOnlyByReads",
                boolean.class);
            upstream.relyOn("gives the runtime of the CoreProtect that's running, whose claims and reads the"
                + " consumer's claims check", active);
            upstream.relyOn("tells whether only open reads, such as lookups, keep a background purge claim from"
                + " starting now, which claimBackgroundPurge would wait for while it refuses new ones",
                Names.CORE_PROTECT_RUNTIME, "isLegacyPurgeBlockedOnlyByReads()Z");
            blockedOnlyByReads = () -> readsOnly.call(active.call());
            upstream.relyOn("refuses while shutdown has begun, or a manual purge, a rollback or its pending"
                + " publications, a database reload or reopen, or a persistence halt is on, and waits up to 5"
                + " seconds for CoreProtect's open reads to end, refusing new ones meanwhile; otherwise marks a"
                + " background purge running, which those refuse to start alongside, and while it's held CoreProtect"
                + " refuses lookups, inspections and API reads instead of letting them wait; with true, it also"
                + " takes the database write lock on the calling thread, which connections and the consumer's"
                + " batches wait for", claim);
        } else {
            blockedOnlyByReads = null;
            upstream.relyOn("refuses while a manual purge, a rollback, a database reload or a persistence halt is on,"
                + " and otherwise marks a background purge running, which those refuse to start alongside; with true,"
                + " it also takes the database write lock on the calling thread, which connections and the"
                + " consumer's batches wait for", claim);
        }
        upstream.relyOn("clears the background purge mark, and unlocks an exclusive claim's write lock, which only"
            + " the thread that took it can", release);
        upstream.relyOn("refuses a rollback while a manual purge or a background purge claim is held",
            Names.CONSUMER, "claimRollback(Ljava/lang/String;Z)" + Names.descriptor(Names.OPERATION_START_RESULT));
        upstream.relyOn("refuses a database reload while a manual purge or a background purge claim is held",
            Names.CONSUMER, "beginDatabaseReload()" + Names.descriptor(Names.OPERATION_START_RESULT));
        upstream.relyOn("refuses a database recovery while a manual purge or a background purge claim is held",
            Names.CONSUMER, "beginDatabaseRecovery()" + Names.descriptor(Names.OPERATION_START_RESULT));
        upstream.relyOn("refuses a manual purge while a background purge claim is held", Names.CONSUMER,
            "claimPurge()" + Names.descriptor(Names.OPERATION_START_RESULT));
        upstream.relyOn("returns once every connection it handed out is closed, or false after the timeout",
            awaitDrain);
        upstream.relyOn("passes the request on to getConnection(boolean, boolean, boolean, int)", connection);
        upstream.relyOn("takes the database read lock through Consumer.lockDatabaseAccess, tracks the connection it"
            + " gives until it's closed, and with force doesn't wait for the consumer's pause gate on SQLite",
            Names.DATABASE, "getConnection(ZZZI)Ljava/sql/Connection;");
        upstream.relyOn("takes the database read lock, which an exclusive claim's write lock holds off",
            Names.CONSUMER, "lockDatabaseAccess()V");
        upstream.relyOn("gives the database read lock back", Names.CONSUMER, "unlockDatabaseAccess()V");
        upstream.relyOn("waits between batches while isPaused is set", Names.CONSUMER,
            ConsumerGate.pauseLoop(upstream));
        upstream.relyOn("writes each batch under the database read lock, which an exclusive claim's write lock"
            + " holds off, and none while isPaused is set", Names.CONSUMER, "processConsumerBatch(IZ)V");
        // Wherever the command puts its worker, as long as a fingerprint covers the claim and the worker, which
        // pauses the consumer for its work and waits for connections to close before it hands over
        String runCommand = "runCommand(Lorg/bukkit/command/CommandSender;Z[Ljava/lang/String;)V";
        String[] worker = {Names.CONSUMER + "#claimPurge()" + Names.descriptor(Names.OPERATION_START_RESULT),
            Names.CONSUMER + "#setMaintenancePaused(Z)V", Names.DATABASE + "#awaitConnectionDrain(J)Z"};
        String basicThread = Names.PURGE_COMMAND + "$1BasicThread";
        if (!upstream.has(basicThread)) {
            upstream.relyOnReaching("starts a purge, at once or, on builds with dialogs, once a player confirms it in"
                + " one, that claims it through Consumer.claimPurge, which refuses while a background purge claim is"
                + " held, before it changes the database, and keeps its worker running until it's done",
                Names.PURGE_COMMAND, runCommand, worker);
        } else {
            // CoreProtect 25.0's command runs its worker in a local class, whose run() only Thread.start() calls,
            // out of the command's fingerprint's reach; later ones in a lambda, which the fingerprint covers. A
            // build without the local class whose command doesn't reach the worker fails the build
            upstream.relyOn("starts a purge in a new thread running its worker, BasicThread, and changes nothing"
                + " itself", Names.PURGE_COMMAND, runCommand);
            upstream.relyOnReaching("claims its purge through Consumer.claimPurge, which refuses while a background"
                + " purge claim is held, before it changes the database, and keeps its worker running until it's"
                + " done", basicThread, "run()V", worker);
        }
        upstream.relyOn("stops background services, then waits for maintenance to complete before it closes the"
            + " database", Names.SHUTDOWN_SERVICE, "safeShutdown(Lorg/bukkit/plugin/Plugin;)V");
        upstream.relyOn("waits, for up to 15 minutes, while a background purge claim or purgeRunning is held",
            Names.SHUTDOWN_SERVICE, "waitForMaintenanceCompletion(J)V");
    }

    /**
     * Wait for the gate before claiming, so the claim isn't held while
     * waiting; claim; check again what the claim doesn't; then, for an
     * exclusive claim, wait for other connections to close, and on SQLite
     * take the gate.
     */
    @Override
    public Lease lease(PurgeContext context, boolean gated, boolean exclusive, Stops stops)
        throws InterruptedException {
        StopReason reason = stops.check(false);
        if (reason != null) {
            return Lease.stop(reason);
        }
        if (gated && !exclusive && !gate.awaitFree(context, GATE_WAIT_MILLIS)) {
            return Lease.busy(GATE_BUSY);
        }
        if (blockedOnlyByReads != null && readsYield.waits(blockedOnlyByReads.getAsBoolean(), System.nanoTime())) {
            return Lease.busy(READS_BUSY);
        }
        StartResult claimed = StartResult.of(exclusive
            ? context.interruptibly(() -> claim.call(true))
            : claim.call(false));
        if (!claimed.started()) {
            return refused(claimed, context);
        }
        boolean holdsGate = false;
        boolean granted = false;
        try {
            // The claim doesn't check these
            reason = stops.check(false);
            if (reason != null) {
                return Lease.stop(reason);
            }
            if (exclusive && !context.interruptibly(() -> awaitDrain.call(DRAIN_WAIT_MILLIS))) {
                return Lease.busy("other database connections are open");
            }
            if (gated) {
                holdsGate = gate.acquire(context, CLAIMED_GATE_WAIT_MILLIS);
                if (!holdsGate) {
                    return Lease.busy(GATE_BUSY);
                }
            }
            // With the gate, forced past CoreProtect's own wait for it
            Connection opened = connection.call(gated, CONNECTION_WAIT_MILLIS);
            if (opened == null) {
                return Lease.busy(NO_CONNECTION);
            }
            boolean releaseGate = holdsGate;
            Lease lease = Lease.granted(opened, () -> release(opened, releaseGate));
            granted = true;
            return lease;
        } finally {
            if (!granted) {
                try {
                    if (holdsGate) {
                        gate.release();
                    }
                } finally {
                    releaseClaim();
                }
            }
        }
    }

    /**
     * How long units of work wait without claiming while only CoreProtect's
     * open reads keep a claim from starting: claiming would wait for them
     * while it refused new ones. Once they have kept units of work waiting
     * for the whole yield, one claims anyway, so that reads that never stop
     * can't keep the purge from ever running, and for the cooldown after
     * that, units of work claim without waiting, so that such reads don't
     * make every unit of work wait the whole yield. Checks that resume after
     * a gap longer than the yield, such as those of a later run, start
     * afresh.
     */
    static final class ReadsYield {
        private final long yieldNanos;
        private final long cooldownNanos;
        /** When the reads began to keep units of work waiting, by {@link System#nanoTime()} */
        private long since;
        private boolean waiting;
        /** When the cooldown ends, while {@link #coolingDown} */
        private long cooldownEnds;
        private boolean coolingDown;
        private long lastCheck;
        private boolean checked;

        ReadsYield(long yieldNanos, long cooldownNanos) {
            this.yieldNanos = yieldNanos;
            this.cooldownNanos = cooldownNanos;
        }

        /**
         * @param blockedOnlyByReads whether only CoreProtect's open reads keep a claim from starting now
         * @param nanoTime           now, by {@link System#nanoTime()}
         * @return whether to wait without claiming
         */
        synchronized boolean waits(boolean blockedOnlyByReads, long nanoTime) {
            if (checked && nanoTime - lastCheck > yieldNanos) {
                // Not the same wait for reads as before, such as in a later run
                waiting = false;
            }
            checked = true;
            lastCheck = nanoTime;
            if (coolingDown) {
                if (nanoTime - cooldownEnds < 0) {
                    return false;
                }
                coolingDown = false;
            }
            if (!blockedOnlyByReads) {
                waiting = false;
                return false;
            }
            if (!waiting) {
                waiting = true;
                since = nanoTime;
            }
            if (nanoTime - since < yieldNanos) {
                return true;
            }
            // Claim anyway, and don't wait for reads again until the cooldown ends
            waiting = false;
            coolingDown = true;
            cooldownEnds = nanoTime + cooldownNanos;
            return false;
        }
    }

    /**
     * @return what a refused claim means for the purge; for one of
     *         CoreProtect's claims, background or not
     */
    static Lease refused(StartResult result, PurgeContext context) {
        switch (result.kind()) {
            case PURGE_RUNNING:
                return Lease.stop(StopReason.MANUAL_PURGE);
            case PERSISTENCE_HALTED:
                return Lease.stop(StopReason.PERSISTENCE_HALTED);
            case ROLLBACK_RUNNING:
                return Lease.busy("a rollback is running");
            case RELOAD_RUNNING:
                // On some CoreProtects, also while it must reopen the database, or its reads didn't end in time
                return Lease.busy("CoreProtect is reloading or reopening the database, or reading it");
            case INTERRUPTED:
                // Only a stop interrupts the purge while it waits for the lock
                return context.stopRequested() ? Lease.stop(StopReason.SHUTDOWN) : Lease.busy("interrupted");
            default:
                // An answer of a newer CoreProtect's, whose meaning isn't known, unless the purge is stopping anyway
                return context.stopRequested() ? Lease.stop(StopReason.SHUTDOWN)
                    : Lease.stop(StopReason.DATABASE_BUSY, "CoreProtect refused a purge claim with " + result.name());
        }
    }

    private void release(Connection opened, boolean holdsGate) {
        try {
            close(opened);
        } finally {
            try {
                if (holdsGate) {
                    gate.release();
                }
            } finally {
                releaseClaim();
            }
        }
    }

    /**
     * Give back the claim. Only ever on the thread that took it: an
     * exclusive claim holds a lock that only that thread can unlock, and a
     * failed release would leave every purge, rollback and reload refused,
     * and shutdown waiting for 15 minutes.
     */
    private void releaseClaim() {
        try {
            release.call();
        } catch (RuntimeException e) {
            LibreProtectLogger.severe("Auto-purge couldn't release its database claim: " + e);
        }
    }

    @Override
    public boolean exclusive() {
        return true;
    }

    /**
     * CoreProtect's shutdown waits for a claim to be released itself.
     */
    @Override
    public long stopTimeoutMillis() {
        return 0;
    }

    @Override
    public void abandon() {
        gate.release();
    }
}
