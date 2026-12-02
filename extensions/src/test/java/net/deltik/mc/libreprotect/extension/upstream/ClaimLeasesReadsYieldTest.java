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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

@DisplayName("ClaimLeases: waiting for CoreProtect's reads")
class ClaimLeasesReadsYieldTest {

    private static final long SECOND = 1_000_000_000L;

    @Test
    @DisplayName("should wait while only reads keep a claim from starting, until they have for the whole yield, and"
        + " then not again until the cooldown ends")
    void yields() {
        ClaimLeases.ReadsYield yield = new ClaimLeases.ReadsYield(30 * SECOND, 60 * SECOND);

        assertTrue(yield.waits(true, 100 * SECOND));
        assertTrue(yield.waits(true, 129 * SECOND));
        assertFalse(yield.waits(true, 130 * SECOND), "claims anyway after 30 seconds of reads");
        // Reads that never stop don't make every unit of work wait the whole yield
        for (long second = 131; second < 190; second += 5) {
            assertFalse(yield.waits(true, second * SECOND), "cooling down at " + second);
        }
        // Then the next wait starts a yield of its own
        assertTrue(yield.waits(true, 190 * SECOND));
        assertTrue(yield.waits(true, 219 * SECOND));
        assertFalse(yield.waits(true, 220 * SECOND));
    }

    @Test
    @DisplayName("should start afresh when checks resume after a gap, such as in a later run")
    void laterRun() {
        ClaimLeases.ReadsYield yield = new ClaimLeases.ReadsYield(30 * SECOND, 60 * SECOND);

        assertTrue(yield.waits(true, 0));
        assertTrue(yield.waits(true, 10 * SECOND), "a run that stops while waiting");
        assertTrue(yield.waits(true, 1_000 * SECOND), "a yield of its own, not 1,000 seconds of reads");
        assertTrue(yield.waits(true, 1_029 * SECOND));
        assertFalse(yield.waits(true, 1_030 * SECOND));
    }

    @Test
    @DisplayName("should start the yield again once the reads let a claim through")
    void restarts() {
        ClaimLeases.ReadsYield yield = new ClaimLeases.ReadsYield(30 * SECOND, 60 * SECOND);

        assertTrue(yield.waits(true, 0));
        assertFalse(yield.waits(false, 20 * SECOND));
        assertTrue(yield.waits(true, 40 * SECOND), "a new run of reads, not 40 seconds of them");
        assertTrue(yield.waits(true, 69 * SECOND));
        assertFalse(yield.waits(true, 70 * SECOND));
    }
}
