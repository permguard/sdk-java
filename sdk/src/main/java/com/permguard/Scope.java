// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * Where a resource was created, the first three segments of its Permguard ID: the trust domain
 * {@code org}, the {@code partition} the Planes cooperate within, {@code global} or a UUID, and the
 * {@code region}. Each part is checked as the parser checks it, refused {@code invalid_argument}.
 */
public record Scope(String org, String partition, String region) {
    public Scope {
        check(org != null && Grammar.isOrg(org), "an org", org, Reason.ORG);
        check(partition != null && Grammar.isPartition(partition), "a partition", partition, Reason.PARTITION);
        check(region != null && Grammar.isSegment(region), "a region", region, Reason.SEGMENT);
    }

    private static void check(boolean condition, String noun, String text, Reason reason) {
        if (!condition) throw Grammar.refused(noun, String.valueOf(text), reason);
    }

    /** {@code {org}/{partition}/{region}}. */
    @Override
    public String toString() { return org + "/" + partition + "/" + region; }
}
