// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.List;

/**
 * A prefix of Permguard IDs: whole segments ending with {@code /}, from {@code permguard://{org}/{partition}/}
 * down, such as {@code permguard://acme.com/global/eu-west-1/platform/control-plane/}, which covers every
 * Control Plane of {@code platform}. It covers the identifiers strictly below it, segment by segment, never
 * part of a name; its fourth segment, when present, is a tenant, its fifth a kind, and it covers at least
 * one identifier. A text that is not one is refused {@code invalid_argument}, with its {@link Reason}.
 */
public final class PermguardIdPrefix {
    private final String text;
    private final String org;
    private final String partition;
    private final List<String> segments;

    private PermguardIdPrefix(String text, String org, String partition, List<String> segments) {
        this.text = text;
        this.org = org;
        this.partition = partition;
        this.segments = segments;
    }

    /** The prefix {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static PermguardIdPrefix parse(String text) {
        try {
            String[] split = Grammar.split(text, PermguardId.SCHEME, Reason.SCHEME);
            Grammar.check(text.endsWith("/"), Reason.MISSING_SLASH);
            String path = split[1] == null ? "" : split[1].substring(0, Math.max(0, split[1].length() - 1));
            // `permguard://{org}/` names the trust domain: a prefix reaches at least the partition.
            Grammar.check(!path.isEmpty(), Reason.SHAPE);
            String[] all = Grammar.segments(path);
            Grammar.check(Grammar.isPartition(all[0]), Reason.PARTITION);
            String[] below = Arrays.copyOfRange(all, 1, all.length);
            coversSome(below);
            return new PermguardIdPrefix(text, split[0], all[0], List.of(below));
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("a prefix", String.valueOf(text), invalid.reason);
        }
    }

    /** Whether the segments after a prefix's partition can be followed by more of some identifier. */
    private static void coversSome(String[] below) {
        if (below.length == 0) return;
        Grammar.check(Grammar.isSegment(below[0]), Reason.SEGMENT);
        if (below.length == 1) return;
        Tenant tenant = Grammar.tenantSegment(below[1]);
        if (below.length == 2) return;
        Kind kind = Grammar.kindOf(below[2], tenant);
        String[] tail = Arrays.copyOfRange(below, 3, below.length);
        if (tail.length == 0) {
            // A singleton is one per partition: nothing lies below its kind.
            Grammar.check(kind.naming() == Kind.Naming.ALWAYS, Reason.COVERS_NOTHING);
            return;
        }
        // Below an instance's name nothing lies; below a pool, its objects, of one kind.
        Grammar.check(kind == Kind.IDENTITY_POOL && tail.length <= 2, Reason.COVERS_NOTHING);
        Name.read(tail[0]);
        if (tail.length == 2) Grammar.check(ObjectKind.of(tail[1]) != null, Reason.OBJECT_KIND);
    }

    /**
     * Whether {@code identifier} lies below this prefix: the same org and partition, then each of the
     * prefix's segments equal to the identifier's, which has more. Both texts are canonical and the
     * prefix's ends with {@code /}, so this is the identifier's text starting with the prefix's.
     */
    public boolean covers(PermguardId identifier) {
        return identifier.toString().startsWith(text);
    }

    /** The trust domain. */
    public String org() { return org; }
    /** The partition. */
    public String partition() { return partition; }
    /** The segments after the partition: the region, the tenant, the kind, the pool and the object kind, as far as it reaches. */
    public List<String> segments() { return segments; }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof PermguardIdPrefix prefix && prefix.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
