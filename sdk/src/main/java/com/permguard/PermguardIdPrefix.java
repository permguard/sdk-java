// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * A prefix of Permguard IDs: whole segments ending with {@code /}, from {@code permguard://{org}/{partition}/}
 * down, such as {@code permguard://acme.com/global/eu-west-1/platform/control-plane/}, which covers every
 * Control Plane of {@code platform}. It covers the identifiers strictly below it, segment by segment, never
 * part of a name; its fourth segment, when present, is a tenant, its fifth a kind, and it covers at least
 * one identifier. A text that is not one is refused {@code invalid_argument}, with its {@link Reason}.
 *
 * <p>A prefix is built from typed parts, never written by hand: {@link #forScope}, {@link #forTenant},
 * {@link #forInstances}, {@link #forPool} and {@link #forPoolObjects} write its canonical text, so that
 * {@code PermguardIdPrefix.forInstances(scope, Tenant.PLATFORM, Kind.CONTROL_PLANE)} is
 * {@code permguard://acme.com/global/eu-west-1/platform/control-plane/}.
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

    /** Every identifier created in {@code scope}: {@code …/{region}/}. */
    public static PermguardIdPrefix forScope(Scope scope) {
        return write(Objects.requireNonNull(scope, "scope"));
    }

    /** Every identifier of {@code tenant} in {@code scope}: {@code …/{region}/{tenant}/}. */
    public static PermguardIdPrefix forTenant(Scope scope, Tenant tenant) {
        Objects.requireNonNull(scope, "scope");
        return write(scope, Objects.requireNonNull(tenant, "tenant").toString());
    }

    /**
     * Every instance of {@code kind} of {@code tenant}: {@code …/{tenant}/{kind}/}, such as every Control
     * Plane. Refused {@code invalid_argument} for a singleton, below which nothing lies
     * ({@link Reason#COVERS_NOTHING}), and for a kind only {@code platform} has under an Account ID
     * ({@link Reason#PLATFORM_KIND}).
     */
    public static PermguardIdPrefix forInstances(Scope scope, Tenant tenant, Kind kind) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(kind, "kind");
        var prefix = write(scope, tenant.toString(), kind.toString());
        try {
            Grammar.kindOf(kind.toString(), tenant);
            Grammar.check(kind.naming() == Kind.Naming.ALWAYS, Reason.COVERS_NOTHING);
            return prefix;
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("a prefix", prefix.text, invalid.reason);
        }
    }

    /** Every object of the pool {@code pool} of {@code tenant}: {@code …/identity-pool/{pool}/}. */
    public static PermguardIdPrefix forPool(Scope scope, Tenant tenant, Name pool) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(pool, "pool");
        return write(scope, tenant.toString(), Kind.IDENTITY_POOL.toString(), pool.toString());
    }

    /**
     * Every object of kind {@code objectKind} of the pool {@code pool}:
     * {@code …/identity-pool/{pool}/{object-kind}/}.
     */
    public static PermguardIdPrefix forPoolObjects(Scope scope, Tenant tenant, Name pool, ObjectKind objectKind) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(pool, "pool");
        Objects.requireNonNull(objectKind, "objectKind");
        return write(scope, tenant.toString(), Kind.IDENTITY_POOL.toString(), pool.toString(), objectKind.toString());
    }

    /** The prefix of {@code scope} and the segments after its region, each already checked, with its canonical text. */
    private static PermguardIdPrefix write(Scope scope, String... after) {
        var segments = new ArrayList<String>();
        segments.add(scope.region());
        segments.addAll(List.of(after));
        var text = new StringBuilder(PermguardId.SCHEME)
                .append(scope.org()).append('/').append(scope.partition()).append('/');
        for (String segment : segments) text.append(segment).append('/');
        return new PermguardIdPrefix(text.toString(), scope.org(), scope.partition(), List.copyOf(segments));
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

    /** The region, the first segment after the partition, {@code null} when the prefix stops before it. */
    public String region() { return segments.isEmpty() ? null : segments.get(0); }

    /** The tenant, the fourth segment, {@code null} when the prefix stops before it and so covers every tenant. */
    public Tenant tenant() { return segments.size() > 1 ? Tenant.of(segments.get(1)) : null; }

    /** The kind every identifier it covers is of, the fifth segment, {@code null} when the prefix stops before it. */
    public Kind kind() { return segments.size() > 2 ? Kind.of(segments.get(2)) : null; }

    /** The pool every identifier it covers lies in, {@code null} unless the prefix reaches below {@code identity-pool/}. */
    public Name pool() {
        return kind() == Kind.IDENTITY_POOL && segments.size() > 3 ? Name.read(segments.get(3)) : null;
    }

    /**
     * The object kind every identifier it covers is of, {@code null} unless the prefix reaches below
     * {@code identity-pool/{pool}/}.
     */
    public ObjectKind objectKind() {
        return kind() == Kind.IDENTITY_POOL && segments.size() > 4 ? ObjectKind.of(segments.get(4)) : null;
    }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof PermguardIdPrefix prefix && prefix.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }
}
