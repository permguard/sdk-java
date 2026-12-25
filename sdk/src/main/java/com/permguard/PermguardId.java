// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

import java.util.Arrays;
import java.util.Objects;

/**
 * A Permguard ID in its one canonical form: a Plane, a Host, an identity pool, or an object of a pool.
 *
 * <pre>
 * permguard://{org}/{partition}/{region}/{tenant}/{kind}                                  a singleton
 * permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}                           an instance
 * permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id} a pool's object
 * </pre>
 *
 * The tenant is always the fourth segment, {@code platform} or an Account ID, and the kind the fifth.
 * Any other spelling is refused, never normalised: {@link #parse} throws a {@link Refusal} of code
 * {@link Refusal#INVALID_ARGUMENT} whose {@link Refusal#reason()} says why. The constructors check what
 * the parser checks, so every {@code PermguardId} is valid.
 */
public final class PermguardId {
    /** The scheme of every Permguard ID, prefix and reference. */
    public static final String SCHEME = "permguard://";
    /** The scheme of the SPIFFE ID a Permguard ID maps to. */
    public static final String SPIFFE_SCHEME = "spiffe://";
    /** The longest identifier, prefix or reference, in bytes, as a SPIFFE ID. */
    public static final int MAX_BYTES = 2048;

    private final String text;
    private final Scope scope;
    private final Tenant tenant;
    private final Kind kind;
    private final Name name;
    private final ObjectKind objectKind;
    private final Name objectId;

    private PermguardId(Scope scope, Tenant tenant, Kind kind, Name name, ObjectKind objectKind, Name objectId) {
        this.scope = scope;
        this.tenant = tenant;
        this.kind = kind;
        this.name = name;
        this.objectKind = objectKind;
        this.objectId = objectId;
        this.text = canonical(scope, tenant, kind, name, objectKind, objectId);
    }

    /** The Permguard ID {@code text} names, refused {@code invalid_argument} unless it is in canonical form. */
    public static PermguardId parse(String text) {
        try {
            String[] split = Grammar.split(text, SCHEME, Reason.SCHEME);
            String path = split[1];
            Grammar.check(path != null, Reason.SHAPE);
            Grammar.check(!path.endsWith("/"), Reason.TRAILING_SLASH);
            return of(split[0], Grammar.segments(path));
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("an identifier", String.valueOf(text), invalid.reason);
        }
    }

    /**
     * The Permguard ID a SPIFFE ID maps to: {@code spiffe://{org}/{partition}/{region}/{tenant}/…}, the
     * Permguard ID's path under the trust domain {@code {org}}. Any other SPIFFE ID is refused: it maps to
     * a Permguard ID only through an Identity Source's rules.
     */
    public static PermguardId fromSpiffe(String text) {
        String noun = "the SPIFFE ID of a Permguard ID";
        if (text != null && Grammar.bytes(text) > MAX_BYTES) throw Grammar.refused(noun, text, Reason.TOO_LONG);
        if (text == null || !text.startsWith(SPIFFE_SCHEME)) {
            throw Grammar.refused(noun, String.valueOf(text), Reason.SPIFFE_SCHEME);
        }
        try {
            return parse(SCHEME + text.substring(SPIFFE_SCHEME.length()));
        } catch (Refusal refusal) {
            throw Grammar.refused(noun, text, refusal.reason());
        }
    }

    /** A singleton of {@code scope}, the tenant {@code platform}'s: the Platform, Authority or Tenant Plane. */
    public static PermguardId singleton(Scope scope, Kind kind) {
        return assemble(scope, Tenant.PLATFORM, kind, null, null, null);
    }

    /**
     * An instance of {@code tenant}, named {@code name}: a Control, Data, Audit or Inventory Plane, a Host
     * or an identity pool. Refused for a singleton, for a kind only {@code platform} has under an Account
     * ID, and for a Host's name that is not a UUID v7.
     */
    public static PermguardId instance(Scope scope, Tenant tenant, Kind kind, Name name) {
        return assemble(scope, tenant, kind, name, null, null);
    }

    /** The identity pool {@code pool} of {@code tenant}: every tenant has pools. */
    public static PermguardId identityPool(Scope scope, Tenant tenant, Name pool) {
        return assemble(scope, tenant, Kind.IDENTITY_POOL, pool, null, null);
    }

    /** The object {@code id} of kind {@code objectKind} in the pool {@code pool} of {@code tenant}. */
    public static PermguardId poolObject(Scope scope, Tenant tenant, Name pool, ObjectKind objectKind, Name id) {
        return assemble(scope, tenant, Kind.IDENTITY_POOL, pool, objectKind, id);
    }

    /** The SPIFFE ID of this Permguard ID: its path under the trust domain {@code {org}}. */
    public String toSpiffe() {
        return SPIFFE_SCHEME + text.substring(SCHEME.length());
    }

    /** {@code {org}/{partition}/{region}}: where the resource was created. */
    public Scope scope() { return scope; }
    /** The trust domain. */
    public String org() { return scope.org(); }
    /** {@code global}, or the UUID of a dedicated partition. */
    public String partition() { return scope.partition(); }
    /** Where the resource was created. */
    public String region() { return scope.region(); }
    /** Who the resource is of: always present, the fourth segment. */
    public Tenant tenant() { return tenant; }
    /** What the resource is: the fifth segment. */
    public Kind kind() { return kind; }
    /** The sixth segment: an instance's name, or the pool of an {@code identity-pool}; {@code null} for a singleton. */
    public Name name() { return name; }
    /** The pool, only under {@code identity-pool}; else {@code null}. */
    public Name pool() { return kind == Kind.IDENTITY_POOL ? name : null; }
    /** The object kind, only below {@code identity-pool/{pool}}; else {@code null}. */
    public ObjectKind objectKind() { return objectKind; }
    /** The object's id, only below {@code identity-pool/{pool}}; else {@code null}. */
    public Name objectId() { return objectId; }

    /** The identifier this one lies below: a pool object's pool; {@code null} for any other. */
    public PermguardId parent() {
        return objectKind == null ? null : new PermguardId(scope, tenant, kind, name, null, null);
    }

    @Override
    public String toString() { return text; }

    @Override
    public boolean equals(Object other) {
        return other instanceof PermguardId identifier && identifier.text.equals(text);
    }

    @Override
    public int hashCode() { return text.hashCode(); }

    /** The identifier of {@code org} whose segments after it are {@code segments}, or {@link Grammar.Invalid}. */
    static PermguardId of(String org, String[] segments) {
        Grammar.check(segments.length >= 3, Reason.SHAPE);
        Grammar.check(Grammar.isPartition(segments[0]), Reason.PARTITION);
        Grammar.check(Grammar.isSegment(segments[1]), Reason.SEGMENT);
        Tenant tenant = Grammar.tenantSegment(segments[2]);
        Grammar.check(segments.length >= 4, Reason.SHAPE);
        Kind kind = Grammar.kindOf(segments[3], tenant);
        String[] tail = Arrays.copyOfRange(segments, 4, segments.length);
        Name name = null;
        ObjectKind objectKind = null;
        Name objectId = null;
        if (kind == Kind.IDENTITY_POOL) {
            switch (tail.length) {
                case 0 -> throw Grammar.invalid(Reason.POOL_REQUIRED);
                case 1 -> name = Name.read(tail[0]);
                case 2 -> throw Grammar.invalid(
                        ObjectKind.of(tail[1]) != null ? Reason.OBJECT_ID_REQUIRED : Reason.OBJECT_KIND);
                case 3 -> {
                    name = Name.read(tail[0]);
                    objectKind = ObjectKind.of(tail[1]);
                    Grammar.check(objectKind != null, Reason.OBJECT_KIND);
                    objectId = Name.read(tail[2]);
                }
                default -> throw Grammar.invalid(Reason.SHAPE);
            }
        } else if (tail.length == 0) {
            Grammar.check(kind.naming() == Kind.Naming.NEVER, Reason.NAME_REQUIRED);
        } else {
            Grammar.check(kind.naming() == Kind.Naming.ALWAYS, Reason.NAME_REFUSED);
            if (tail.length == 1) {
                name = kind.namedByHostId() ? hostId(tail[0]) : Name.read(tail[0]);
            } else {
                throw Grammar.invalid(ObjectKind.of(tail[1]) != null ? Reason.OBJECT_OUTSIDE_POOL : Reason.SHAPE);
            }
        }
        return check(new Scope(org, segments[0], segments[1]), tenant, kind, name, objectKind, objectId);
    }

    /** A Host's name, its {@code host_id}: refused as that, whatever else is wrong with it. */
    private static Name hostId(String text) {
        try {
            return Name.read(text);
        } catch (Grammar.Invalid invalid) {
            throw Grammar.invalid(Reason.HOST_NAME);
        }
    }

    /** The identifier of these parts, refused as an identifier when the grammar's rules do not hold for them. */
    private static PermguardId assemble(Scope scope, Tenant tenant, Kind kind, Name name, ObjectKind objectKind,
            Name objectId) {
        Objects.requireNonNull(scope, "scope");
        Objects.requireNonNull(tenant, "tenant");
        Objects.requireNonNull(kind, "kind");
        try {
            return check(scope, tenant, kind, name, objectKind, objectId);
        } catch (Grammar.Invalid invalid) {
            throw Grammar.refused("an identifier", canonical(scope, tenant, kind, name, objectKind, objectId),
                    invalid.reason);
        }
    }

    /** The one place that checks the rules of the grammar on parts, for the parser and the constructors alike. */
    private static PermguardId check(Scope scope, Tenant tenant, Kind kind, Name name, ObjectKind objectKind,
            Name objectId) {
        Grammar.check(!kind.platformOnly() || tenant.isPlatform(), Reason.PLATFORM_KIND);
        if (kind.naming() == Kind.Naming.NEVER) {
            Grammar.check(name == null, Reason.NAME_REFUSED);
        } else {
            Grammar.check(name != null, kind == Kind.IDENTITY_POOL ? Reason.POOL_REQUIRED : Reason.NAME_REQUIRED);
        }
        Grammar.check(!kind.namedByHostId() || name.isUuid(), Reason.HOST_NAME);
        Grammar.check(objectKind == null || kind == Kind.IDENTITY_POOL, Reason.OBJECT_OUTSIDE_POOL);
        Grammar.check((objectKind == null) == (objectId == null), Reason.OBJECT_ID_REQUIRED);
        return new PermguardId(scope, tenant, kind, name, objectKind, objectId);
    }

    /** The canonical text of these parts. */
    private static String canonical(Scope scope, Tenant tenant, Kind kind, Name name, ObjectKind objectKind,
            Name objectId) {
        var text = new StringBuilder(SCHEME).append(scope).append('/').append(tenant).append('/').append(kind);
        if (name != null) text.append('/').append(name);
        if (objectKind != null) text.append('/').append(objectKind).append('/').append(objectId);
        return text.toString();
    }
}
