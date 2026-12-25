// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package com.permguard;

/**
 * What a resource is: always the fifth segment of its Permguard ID, after the tenant. A kind is a
 * singleton, one per partition and never named, or an instance, always named; there is no third rule.
 */
public enum Kind {
    PLATFORM_PLANE("platform-plane", Naming.NEVER, 11443),
    AUTHORITY_PLANE("authority-plane", Naming.NEVER, 8443),
    AUDIT_PLANE("audit-plane", Naming.ALWAYS, 9443),
    INVENTORY_PLANE("inventory-plane", Naming.ALWAYS, 10443),
    CONTROL_PLANE("control-plane", Naming.ALWAYS, 6443),
    DATA_PLANE("data-plane", Naming.ALWAYS, 7443),
    HOST("host", Naming.ALWAYS, null),
    /** A tenant's identity pool: its name is the pool, and below it its objects. */
    IDENTITY_POOL("identity-pool", Naming.ALWAYS, null),
    /** Enterprise's Tenant Plane: parsed, and run by no Community Plane. */
    TENANT_PLANE("tenant-plane", Naming.NEVER, null),
    /** An unfederated Host: named by its host_id, as a Host is, and admitted nowhere a Host is. */
    INFRASTRUCTURE_HOST("infrastructure-host", Naming.ALWAYS, null);

    /** Whether the identifier of a kind takes a name. */
    public enum Naming {
        /** An instance: any number in each region, each named. */
        ALWAYS,
        /** A singleton: one per partition, never named. */
        NEVER
    }

    private final String text;
    private final Naming naming;
    private final Integer port;

    Kind(String text, Naming naming, Integer port) {
        this.text = text;
        this.naming = naming;
        this.port = port;
    }

    /** The kind {@code text} spells, or {@code null} when it spells none. */
    static Kind of(String text) {
        for (Kind kind : values()) {
            if (kind.text.equals(text)) return kind;
        }
        return null;
    }

    /** Whether its identifier takes a name: a singleton never, an instance always. */
    public Naming naming() { return naming; }

    /** The port the kind owns, where an address resolved for one of its identifiers names none; {@code null} for the kinds a client never reaches. */
    public Integer port() { return port; }

    /**
     * Whether the kind is only ever the tenant {@code platform}'s: the Planes of the platform and the
     * Hosts. A Control Plane, a Data Plane and an identity pool are of their tenant.
     */
    public boolean platformOnly() {
        return this != CONTROL_PLANE && this != DATA_PLANE && this != IDENTITY_POOL;
    }

    /** Whether its name is a {@code host_id}, a UUID v7: a Host's, federated or not. */
    public boolean namedByHostId() {
        return this == HOST || this == INFRASTRUCTURE_HOST;
    }

    /** Its one spelling, such as {@code control-plane}. */
    @Override
    public String toString() { return text; }
}
